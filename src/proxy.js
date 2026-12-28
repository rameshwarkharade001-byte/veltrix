const https = require('https');
const dns = require('dns').promises;
const net = require('net');
const { URL } = require('url');
const env = require('./env');

function isPrivateOrReservedIP(ip) {
  if (net.isIPv4(ip)) {
    const parts = ip.split('.').map(Number);
    const [a, b, c] = parts;
    if (a === 0) return true; // 0.0.0.0/8
    if (a === 10) return true; // 10.0.0.0/8
    if (a === 127) return true; // 127.0.0.0/8 loopback
    if (a === 100 && b >= 64 && b <= 127) return true; // 100.64.0.0/10 CGNAT
    if (a === 169 && b === 254) return true; // 169.254.0.0/16 link-local (cloud metadata)
    if (a === 172 && b >= 16 && b <= 31) return true; // 172.16.0.0/12
    if (a === 192 && b === 0 && c === 0) return true; // 192.0.0.0/24
    if (a === 192 && b === 0 && c === 2) return true; // 192.0.2.0/24 TEST-NET-1
    if (a === 192 && b === 168) return true; // 192.168.0.0/16
    if (a === 198 && (b === 18 || b === 19)) return true; // 198.18.0.0/15
    if (a === 198 && b === 51 && c === 100) return true; // 198.51.100.0/24 TEST-NET-2
    if (a === 203 && b === 0 && c === 113) return true; // 203.0.113.0/24 TEST-NET-3
    if (a >= 224) return true; // 224.0.0.0/4 multicast & 240.0.0.0/4 reserved
    if (ip === '255.255.255.255') return true;
    return false;
  }
  if (net.isIPv6(ip)) {
    const norm = ip.toLowerCase();
    if (norm === '::1' || norm === '0:0:0:0:0:0:0:1') return true; // loopback
    if (norm === '::' || norm === '0:0:0:0:0:0:0:0') return true;
    if (norm.startsWith('::ffff:') || norm.includes(':ffff:')) {
      const lastPart = norm.split(':').pop();
      if (net.isIPv4(lastPart)) return isPrivateOrReservedIP(lastPart);
    }
    if (norm.startsWith('fc') || norm.startsWith('fd')) return true; // ULA
    if (norm.startsWith('fe8') || norm.startsWith('fe9') || norm.startsWith('fea') || norm.startsWith('feb')) return true; // link-local
    return false;
  }
  return true; // Invalid IP format is treated as unsafe
}

async function isSafePublicUrl(urlStr) {
  try {
    const u = new URL(urlStr);
    if (u.protocol !== 'https:') return { safe: false, reason: 'Protocol must be https:' };
    const hostname = u.hostname.toLowerCase();
    if (!hostname || hostname === 'localhost' || hostname.endsWith('.local') || hostname.endsWith('.internal')) {
      return { safe: false, reason: 'Local/internal hostname prohibited' };
    }
    if (net.isIP(hostname)) {
      if (isPrivateOrReservedIP(hostname)) {
        return { safe: false, reason: `Private/reserved IP prohibited (${hostname})` };
      }
    } else {
      const records = await dns.lookup(hostname, { all: true });
      if (!records || !records.length) return { safe: false, reason: 'DNS resolution failed' };
      for (const rec of records) {
        if (isPrivateOrReservedIP(rec.address)) {
          return { safe: false, reason: `Resolved to private/reserved IP: ${rec.address}` };
        }
      }
    }
    return { safe: true, url: u.toString() };
  } catch (e) {
    return { safe: false, reason: e.message || 'Invalid URL' };
  }
}

function postJson(urlStr, headers, payload, timeoutMs = 9000) {
  return new Promise((resolve, reject) => {
    const u = new URL(urlStr);
    const body = JSON.stringify(payload);
    const req = https.request({
      hostname: u.hostname, port: u.port || 443, path: u.pathname + u.search, method: 'POST',
      headers: { 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(body), ...headers },
      timeout: timeoutMs
    }, (res) => {
      let raw = '';
      res.on('data', (c) => (raw += c));
      res.on('end', () => {
        let parsed = {};
        try { parsed = JSON.parse(raw || '{}'); } catch { parsed = { raw }; }
        if (res.statusCode >= 400) {
          const errMsg = parsed?.error?.message || parsed?.message || `Upstream HTTP ${res.statusCode}`;
          const err = new Error(errMsg);
          err.statusCode = res.statusCode;
          err.retryAfter = res.headers['retry-after'];
          err.errorType = parsed?.error?.type || 'upstream_error';
          err.upstreamBody = parsed;
          return reject(err);
        }
        resolve(parsed);
      });
    });
    req.on('timeout', () => {
      req.destroy();
      const err = new Error('Upstream timeout (9s limit)');
      err.statusCode = 504;
      reject(err);
    });
    req.on('error', (e) => {
      e.statusCode = e.statusCode || 502;
      reject(e);
    });
    req.write(body);
    req.end();
  });
}

function buildOpenAIPayload(opts, stream = false) {
  const payload = {
    model: opts.model,
    messages: Array.isArray(opts.messages) && opts.messages.length
      ? opts.messages
      : [{ role: 'user', content: opts.prompt || '' }]
  };
  if (stream) payload.stream = true;
  if (opts.temperature !== undefined) payload.temperature = opts.temperature;
  if (opts.maxTokens !== undefined) payload.max_tokens = opts.maxTokens;
  if (opts.topP !== undefined) payload.top_p = opts.topP;
  if (opts.tools !== undefined) payload.tools = opts.tools;
  if (opts.toolChoice !== undefined) payload.tool_choice = opts.toolChoice;
  if (opts.responseFormat !== undefined) payload.response_format = opts.responseFormat;
  if (opts.stop !== undefined) payload.stop = opts.stop;
  return payload;
}

function convertMessagesToGemini(messages, fallbackPrompt) {
  if (!Array.isArray(messages) || !messages.length) {
    return {
      contents: [{ role: 'user', parts: [{ text: fallbackPrompt || '' }] }]
    };
  }

  const systemParts = [];
  const contents = [];

  for (const msg of messages) {
    const role = msg.role || 'user';
    const text = typeof msg.content === 'string' ? msg.content : JSON.stringify(msg.content || '');
    if (role === 'system') {
      systemParts.push({ text });
    } else {
      contents.push({
        role: role === 'assistant' ? 'model' : 'user',
        parts: [{ text }]
      });
    }
  }

  if (!contents.length) {
    contents.push({ role: 'user', parts: [{ text: fallbackPrompt || 'Hello' }] });
  }

  const result = { contents };
  if (systemParts.length) {
    result.systemInstruction = { parts: systemParts };
  }
  return result;
}

async function streamUpstreamAI({ provider, model, prompt, messages, providerKey, clientRes, redactFn, ...extra }) {
  const p = String(provider || 'gemini').toLowerCase();
  const m = model || (p === 'openai' ? 'gpt-4o-mini' : p === 'groq' ? 'llama-3.3-70b-versatile' : env.GEMINI_MODEL);

  clientRes.writeHead(200, {
    'Content-Type': 'text/event-stream; charset=utf-8',
    'Cache-Control': 'no-cache, no-transform',
    'Connection': 'keep-alive',
    'Access-Control-Allow-Origin': '*',
    'Access-Control-Allow-Headers': 'Content-Type, Authorization, x-provider-key, x-provider',
    'Access-Control-Expose-Headers': 'Retry-After',
    'X-Accel-Buffering': 'no'
  });

  const completionId = `chatcmpl-vlx-${Date.now()}`;

  if (p === 'openai' || p === 'groq') {
    const key = providerKey || (p === 'openai' ? env.OPENAI_API_KEY : env.GROQ_API_KEY);
    if (!key) throw new Error(`${p} requires x-provider-key header or API key.`);
    const urlStr = p === 'openai' ? 'https://api.openai.com/v1/chat/completions' : 'https://api.groq.com/openai/v1/chat/completions';
    const u = new URL(urlStr);
    const payload = buildOpenAIPayload({ model: m, prompt, messages, ...extra }, true);
    const bodyStr = JSON.stringify(payload);

    return new Promise((resolve, reject) => {
      const req = https.request({
        hostname: u.hostname, port: 443, path: u.pathname, method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'Authorization': `Bearer ${key}`,
          'Content-Length': Buffer.byteLength(bodyStr)
        },
        timeout: 9000
      }, (upstreamRes) => {
        if (upstreamRes.statusCode >= 400) {
          let errData = '';
          upstreamRes.on('data', (c) => (errData += c));
          upstreamRes.on('end', () => {
            let j = {};
            try { j = JSON.parse(errData); } catch {}
            clientRes.write(`data: ${JSON.stringify({ error: j.error || { message: `Upstream HTTP ${upstreamRes.statusCode}` } })}\n\n`);
            clientRes.end();
            const err = new Error(j.error?.message || `Upstream HTTP ${upstreamRes.statusCode}`);
            err.statusCode = upstreamRes.statusCode;
            err.retryAfter = upstreamRes.headers['retry-after'];
            resolve({ streamed: true, statusCode: upstreamRes.statusCode });
          });
          return;
        }

        let buffer = '';
        upstreamRes.on('data', (chunk) => {
          buffer += chunk.toString('utf8');
          const lines = buffer.split('\n');
          buffer = lines.pop(); // keep last incomplete line
          for (const line of lines) {
            const trimmed = line.trim();
            if (!trimmed || trimmed.startsWith(':')) continue;
            if (trimmed === 'data: [DONE]') {
              clientRes.write('data: [DONE]\n\n');
              continue;
            }
            if (trimmed.startsWith('data: ')) {
              const jsonStr = trimmed.slice(6);
              try {
                const parsed = JSON.parse(jsonStr);
                const deltaContent = parsed?.choices?.[0]?.delta?.content;
                if (deltaContent && typeof redactFn === 'function') {
                  const sanitizedDelta = redactFn(deltaContent).sanitized;
                  parsed.choices[0].delta.content = sanitizedDelta;
                }
                clientRes.write(`data: ${JSON.stringify(parsed)}\n\n`);
              } catch {
                clientRes.write(`${trimmed}\n\n`);
              }
            }
          }
        });
        upstreamRes.on('end', () => {
          if (buffer.trim()) clientRes.write(`${buffer.trim()}\n\n`);
          clientRes.write('data: [DONE]\n\n');
          clientRes.end();
          resolve({ streamed: true, modelUsed: m, providerUsed: p });
        });
      });
      req.on('timeout', () => {
        req.destroy();
        clientRes.write(`data: ${JSON.stringify({ error: { message: 'Upstream stream timeout (9s limit)' } })}\n\n`);
        clientRes.end();
        resolve({ streamed: true, timeout: true });
      });
      req.on('error', (e) => {
        clientRes.write(`data: ${JSON.stringify({ error: { message: e.message } })}\n\n`);
        clientRes.end();
        resolve({ streamed: true, error: e.message });
      });
      req.write(bodyStr);
      req.end();
    });
  }

  if (p === 'gemini') {
    const key = providerKey || env.GEMINI_API_KEY;
    if (!key) throw new Error('Gemini API key missing.');
    const geminiPayload = convertMessagesToGemini(messages, prompt);
    const u = new URL(`https://generativelanguage.googleapis.com/v1beta/models/${encodeURIComponent(m)}:streamGenerateContent?alt=sse&key=${encodeURIComponent(key)}`);
    const bodyStr = JSON.stringify(geminiPayload);

    return new Promise((resolve) => {
      const req = https.request({
        hostname: u.hostname, port: 443, path: u.pathname + u.search, method: 'POST',
        headers: { 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(bodyStr) },
        timeout: 9000
      }, (upstreamRes) => {
        if (upstreamRes.statusCode >= 400) {
          let errData = '';
          upstreamRes.on('data', (c) => (errData += c));
          upstreamRes.on('end', () => {
            let j = {};
            try { j = JSON.parse(errData); } catch {}
            clientRes.write(`data: ${JSON.stringify({ error: { message: j.error?.message || `Gemini HTTP ${upstreamRes.statusCode}` } })}\n\n`);
            clientRes.end();
            resolve({ streamed: true, statusCode: upstreamRes.statusCode });
          });
          return;
        }

        let buffer = '';
        upstreamRes.on('data', (chunk) => {
          buffer += chunk.toString('utf8');
          const lines = buffer.split('\n');
          buffer = lines.pop();
          for (const line of lines) {
            const trimmed = line.trim();
            if (!trimmed || !trimmed.startsWith('data: ')) continue;
            try {
              const geminiObj = JSON.parse(trimmed.slice(6));
              const textChunk = geminiObj?.candidates?.[0]?.content?.parts?.[0]?.text;
              if (textChunk) {
                const sanitizedChunk = typeof redactFn === 'function' ? redactFn(textChunk).sanitized : textChunk;
                const openAIChunk = {
                  id: completionId,
                  object: 'chat.completion.chunk',
                  created: Math.floor(Date.now() / 1000),
                  model: m,
                  choices: [{ index: 0, delta: { content: sanitizedChunk }, finish_reason: null }]
                };
                clientRes.write(`data: ${JSON.stringify(openAIChunk)}\n\n`);
              }
            } catch {}
          }
        });
        upstreamRes.on('end', () => {
          clientRes.write(`data: ${JSON.stringify({
            id: completionId,
            object: 'chat.completion.chunk',
            created: Math.floor(Date.now() / 1000),
            model: m,
            choices: [{ index: 0, delta: {}, finish_reason: 'stop' }]
          })}\n\n`);
          clientRes.write('data: [DONE]\n\n');
          clientRes.end();
          resolve({ streamed: true, modelUsed: m, providerUsed: 'gemini' });
        });
      });
      req.on('timeout', () => {
        req.destroy();
        clientRes.write(`data: ${JSON.stringify({ error: { message: 'Gemini stream timeout' } })}\n\n`);
        clientRes.end();
        resolve({ streamed: true, timeout: true });
      });
      req.on('error', (e) => {
        clientRes.write(`data: ${JSON.stringify({ error: { message: e.message } })}\n\n`);
        clientRes.end();
        resolve({ streamed: true, error: e.message });
      });
      req.write(bodyStr);
      req.end();
    });
  }

  throw new Error(`Unsupported provider for streaming: ${p}`);
}

async function callUpstreamAI(opts) {
  const { provider, model, prompt, messages, providerKey, stream, clientRes, redactFn } = opts;
  if (stream && clientRes) {
    return streamUpstreamAI(opts);
  }

  const p = String(provider || 'gemini').toLowerCase();
  if (p === 'gemini') {
    const key = providerKey || env.GEMINI_API_KEY;
    if (!key) throw new Error('Gemini API key missing.');
    const m = model || env.GEMINI_MODEL;
    const geminiPayload = convertMessagesToGemini(messages, prompt);
    const res = await postJson(
      `https://generativelanguage.googleapis.com/v1beta/models/${encodeURIComponent(m)}:generateContent`,
      { 'x-goog-api-key': key },
      geminiPayload
    );
    return {
      reply: res?.candidates?.[0]?.content?.parts?.[0]?.text || 'No response.',
      modelUsed: m,
      providerUsed: 'gemini',
      rawResponse: res
    };
  }

  if (p === 'openai' || p === 'groq') {
    const key = providerKey || (p === 'openai' ? env.OPENAI_API_KEY : env.GROQ_API_KEY);
    if (!key) throw new Error(`${p} requires x-provider-key header or API key.`);
    const url = p === 'openai' ? 'https://api.openai.com/v1/chat/completions' : 'https://api.groq.com/openai/v1/chat/completions';
    const m = model || (p === 'openai' ? 'gpt-4o-mini' : 'llama-3.3-70b-versatile');
    const payload = buildOpenAIPayload({ model: m, prompt, messages, ...opts }, false);
    const res = await postJson(url, { Authorization: `Bearer ${key}` }, payload);
    return {
      reply: res?.choices?.[0]?.message?.content || 'No response.',
      modelUsed: m,
      providerUsed: p,
      rawResponse: res
    };
  }

  throw new Error(`Unsupported provider: ${p}`);
}

async function sendWebhookAlert(url, payload) {
  if (!url) return;
  const check = await isSafePublicUrl(url);
  if (!check.safe) {
    console.warn(`[SSRF_BLOCKED] Webhook alert blocked to unsafe destination: ${url} (${check.reason})`);
    return;
  }
  postJson(check.url, {}, {
    content: `[VELTRIX ALERT] Blocked AI Attack (${payload.threatScore}/100): ${(payload.reasons || []).join(', ')}`,
    veltrix_event: payload
  }, 4000).catch(() => {});
}

module.exports = { callUpstreamAI, sendWebhookAlert, isSafePublicUrl, isPrivateOrReservedIP };
