const https = require('https');
const { URL } = require('url');
const env = require('./env');

function postJson(urlStr, headers, payload) {
  return new Promise((resolve, reject) => {
    const u = new URL(urlStr);
    const body = JSON.stringify(payload);
    const req = https.request({
      hostname: u.hostname, port: u.port || 443, path: u.pathname + u.search, method: 'POST',
      headers: { 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(body), ...headers },
      timeout: 25000
    }, (res) => {
      let raw = '';
      res.on('data', (c) => (raw += c));
      res.on('end', () => {
        let parsed = {};
        try { parsed = JSON.parse(raw || '{}'); } catch { parsed = { raw }; }
        if (res.statusCode >= 400) return reject(new Error(parsed?.error?.message || `Upstream HTTP ${res.statusCode}`));
        resolve(parsed);
      });
    });
    req.on('timeout', () => { req.destroy(); reject(new Error('Upstream timeout')); });
    req.on('error', reject);
    req.write(body);
    req.end();
  });
}

async function callUpstreamAI({ provider, model, prompt, providerKey }) {
  const p = String(provider || 'gemini').toLowerCase();
  if (p === 'gemini') {
    const key = providerKey || env.GEMINI_API_KEY;
    if (!key) throw new Error('Gemini API key missing.');
    const m = model || env.GEMINI_MODEL;
    const res = await postJson(`https://generativelanguage.googleapis.com/v1beta/models/${encodeURIComponent(m)}:generateContent`, { 'x-goog-api-key': key }, { contents: [{ parts: [{ text: prompt }] }] });
    return { reply: res?.candidates?.[0]?.content?.parts?.[0]?.text || 'No response.', modelUsed: m, providerUsed: 'gemini' };
  }
  if (p === 'openai' || p === 'groq') {
    if (!providerKey) throw new Error(`${p} requires x-provider-key header.`);
    const url = p === 'openai' ? 'https://api.openai.com/v1/chat/completions' : 'https://api.groq.com/openai/v1/chat/completions';
    const m = model || (p === 'openai' ? 'gpt-4o-mini' : 'llama-3.3-70b-versatile');
    const res = await postJson(url, { Authorization: `Bearer ${providerKey}` }, { model: m, messages: [{ role: 'user', content: prompt }] });
    return { reply: res?.choices?.[0]?.message?.content || 'No response.', modelUsed: m, providerUsed: p };
  }
  throw new Error(`Unsupported provider: ${p}`);
}

function sendWebhookAlert(url, payload) {
  if (!url || !/^https?:\/\//i.test(url)) return;
  postJson(url, {}, { content: `[VELTRIX ALERT] Blocked AI Attack (${payload.threatScore}/100): ${payload.reasons.join(', ')}`, veltrix_event: payload }).catch(() => {});
}

module.exports = { callUpstreamAI, sendWebhookAlert };
