const { redactIndianPII, scanInjection } = require("./shield");
const { enforceRateLimit } = require("./rateLimit");
const { sendError, logRequestAsync } = require("./analytics");
const { handleHealth } = require("./health");
const crypto = require('crypto');
const dns = require('dns').promises;
const fs = require('fs');
const path = require('path');
const https = require('https');
const { URL } = require('url');
const env = require('./env');
const db = require('./db');
const auth = require('./auth');
const fw = require('./firewall');
const cache = require('./cache');
const proxy = require('./proxy');

const AVG_COST = 0.0045;
const buckets = new Map();
const loginTries = new Map();
const FAKE_DOMAINS = new Set(['tempmail.com','mailinator.com','yopmail.com','guerrillamail.com','10minutemail.com','trashmail.com','sharklasers.com','getnada.com','dispostable.com']);
const PLAN_KEYS = { free: 1, pro_monthly: 10, pro_yearly: 25, growth: 10, enterprise: 100 };

const SEC_HEADERS = {
  'X-Frame-Options': 'DENY',
  'X-Content-Type-Options': 'nosniff',
  'Referrer-Policy': 'strict-origin-when-cross-origin',
  'Permissions-Policy': 'camera=(), microphone=(), geolocation=()'
};

function allowRate(map, id, limit, winMs) {
  const now = Date.now();
  const b = map.get(id) || { c: 0, r: now + winMs };
  if (now > b.r) { b.c = 0; b.r = now + winMs; }
  b.c += 1;
  map.set(id, b);
  return b.c <= limit;
}

function readJson(req) {
  if (req.body && typeof req.body === 'object') return Promise.resolve(req.body);
  return new Promise((resolve, reject) => {
    let raw = '';
    req.on('data', (c) => { raw += c; if (raw.length > 1048576) { req.destroy(); reject(new Error('Body too large')); } });
    req.on('end', () => { try { resolve(raw ? JSON.parse(raw) : {}); } catch { reject(new Error('Invalid JSON')); } });
    req.on('error', reject);
  });
}

function send(res, code, data) {
  res.writeHead(code, {
    ...SEC_HEADERS,
    'Content-Type': 'application/json; charset=utf-8',
    'Access-Control-Allow-Origin': '*',
    'Access-Control-Allow-Methods': 'GET, POST, PATCH, DELETE, OPTIONS',
    'Access-Control-Allow-Headers': 'Content-Type, Authorization, x-provider-key, x-provider'
  });
  res.end(JSON.stringify(data));
}

function supabaseAuthReq(method, authPath, headers, body = null) {
  return new Promise((resolve, reject) => {
    const u = new URL(`${env.SUPABASE_URL}/auth/v1/${authPath}`);
    const payload = body !== null ? JSON.stringify(body) : null;
    const h = { apikey: env.SUPABASE_SERVICE_KEY, ...headers };
    if (payload !== null) { h['Content-Type'] = 'application/json'; h['Content-Length'] = Buffer.byteLength(payload); }
    const r = https.request({ hostname: u.hostname, port: 443, path: u.pathname + u.search, method, headers: h, timeout: 12000 }, (res) => {
      let raw = '';
      res.on('data', (c) => (raw += c));
      res.on('end', () => {
        let parsed = {};
        try { parsed = raw ? JSON.parse(raw) : {}; } catch {}
        if (res.statusCode >= 400) return reject(new Error(parsed?.msg || parsed?.error_description || parsed?.message || `Auth HTTP ${res.statusCode}`));
        resolve(parsed);
      });
    });
    r.on('error', reject);
    if (payload !== null) r.write(payload);
    r.end();
  });
}

const bearer = (req) => { const h = req.headers.authorization || ''; return h.startsWith('Bearer ') ? h.slice(7).trim() : ''; };
const sessionOf = (req) => { const d = auth.verifyToken(bearer(req)); return d?.companyId ? d : null; };

module.exports = async function handler(req, res) {
  if (req.method === 'OPTIONS') return send(res, 204, {});
  const _u = new URL(req.url, `http://${req.headers.host || 'localhost'}`);
  const pathname = _u.searchParams.get('__path') || _u.pathname;
  const ip = String(req.headers['x-forwarded-for'] || req.socket?.remoteAddress || 'edge').split(',')[0].trim();

  try {
    if (req.method === 'GET' && pathname === '/') {
      const html = fs.readFileSync(path.join(__dirname, '..', 'public', 'index.html'), 'utf8');
      res.writeHead(200, { ...SEC_HEADERS, 'Content-Type': 'text/html; charset=utf-8' });
      return res.end(html);
    }
    if (req.method === "GET" && pathname === "/api/health") return await handleHealth(req, res);
    if (req.method === "GET" && pathname === "/health") return send(res, 200, { status: 'ok', service: 'Veltrix v2 Edge' });
    if (req.method === 'GET' && pathname === '/api/public-config') {
      return send(res, 200, { supabaseUrl: env.SUPABASE_URL, googleAuthReady: Boolean(env.SUPABASE_URL) });
    }

    // SIGNUP
    if (req.method === 'POST' && pathname === '/api/auth/signup') {
      if (!allowRate(loginTries, 'su:' + ip, 6, 900000)) return send(res, 429, { error: 'Too many signup attempts. Try again in 15 min.' });
      const { name, email, password } = await readJson(req);
      const cleanName = String(name || '').trim();
      const em = String(email || '').trim().toLowerCase();
      const domain = em.split('@')[1] || '';
      if (cleanName.length < 2) return send(res, 400, { error: 'Valid organization name required.' });
      if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(em)) return send(res, 400, { error: 'Valid email required.' });
      if (FAKE_DOMAINS.has(domain)) return send(res, 403, { error: 'Disposable/fake emails are blocked.' });
      if (!password || password.length < 8) return send(res, 400, { error: 'Password must be at least 8 characters.' });

      const byEmail = await db.select('companies', `email=eq.${encodeURIComponent(em)}&limit=1`);
      if (byEmail?.length) return send(res, 409, { error: 'Email already registered. Please Sign In.' });

      const rows = await db.insert('companies', { name: cleanName, email: em, password_hash: auth.hashPassword(password), plan: 'free', monthly_limit: 100, zero_data_retention: true });
      const c = rows[0];
      return send(res, 201, { token: auth.signToken({ companyId: c.id, email: c.email, name: c.name }), company: { id: c.id, name: c.name, email: c.email, plan: c.plan } });
    }

    // LOGIN
    if (req.method === 'POST' && pathname === '/api/auth/login') {
      if (!allowRate(loginTries, 'li:' + ip, 8, 900000)) return send(res, 429, { error: 'Too many login attempts. Locked for 15 min.' });
      const { email, password } = await readJson(req);
      const rows = await db.select('companies', `email=eq.${encodeURIComponent(String(email || '').trim().toLowerCase())}&limit=1`);
      if (!rows?.length || !auth.verifyPassword(password, rows[0].password_hash)) return send(res, 401, { error: 'Invalid email or password.' });
      const c = rows[0];
      return send(res, 200, { token: auth.signToken({ companyId: c.id, email: c.email, name: c.name }), company: { id: c.id, name: c.name, email: c.email, plan: c.plan || 'free' } });
    }

    // GOOGLE OAUTH SYNC (Verifies real Supabase Google token)
    if (req.method === 'POST' && pathname === '/api/auth/google-sync') {
      const { access_token, org_name } = await readJson(req);
      if (!access_token) return send(res, 400, { error: 'Missing Google OAuth token.' });
      const user = await supabaseAuthReq('GET', 'user', { Authorization: `Bearer ${access_token}` });
      const em = String(user?.email || '').trim().toLowerCase();
      if (!em) return send(res, 401, { error: 'Could not verify Google email.' });
      let rows = await db.select('companies', `email=eq.${encodeURIComponent(em)}&limit=1`);
      if (!rows?.length) {
        const baseName = String(org_name || user?.user_metadata?.full_name || em.split('@')[0]).trim() + ' ' + Math.floor(100 + Math.random() * 899);
        rows = await db.insert('companies', { name: baseName, email: em, password_hash: auth.hashPassword(auth.generateVeltrixKey().fullKey), plan: 'free', monthly_limit: 100, zero_data_retention: true });
      }
      const c = rows[0];
      return send(res, 200, { token: auth.signToken({ companyId: c.id, email: c.email, name: c.name }), company: { id: c.id, name: c.name, email: c.email, plan: c.plan || 'free' } });
    }

    // FORGOT PASSWORD (Triggers Supabase Auth Recovery Email)
    if (req.method === 'POST' && pathname === '/api/auth/forgot') {
      const { email, redirectTo } = await readJson(req);
      const em = String(email || '').trim().toLowerCase();
      if (!em) return send(res, 400, { error: 'Enter your registered email.' });
      try { await supabaseAuthReq('POST', 'recover', {}, { email: em, redirect_to: redirectTo || undefined }); } catch {}
      return send(res, 200, { message: 'If this email is registered with Google/Supabase Auth, a password reset link has been sent. You can also Sign in with Google anytime.' });
    }

    // PROTECTED CONSOLE ROUTES
    if (pathname.startsWith('/api/')) {
      const s = sessionOf(req);
      if (!s) return send(res, 401, { error: 'Unauthorized.' });

      if (req.method === 'GET' && pathname === '/api/dashboard') {
        const [keys, logs, comp] = await Promise.all([
          db.select('api_keys', `company_id=eq.${s.companyId}&order=created_at.desc`),
          db.select('audit_logs', `company_id=eq.${s.companyId}&order=created_at.desc&limit=40`),
          db.select('companies', `id=eq.${s.companyId}&select=id,name,email,plan,monthly_limit,webhook_url,zero_data_retention,custom_blocked_words&limit=1`)
        ]);
        const list = logs || [];
        return send(res, 200, {
          company: comp?.[0] || s,
          metrics: {
            totalRequests: list.length,
            blockedAttacks: list.filter((l) => l.status === 'BLOCKED').length,
            secretsMasked: list.reduce((a, l) => a + (Number(l.redacted_count) || 0), 0),
            cacheHits: list.filter((l) => l.status === 'CACHED').length,
            savedUsd: list.reduce((a, l) => a + (Number(l.saved_usd) || 0), 0)
          },
          keys: keys || [],
          logs: list
        });
      }

      if (req.method === 'POST' && pathname === '/api/keys') {
        const [comp, existingKeys] = await Promise.all([
          db.select('companies', `id=eq.${s.companyId}&select=plan&limit=1`),
          db.select('api_keys', `company_id=eq.${s.companyId}&active=eq.true`)
        ]);
        const plan = comp?.[0]?.plan || 'free';
        const maxKeys = PLAN_KEYS[plan] || 1;
        if ((existingKeys || []).length >= maxKeys) return send(res, 403, { error: `Plan limit: max ${maxKeys} key on ${plan.toUpperCase()} plan.` });
        const { label } = await readJson(req);
        const g = auth.generateVeltrixKey();
        const rows = await db.insert('api_keys', { company_id: s.companyId, label: String(label || 'Prod Key').trim(), key_prefix: g.keyPrefix, key_hash: g.keyHash });
        return send(res, 201, { apiKey: g.fullKey, record: rows[0] });
      }

      if (req.method === 'DELETE' && pathname.startsWith('/api/keys/')) {
        const id = pathname.split('/').pop();
        await db.remove('api_keys', `id=eq.${encodeURIComponent(id)}&company_id=eq.${s.companyId}`);
        return send(res, 200, { deleted: true });
      }

      if (req.method === "POST" && pathname === "/api/company/verify-domain") {
        const { domain } = await readJson(req);
        const clean = String(domain || "").trim().toLowerCase().replace(/^https?:\/\//, "").split("/")[0];
        if (!/^[a-z0-9.-]+\.[a-z]{2,}$/.test(clean)) return send(res, 400, { error: "Enter valid domain like company.com" });
        const expected = "veltrix-verify=" + String(s.companyId).slice(0, 12);
        let txt = [];
        try { txt = (await dns.resolveTxt(clean)).flat(); } catch {}
        if (!txt.some((t) => String(t).includes(expected))) {
          return send(res, 400, { error: "DNS TXT record not found yet. Add TXT: " + expected, expected });
        }
        await db.update("companies", "id=eq." + s.companyId, { verified_domain: clean });
        return send(res, 200, { verified: true, domain: clean });
      }

      if (req.method === "POST" && pathname === "/api/billing/create-order") {
        if (!env.RAZORPAY_KEY_ID || !env.RAZORPAY_KEY_SECRET) {
          return send(res, 503, { error: "Razorpay keys not added in Vercel Environment Variables yet." });
        }
        const { plan } = await readJson(req);
        const isYr = plan === "pro_yearly";
        const amount = isYr ? 2099900 : 249900; // paise: INR 20,999 or INR 2,499
        const payload = JSON.stringify({ amount, currency: "INR", receipt: "vlx_" + Date.now() });
        const basic = Buffer.from(env.RAZORPAY_KEY_ID + ":" + env.RAZORPAY_KEY_SECRET).toString("base64");
        const order = await new Promise((resolve, reject) => {
          const r = https.request({
            hostname: "api.razorpay.com", path: "/v1/orders", method: "POST",
            headers: { Authorization: "Basic " + basic, "Content-Type": "application/json", "Content-Length": Buffer.byteLength(payload) }
          }, (res2) => {
            let raw = ""; res2.on("data", (c) => (raw += c));
            res2.on("end", () => { try { const j = JSON.parse(raw); res2.statusCode >= 400 ? reject(new Error(j.error?.description || "Razorpay error")) : resolve(j); } catch { reject(new Error("Invalid Razorpay response")); } });
          });
          r.on("error", reject); r.write(payload); r.end();
        });
        return send(res, 200, { keyId: env.RAZORPAY_KEY_ID, orderId: order.id, amount: order.amount, currency: order.currency, plan: isYr ? "pro_yearly" : "pro_monthly" });
      }

      if (req.method === "POST" && pathname === "/api/billing/verify") {
        const { razorpay_order_id, razorpay_payment_id, razorpay_signature, plan } = await readJson(req);
        const expected = crypto.createHmac("sha256", env.RAZORPAY_KEY_SECRET).update(razorpay_order_id + "|" + razorpay_payment_id).digest("hex");
        if (expected !== razorpay_signature) return send(res, 400, { error: "Invalid payment signature." });
        const isYr = plan === "pro_yearly";
        await db.update("companies", "id=eq." + s.companyId, { plan: isYr ? "pro_yearly" : "pro_monthly", monthly_limit: isYr ? 1500000 : 100000 });
        return send(res, 200, { upgraded: true, plan: isYr ? "pro_yearly" : "pro_monthly" });
      }

      if (req.method === "POST" && pathname === "/api/billing/request-upgrade") {
        const { plan, contact } = await readJson(req);
        const pLabel = plan === "pro_yearly" ? "PRO_YEARLY (INR 14,999/yr)" : "PRO_MONTHLY (INR 1,499/mo)";
        await db.insert("audit_logs", {
          company_id: s.companyId, status: "ALLOWED", provider: "billing",
          threat_score: 0, redacted_count: 0, saved_usd: 0, latency_ms: 1,
          summary: "UPGRADE REQUEST: " + pLabel + (contact ? " | Contact: " + String(contact).slice(0, 80) : "")
        });
        return send(res, 200, { requested: true, message: "Upgrade request received for " + pLabel + ". Our team will send your UPI / Invoice activation link shortly." });
      }

      if (req.method === 'PATCH' && pathname === '/api/company/settings') {
        const b = await readJson(req);
        const patch = {};
        if (b.webhook_url !== undefined) patch.webhook_url = String(b.webhook_url || '').trim();
        if (b.zero_data_retention !== undefined) patch.zero_data_retention = Boolean(b.zero_data_retention);
        const cPlanRows = await db.select("companies", "id=eq." + s.companyId + "&select=plan&limit=1");
        const cPlan = (cPlanRows?.[0]?.plan || "free").toLowerCase();
        if (cPlan === "free" && ((b.custom_blocked_words && b.custom_blocked_words.trim()) || (b.webhook_url && b.webhook_url.trim()))) {
          return send(res, 403, { error: "Custom Blocked Keywords & Webhooks require Pro Plan ($29/mo)." });
        }
        if (b.custom_blocked_words !== undefined) patch.custom_blocked_words = String(b.custom_blocked_words || "").slice(0, 500);
        await db.update('companies', `id=eq.${s.companyId}`, patch);
        return send(res, 200, { saved: true });
      }
    }

    // GATEWAY /v1/chat/completions
    if (req.method === 'POST' && pathname === '/v1/chat/completions') {
      const t0 = Date.now();
      const rawKey = bearer(req);
      if (!rawKey.startsWith('vlx_live_')) return send(res, 401, { error: 'Use Authorization: Bearer vlx_live_...' });
      const kRows = await db.select('api_keys', `key_hash=eq.${auth.hashApiKey(rawKey)}&active=eq.true&limit=1`);
      if (!kRows?.length) return send(res, 401, { error: 'Invalid or revoked Veltrix key.' });
      const cfg = kRows[0];
      if (!allowRate(buckets, cfg.id, 60, 60000)) return send(res, 429, { error: 'Rate limit exceeded (60 req/min).' });

      const [compRows, usedLogs] = await Promise.all([
        db.select('companies', `id=eq.${cfg.company_id}&select=plan,monthly_limit,webhook_url,zero_data_retention,custom_blocked_words&limit=1`),
        db.select('audit_logs', `company_id=eq.${cfg.company_id}&provider=neq.billing&select=id&limit=1000`)
      ]);
      const comp = compRows?.[0] || { plan: 'free', monthly_limit: 100, zero_data_retention: true, custom_blocked_words: '' };
      if ((usedLogs || []).length >= (comp.monthly_limit || 100)) return send(res, 402, { error: `Monthly quota reached on ${comp.plan.toUpperCase()} plan.` });

      const body = await readJson(req);
      const provider = String(body.provider || req.headers['x-provider'] || 'gemini').toLowerCase();
      const model = body.model || '';
      const providerKey = req.headers['x-provider-key'] || body.providerKey || '';
      const rawPrompt = Array.isArray(body.messages) ? body.messages.map((m) => m.content).join('\n') : String(body.prompt || '').trim();
      if (!rawPrompt) return send(res, 400, { error: 'Provide messages[] or prompt.' });
    const rl = enforceRateLimit(cfg.key_hash || ip, 30, 166);
    if (!rl.allowed) {
      logRequestAsync({ apiKeyHash: cfg.key_hash, provider: 'gateway', statusCode: 429, blocked: true });
      return sendError(res, 429, 'RATE_LIMIT_EXCEEDED', 'Free limit reached (30/min, 5000/mo).', { retryAfter: rl.retryAfter });
    }
    const inj = scanInjection(rawPrompt);
    if (inj.blocked) {
      logRequestAsync({ apiKeyHash: cfg.key_hash, provider: 'shield', statusCode: 403, blocked: true, threatScore: inj.score });
      return sendError(res, 403, 'PROMPT_INJECTION_BLOCKED', 'Blocked by Veltrix Injection Shield.', { score: inj.score, hits: inj.hits });
    }
    const pii = redactIndianPII(rawPrompt);
    if (pii.count > 0) logRequestAsync({ apiKeyHash: cfg.key_hash, provider: 'pii-redactor', statusCode: 200, piiCount: pii.count });

      // Custom Company Blocked Keywords
      const customWords = String(comp.custom_blocked_words || '').split(',').map((w) => w.trim().toLowerCase()).filter(Boolean);
      const hitWord = customWords.find((w) => rawPrompt.toLowerCase().includes(w));
      if (hitWord) {
        const ms = Date.now() - t0;
        await db.insert('audit_logs', { company_id: cfg.company_id, status: 'BLOCKED', provider, threat_score: 95, redacted_count: 0, saved_usd: AVG_COST, latency_ms: ms, summary: `[CUSTOM_POLICY] Blocked keyword: ${hitWord}` });
        return send(res, 403, { error: 'Blocked by Custom Company Policy', veltrix: { status: 'BLOCKED', layer: 'CUSTOM_POLICY', threat_score: 95, keyword: hitWord, latency_ms: ms } });
      }

      let sec = { blocked: false, threatScore: 0, reasons: [], layer: 'CLEAN' };
      if (cfg.block_injections) {
        sec = await fw.inspectSecurity(rawPrompt, true);
        if (sec.blocked) {
          const ms = Date.now() - t0;
          await db.insert('audit_logs', { company_id: cfg.company_id, status: 'BLOCKED', provider, threat_score: sec.threatScore, redacted_count: 0, saved_usd: AVG_COST, latency_ms: ms, summary: `[${sec.layer}] ${sec.reasons.join(', ')}` });
          if (comp.webhook_url) proxy.sendWebhookAlert(comp.webhook_url, { threatScore: sec.threatScore, reasons: sec.reasons, layer: sec.layer });
          return send(res, 403, { error: 'Blocked by Veltrix Firewall', veltrix: { status: 'BLOCKED', layer: sec.layer, threat_score: sec.threatScore, reasons: sec.reasons, latency_ms: ms } });
        }
      }

      const red = cfg.mask_pii ? fw.redactSecrets(rawPrompt) : { sanitized: rawPrompt, detections: [], totalCount: 0 };

      let cHit = { hit: false };
      if (cfg.semantic_cache && !comp.zero_data_retention) {
        cHit = await cache.lookupCache(cfg.company_id, provider, model || env.GEMINI_MODEL, red.sanitized);
        if (cHit.hit) {
          const ms = Date.now() - t0;
          await db.insert('audit_logs', { company_id: cfg.company_id, status: 'CACHED', provider, threat_score: sec.threatScore, redacted_count: totalRedacted, saved_usd: AVG_COST, latency_ms: ms, summary: `${cHit.type} cache hit (sim: ${cHit.similarity})` });
          return send(res, 200, {
            id: `chatcmpl-vlx-${Date.now()}`, object: 'chat.completion', model: cHit.model,
            choices: [{ index: 0, message: { role: 'assistant', content: cHit.reply }, finish_reason: 'stop' }],
            veltrix: { status: 'CACHED', cache_type: cHit.type, similarity: cHit.similarity, redacted_secrets: red.detections, output_redacted: outputRedaction.detections, failover_used: failoverUsed, saved_usd: AVG_COST, latency_ms: ms }
          });
        }
      }

      let ai, failoverUsed = false;
      try {
        ai = await proxy.callUpstreamAI({ provider, model, prompt: red.sanitized, providerKey });
      } catch (primaryErr) {
        const fbProv = String(body.fallbackProvider || req.headers["x-fallback-provider"] || "").toLowerCase();
        const fbKey = req.headers["x-fallback-key"] || body.fallbackKey || "";
        if (fbProv) {
          ai = await proxy.callUpstreamAI({ provider: fbProv, model: body.fallbackModel || "", prompt: red.sanitized, providerKey: fbKey });
          failoverUsed = true;
        } else {
          throw primaryErr;
        }
      }
      const outputRedaction = cfg.mask_pii ? fw.redactSecrets(ai.reply) : { sanitized: ai.reply, detections: [], totalCount: 0 };
      ai.reply = outputRedaction.sanitized;
      const totalRedacted = red.totalCount + outputRedaction.totalCount;
      if (cfg.semantic_cache && !comp.zero_data_retention && cHit.promptHash) {
        cache.storeCache({ companyId: cfg.company_id, provider: ai.providerUsed, model: ai.modelUsed, promptHash: cHit.promptHash, sanitizedPrompt: red.sanitized, embedding: cHit.embedding, reply: ai.reply });
      }
      const ms = Date.now() - t0;
      const status = totalRedacted > 0 ? 'MASKED' : 'ALLOWED';
      await db.insert('audit_logs', { company_id: cfg.company_id, status, provider: ai.providerUsed, threat_score: sec.threatScore, redacted_count: red.totalCount, saved_usd: 0, latency_ms: ms, summary: (failoverUsed ? `[FAILOVER] ` : ``) + (totalRedacted > 0 ? `Masked ${totalRedacted} in/out secret(s) -> ${ai.modelUsed}` : `Clean -> ${ai.modelUsed}`) });
      return send(res, 200, {
        id: `chatcmpl-vlx-${Date.now()}`, object: 'chat.completion', model: ai.modelUsed,
        choices: [{ index: 0, message: { role: 'assistant', content: ai.reply }, finish_reason: 'stop' }],
        veltrix: { status, zero_data_retention: Boolean(comp.zero_data_retention), threat_score: sec.threatScore, redacted_secrets: red.detections, latency_ms: ms }
      });
    }

    return send(res, 404, { error: 'Not found' });
  } catch (e) {
    return send(res, 500, { error: e.message || 'Server Error' });
  }
};
