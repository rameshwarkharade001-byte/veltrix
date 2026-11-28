const https = require('https');
const { URL } = require('url');
const env = require('./env');

function reqDb(method, pathQuery, body = null, prefer = 'return=representation') {
  if (!env.SUPABASE_URL || !env.SUPABASE_SERVICE_KEY) {
    return Promise.reject(new Error('Missing SUPABASE_URL or SUPABASE_SERVICE_KEY in .env'));
  }
  return new Promise((resolve, reject) => {
    const u = new URL(`${env.SUPABASE_URL}/rest/v1/${pathQuery}`);
    const payload = body !== null ? JSON.stringify(body) : null;
    const isJwt = env.SUPABASE_SERVICE_KEY.split('.').length === 3;
    const headers = { apikey: env.SUPABASE_SERVICE_KEY, Accept: 'application/json', Prefer: prefer };
    if (isJwt) headers.Authorization = `Bearer ${env.SUPABASE_SERVICE_KEY}`;
    if (payload !== null) {
      headers['Content-Type'] = 'application/json';
      headers['Content-Length'] = Buffer.byteLength(payload);
    }
    const r = https.request({ hostname: u.hostname, port: u.port || 443, path: u.pathname + u.search, method, headers, timeout: 15000 }, (res) => {
      let raw = '';
      res.on('data', (c) => (raw += c));
      res.on('end', () => {
        let parsed = null;
        try { parsed = raw ? JSON.parse(raw) : null; } catch { parsed = raw; }
        if (res.statusCode >= 400) return reject(new Error(parsed?.message || parsed?.error || `Supabase HTTP ${res.statusCode}`));
        resolve(parsed);
      });
    });
    r.on('timeout', () => { r.destroy(); reject(new Error('Supabase timeout')); });
    r.on('error', reject);
    if (payload !== null) r.write(payload);
    r.end();
  });
}

module.exports = {
  select: (t, q = '') => reqDb('GET', `${t}${q ? '?' + q : ''}`),
  insert: (t, row) => reqDb('POST', t, row),
  update: (t, q, patch) => reqDb('PATCH', `${t}?${q}`, patch),
  remove: (t, q) => reqDb('DELETE', `${t}?${q}`, null, 'return=minimal')
};
