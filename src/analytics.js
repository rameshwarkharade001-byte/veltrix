function sendError(res, status, code, message, extra = {}) {
  res.writeHead(status, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' });
  res.end(JSON.stringify({ ok: false, error: { code, message, ...extra } }));
}

async function fetchWithTimeout(url, opts = {}, timeoutMs = 8000) {
  const res = await fetch(url, { ...opts, signal: AbortSignal.timeout(timeoutMs) });
  return res;
}

function logRequestAsync(entry) {
  const url = process.env.SUPABASE_URL;
  const key = process.env.SUPABASE_SERVICE_KEY;
  if (!url || !key) return;
  fetch(`${url}/rest/v1/request_logs`, {
    method: 'POST',
    headers: {
      apikey: key,
      Authorization: `Bearer ${key}`,
      'Content-Type': 'application/json',
      Prefer: 'return=minimal'
    },
    body: JSON.stringify({
      api_key_hash: entry.apiKeyHash || null,
      provider: entry.provider || 'unknown',
      status_code: entry.statusCode || 200,
      blocked: Boolean(entry.blocked),
      pii_redacted_count: entry.piiCount || 0,
      latency_ms: entry.latencyMs || 0,
      threat_score: entry.threatScore || 0
    }),
    signal: AbortSignal.timeout(3000)
  }).catch(() => {});
}

module.exports = { sendError, fetchWithTimeout, logRequestAsync };
