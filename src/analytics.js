const CORS_HEADERS = {
  'Content-Type': 'application/json; charset=utf-8',
  'Cache-Control': 'no-store, no-cache, must-revalidate',
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Methods': 'GET, POST, PATCH, DELETE, OPTIONS',
  'Access-Control-Allow-Headers': 'Content-Type, Authorization, x-provider-key, x-provider, x-fallback-provider, x-fallback-key, x-fallback-model',
  'Access-Control-Expose-Headers': 'Retry-After, X-RateLimit-Limit, X-RateLimit-Remaining, X-RateLimit-Reset',
  'X-Content-Type-Options': 'nosniff',
  'X-Frame-Options': 'DENY'
};

function sendError(res, status, code, message, extra = {}) {
  const headers = { ...CORS_HEADERS };
  const retryAfter = extra.retryAfter || extra.retry_after;
  if (retryAfter) headers['Retry-After'] = String(retryAfter);

  res.writeHead(status, headers);
  res.end(JSON.stringify({
    ok: false,
    error: {
      message: message || code,
      type: code,
      code,
      ...extra
    }
  }));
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
