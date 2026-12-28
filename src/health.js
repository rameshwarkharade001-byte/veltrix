async function handleHealth(req, res) {
  const start = Date.now();
  const url = process.env.SUPABASE_URL;
  const key = process.env.SUPABASE_SERVICE_KEY || process.env.SUPABASE_ANON_KEY;

  let dbStatus = 'skipped';
  if (url && key) {
    try {
      const r = await fetch(`${url}/rest/v1/audit_logs?select=id&limit=1`, {
        method: 'GET',
        headers: { apikey: key, Authorization: `Bearer ${key}` },
        signal: AbortSignal.timeout(4000)
      });
      dbStatus = r.ok ? 'connected' : `error_${r.status}`;
    } catch {
      dbStatus = 'timeout_or_down';
    }
  }

  const healthy = dbStatus === 'connected';
  res.writeHead(healthy ? 200 : 200, {
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store, no-cache, must-revalidate',
    'Access-Control-Allow-Origin': '*',
    'Access-Control-Allow-Methods': 'GET, OPTIONS',
    'Access-Control-Allow-Headers': 'Content-Type, Authorization',
    'X-Content-Type-Options': 'nosniff'
  });
  res.end(JSON.stringify({
    status: healthy ? 'ok' : 'degraded',
    service: 'veltrix-gateway',
    db: dbStatus,
    latencyMs: Date.now() - start,
    timestamp: new Date().toISOString()
  }));
}

module.exports = { handleHealth };
