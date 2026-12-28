const minBuckets = new Map();
const dayBuckets = new Map();

function cleanupStale(map, now, windowMs) {
  for (const [k, v] of map.entries()) {
    if (now - v.start >= windowMs) map.delete(k);
  }
}

function checkLimit(map, key, limit, windowMs) {
  const now = Date.now();
  if (map.size > 5000) {
    cleanupStale(map, now, windowMs);
    // If still over capacity after stale cleanup, evict oldest 500 entries only
    if (map.size > 5000) {
      const iter = map.keys();
      for (let i = 0; i < 500; i++) {
        const next = iter.next();
        if (next.done) break;
        map.delete(next.value);
      }
    }
  }
  const b = map.get(key);
  if (!b || now - b.start >= windowMs) {
    map.set(key, { start: now, count: 1 });
    return { allowed: true, remaining: limit - 1, retryAfter: 0 };
  }
  if (b.count >= limit) {
    return { allowed: false, remaining: 0, retryAfter: Math.ceil((b.start + windowMs - now) / 1000) };
  }
  b.count++;
  return { allowed: true, remaining: limit - b.count, retryAfter: 0 };
}

function enforceRateLimit(apiKeyHash, rpm = 60, rpd = 1000) {
  const m = checkLimit(minBuckets, apiKeyHash, rpm, 60_000);
  if (!m.allowed) return { ...m, reason: 'rpm_limit_exceeded' };
  const d = checkLimit(dayBuckets, apiKeyHash, rpd, 86_400_000);
  if (!d.allowed) return { ...d, reason: 'daily_quota_exceeded' };
  return { allowed: true, remainingMin: m.remaining, remainingDay: d.remaining };
}

module.exports = { enforceRateLimit };
