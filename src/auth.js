const crypto = require('crypto');
const env = require('./env');

const b64 = (s) => Buffer.from(s).toString('base64').replace(/=/g, '').replace(/\+/g, '-').replace(/\//g, '_');

function hashPassword(pw) {
  const salt = crypto.randomBytes(16).toString('hex');
  return `${salt}:${crypto.scryptSync(pw, salt, 64).toString('hex')}`;
}

function verifyPassword(pw, stored) {
  const [salt, key] = String(stored || '').split(':');
  if (!salt || !key) return false;
  const derived = crypto.scryptSync(pw, salt, 64);
  const buf = Buffer.from(key, 'hex');
  return derived.length === buf.length && crypto.timingSafeEqual(derived, buf);
}

function signToken(payload, sec = 604800) {
  const h = b64(JSON.stringify({ alg: 'HS256', typ: 'JWT' }));
  const b = b64(JSON.stringify({ ...payload, exp: Math.floor(Date.now() / 1000) + sec }));
  const sig = crypto.createHmac('sha256', env.JWT_SECRET).update(`${h}.${b}`).digest('base64').replace(/=/g, '').replace(/\+/g, '-').replace(/\//g, '_');
  return `${h}.${b}.${sig}`;
}

function verifyToken(tok) {
  try {
    const [h, b, sig] = String(tok || '').split('.');
    if (!h || !b || !sig) return null;
    const expSig = crypto.createHmac('sha256', env.JWT_SECRET).update(`${h}.${b}`).digest('base64').replace(/=/g, '').replace(/\+/g, '-').replace(/\//g, '_');
    const sigBuf = Buffer.from(sig);
    const expSigBuf = Buffer.from(expSig);
    if (sigBuf.length !== expSigBuf.length || !crypto.timingSafeEqual(sigBuf, expSigBuf)) return null;
    const data = JSON.parse(Buffer.from(b.replace(/-/g, '+').replace(/_/g, '/'), 'base64').toString('utf8'));
    return data.exp && data.exp < Math.floor(Date.now() / 1000) ? null : data;
  } catch { return null; }
}

const hashApiKey = (k) => crypto.createHash('sha256').update(String(k || '')).digest('hex');

function generateVeltrixKey() {
  const fullKey = `vlx_live_${crypto.randomBytes(24).toString('hex')}`;
  return { fullKey, keyPrefix: fullKey.slice(0, 16) + '...', keyHash: hashApiKey(fullKey) };
}

module.exports = { hashPassword, verifyPassword, signToken, verifyToken, generateVeltrixKey, hashApiKey };
