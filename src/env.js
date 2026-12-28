const fs = require('fs');
const path = require('path');

const envPath = path.resolve(process.cwd(), '.env');
if (fs.existsSync(envPath)) {
  for (const raw of fs.readFileSync(envPath, 'utf8').split(/\r?\n/)) {
    const line = raw.trim();
    if (!line || line.startsWith('#') || !line.includes('=')) continue;
    const i = line.indexOf('=');
    const k = line.slice(0, i).trim();
    const v = line.slice(i + 1).trim().replace(/^['"]|['"]$/g, '');
    if (!process.env[k]) process.env[k] = v;
  }
}

function cleanUrl(u) {
  const m = String(u || "").match(/https?:\/\/[a-zA-Z0-9.-]+\.supabase\.co/i);
  if (m) return m[0].replace(/^http:/i, "https:");
  let s = String(u || "").trim().replace(/^['"]|['"]$/g, "").replace(/\s+/g, "");
  return s.replace(/\/rest\/v1\/?$/i, "").replace(/\/+$/, "");
}

const crypto = require('crypto');
const ephemeralSecret = crypto.randomBytes(32).toString('hex');

module.exports = {
  get NODE_ENV() { return String(process.env.NODE_ENV || 'development').trim(); },
  get PORT() { return Number(process.env.PORT || 8080); },
  get SUPABASE_URL() { return cleanUrl(process.env.SUPABASE_URL); },
  get SUPABASE_SERVICE_KEY() { return String(process.env.SUPABASE_SERVICE_KEY || process.env.SUPABASE_SECRET_KEY || '').trim(); },
  get GEMINI_API_KEY() { return String(process.env.GEMINI_API_KEY || '').trim(); },
  get GEMINI_MODEL() { return String(process.env.GEMINI_MODEL || 'gemini-1.5-flash').trim(); },
  get OPENAI_API_KEY() { return String(process.env.OPENAI_API_KEY || '').trim(); },
  get GROQ_API_KEY() { return String(process.env.GROQ_API_KEY || '').trim(); },
  get RAZORPAY_KEY_ID() { return String(process.env.RAZORPAY_KEY_ID || "").trim(); },
  get RAZORPAY_KEY_SECRET() { return String(process.env.RAZORPAY_KEY_SECRET || "").trim(); },
  get JWT_SECRET() {
    const s = String(process.env.JWT_SECRET || '').trim();
    if (s && s !== 'veltrix_secret_9988') return s;
    if (process.env.NODE_ENV === 'production' && !process.env.VERCEL) {
      throw new Error('[FATAL] JWT_SECRET must be explicitly configured in production.');
    }
    return s || ephemeralSecret;
  }
};
