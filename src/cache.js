const https = require('https');
const crypto = require('crypto');
const env = require('./env');
const db = require('./db');

const hashPrompt = (p, m, t) => crypto.createHash('sha256').update(`${p}|${m}|${String(t || '').trim().toLowerCase().replace(/\s+/g, ' ')}`).digest('hex');

function getEmbedding(text) {
  return new Promise((resolve) => {
    if (!env.GEMINI_API_KEY) return resolve(null);
    const body = JSON.stringify({ model: 'models/text-embedding-004', content: { parts: [{ text: String(text || '').slice(0, 1200) }] } });
    const req = https.request({
      hostname: 'generativelanguage.googleapis.com',
      path: '/v1beta/models/text-embedding-004:embedContent',
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'x-goog-api-key': env.GEMINI_API_KEY, 'Content-Length': Buffer.byteLength(body) },
      timeout: 5000
    }, (res) => {
      let raw = '';
      res.on('data', (c) => (raw += c));
      res.on('end', () => {
        try { resolve(JSON.parse(raw)?.embedding?.values || null); } catch { resolve(null); }
      });
    });
    req.on('timeout', () => { req.destroy(); resolve(null); });
    req.on('error', () => resolve(null));
    req.write(body);
    req.end();
  });
}

function cosine(a, b) {
  if (!Array.isArray(a) || !Array.isArray(b) || a.length !== b.length || !a.length) return 0;
  let dot = 0, na = 0, nb = 0;
  for (let i = 0; i < a.length; i++) { dot += a[i] * b[i]; na += a[i] * a[i]; nb += b[i] * b[i]; }
  const d = Math.sqrt(na) * Math.sqrt(nb);
  return d ? dot / d : 0;
}

async function lookupCache(companyId, provider, model, prompt) {
  const promptHash = hashPrompt(provider, model, prompt);
  const exact = await db.select('semantic_cache', `company_id=eq.${companyId}&prompt_hash=eq.${promptHash}&limit=1`);
  if (exact?.length) {
    db.update('semantic_cache', `id=eq.${exact[0].id}`, { hits: (exact[0].hits || 0) + 1 }).catch(() => {});
    return { hit: true, type: 'EXACT', similarity: 1, reply: exact[0].reply, model: exact[0].model };
  }
  const vec = await getEmbedding(prompt);
  if (!vec) return { hit: false, promptHash, embedding: null };
  const rows = await db.select('semantic_cache', `company_id=eq.${companyId}&provider=eq.${encodeURIComponent(provider)}&order=created_at.desc&limit=40`);
  let best = null, bestSim = 0;
  for (const r of rows || []) {
    const s = cosine(vec, r.embedding);
    if (s > bestSim) { bestSim = s; best = r; }
  }
  if (best && bestSim >= 0.90) {
    db.update('semantic_cache', `id=eq.${best.id}`, { hits: (best.hits || 0) + 1 }).catch(() => {});
    return { hit: true, type: 'SEMANTIC', similarity: Number(bestSim.toFixed(3)), reply: best.reply, model: best.model };
  }
  return { hit: false, promptHash, embedding: vec };
}

async function storeCache(item) {
  try {
    await db.insert('semantic_cache', {
      company_id: item.companyId, provider: item.provider, model: item.model,
      prompt_hash: item.promptHash, sanitized_prompt: item.sanitizedPrompt.slice(0, 2000),
      embedding: item.embedding, reply: item.reply
    });
  } catch {}
}

module.exports = { lookupCache, storeCache };
