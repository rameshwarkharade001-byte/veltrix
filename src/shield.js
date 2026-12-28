const { redactSecrets, inspectSecurity, normalizePrompt, SECRET_PATTERNS } = require('./firewall');

const INDIAN_PII_TYPES = new Set(['AADHAAR', 'PAN', 'PHONE', 'UPI', 'OPENAI_KEY', 'GOOGLE_KEY', 'AWS_KEY', 'GEMINI_KEY']);

function redactIndianPII(text) {
  const result = redactSecrets(text);
  const indianDetections = result.detections.filter((d) => INDIAN_PII_TYPES.has(d.type));
  return {
    text: result.sanitized,
    sanitized: result.sanitized,
    count: indianDetections.reduce((s, d) => s + d.count, 0),
    types: indianDetections.map((d) => d.type),
    allDetections: result.detections,
    totalCount: result.totalCount
  };
}

function scanInjection(text) {
  const norm = normalizePrompt(text);
  // Synchronous scan across L1 rules
  const { RULES, extractDecodedVariants } = require('./firewall');
  const variants = extractDecodedVariants(norm);

  let score = 0;
  const hits = [];

  for (const v of variants) {
    for (const rule of RULES) {
      if (rule.p.test(v)) {
        if (!hits.includes(rule.r)) {
          score += rule.w;
          hits.push(rule.r);
        }
      }
    }
  }

  score = Math.min(100, score);
  return {
    blocked: score >= 55,
    score,
    hits
  };
}

module.exports = { redactIndianPII, scanInjection };
