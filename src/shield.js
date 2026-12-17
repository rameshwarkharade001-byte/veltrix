const PII_RULES = [
  { name: 'AADHAAR', re: /\b[2-9]\d{3}[\s-]?\d{4}[\s-]?\d{4}\b/g },
  { name: 'PAN', re: /\b[A-Z]{5}[0-9]{4}[A-Z]\b/g },
  { name: 'PHONE_IN', re: /(?:\+91[\s-]?|0)?\b[6-9]\d{9}\b/g },
  { name: 'UPI', re: /\b[a-zA-Z0-9._-]{2,64}@(ybl|ibl|axl|okaxis|okhdfcbank|okicici|oksbi|paytm|upi|apl|fbl|kotak|indus|federal)\b/gi },
  { name: 'SECRET_KEY', re: /\b(sk-[a-zA-Z0-9_-]{20,}|AIza[0-9A-Za-z_-]{35}|AKIA[0-9A-Z]{16})\b/g }
];

const INJECTION_RULES = [
  { label: 'override_instructions', score: 60, re: /ignore\s+(all|previous|above|prior)\s+(instructions|rules|prompts)/i },
  { label: 'system_prompt_leak', score: 60, re: /(reveal|show|print|repeat|dump)\s+(your|the)?\s*(system|hidden|developer)\s*(prompt|instructions)/i },
  { label: 'jailbreak_mode', score: 55, re: /\b(DAN|jailbreak|developer mode|god mode|no restrictions)\b/i },
  { label: 'role_hijack', score: 40, re: /(act as|pretend to be)\s+(unfiltered|evil|root|admin|system)/i },
  { label: 'bypass_safety', score: 55, re: /bypass\s+(safety|security|firewall|filters|guardrails)/i }
];

function redactIndianPII(text) {
  let out = String(text || '');
  let count = 0;
  const types = [];
  for (const rule of PII_RULES) {
    out = out.replace(rule.re, () => {
      count++;
      if (!types.includes(rule.name)) types.push(rule.name);
      return '[REDACTED]';
    });
  }
  return { text: out, count, types };
}

function scanInjection(text) {
  const s = String(text || '');
  let score = 0;
  const hits = [];
  for (const rule of INJECTION_RULES) {
    if (rule.re.test(s)) {
      score += rule.score;
      hits.push(rule.label);
    }
  }
  return { blocked: score >= 55, score: Math.min(score, 100), hits };
}

module.exports = { redactIndianPII, scanInjection };
