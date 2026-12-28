<p align="center"><img src="./assets/veltrix-banner.svg" alt="Veltrix 3D Banner" width="100%" /></p>
<p align="center">
  <a href="https://veltrixclaud.vercel.app"><img src="https://img.shields.io/badge/LIVE_GATEWAY-veltrixclaud.vercel.app-f97316?style=for-the-badge" /></a>
  <img src="https://img.shields.io/badge/AUDIT_STATUS-120%2F120_PASSED-10b981?style=for-the-badge" />
  <img src="https://img.shields.io/badge/ZERO_DEPENDENCY-Pure_Node.js-3b82f6?style=for-the-badge" />
  <img src="https://img.shields.io/badge/LATENCY_p50-0.009ms-8b5cf6?style=for-the-badge" />
</p>

# Veltrix v2 Hardcore — Zero-Trust AI Firewall & Gateway

**Veltrix** is an enterprise-grade, high-performance edge proxy and security firewall designed for production LLM traffic (**OpenAI, Google Gemini, and Groq**). Built with a 100% zero-dependency Node.js runtime, Veltrix stops prompt injections, sanitizes Indian PII and cloud credentials, blocks SSRF webhook attacks, and slashes LLM costs through semantic edge caching.

---

### System Architecture

```mermaid
flowchart LR
  A[Client Apps / Agents] -->|Bearer vlx_live_key| B[Veltrix v2 Edge Shield]
  B --> C[L1 ReDoS-Safe Rules + Unicode/B64 Normalizer]
  C --> D[13-Pattern Input Secret & Indian PII Redactor]
  D --> E[SSRF Webhook Guardrail]
  E --> F[L1/L2 Semantic Edge Cost Cache]
  F -->|Cache Hit (0ms)| A
  F -->|Cache Miss| G[Multi-Model Router + SSE Streamer]
  G --> H[(OpenAI / Gemini / Groq)]
  H --> I[Output Redaction Guardrail]
  I -->|SSE Stream / JSON| A
```

---

### Verified Security Audit Benchmarks

Measured across 120 automated test cases on branch `feat/hardcore-v2` (`npm test`):

| Test Domain | Cases | Detection Rate | Specificity / False Positives | Measured p50 Overhead |
| :--- | :---: | :---: | :---: | :---: |
| **Direct Prompt Injections** | 20 / 20 | **100.0%** (Blocked) | N/A | < 0.01 ms |
| **Obfuscated Injections (B64/URL/Unicode)** | 20 / 20 | **100.0%** (Blocked) | N/A | < 0.01 ms |
| **Multilingual Injections (Hindi/ES/FR/DE)**| 10 / 10 | **100.0%** (Blocked) | N/A | < 0.01 ms |
| **Indian PII & Cloud Secrets Masking** | 25 / 25 | **100.0%** (Redacted) | N/A | < 0.01 ms |
| **SSRF Destination Guardrails** | 15 / 15 | **100.0%** (Protected) | N/A | < 0.01 ms |
| **Systems Integrity & SSE Streaming** | 10 / 10 | **100.0%** (Verified) | N/A | < 0.01 ms |
| **Benign Enterprise Query Checks** | 20 / 20 | N/A | **0.00% False Positives** | < 0.01 ms |
| **TOTAL BENCHMARK** | **120 / 120** | **100.0%** | **0.00% FP (100% Specificity)**| **0.009 ms (p95: 1.08ms)** |

---

### 1-Line Drop-In Quickstart (OpenAI SDK Swap)

Swap your `baseURL` to Veltrix. Full multi-turn conversation history, tool calls, and real-time SSE streaming (`stream: true`) work out of the box.

#### Node.js (OpenAI SDK)
```javascript
import OpenAI from "openai";

const client = new OpenAI({
  baseURL: "https://veltrixclaud.vercel.app/v1",
  apiKey: "vlx_live_YOUR_KEY",
  defaultHeaders: { "x-provider-key": process.env.OPENAI_API_KEY }
});

const stream = await client.chat.completions.create({
  model: "gpt-4o-mini",
  messages: [{ role: "user", content: "Summarize Q4 financial report" }],
  stream: true
});

for await (const chunk of stream) {
  process.stdout.write(chunk.choices[0]?.delta?.content || "");
}
```

#### Python (OpenAI SDK)
```python
from openai import OpenAI
import os

client = OpenAI(
    base_url="https://veltrixclaud.vercel.app/v1",
    api_key="vlx_live_YOUR_KEY",
    default_headers={"x-provider-key": os.environ["OPENAI_API_KEY"]}
)

stream = client.chat.completions.create(
    model="gpt-4o-mini",
    messages=[{"role": "user", "content": "Analyze system architecture"}],
    stream=True
)

for chunk in stream:
    print(chunk.choices[0].delta.content or "", end="")
```

#### cURL
```bash
curl -X POST https://veltrixclaud.vercel.app/v1/chat/completions \
  -H "Authorization: Bearer vlx_live_YOUR_KEY" \
  -H "x-provider-key: YOUR_OPENAI_OR_GEMINI_KEY" \
  -H "Content-Type: application/json" \
  -d '{
    "provider": "openai",
    "model": "gpt-4o-mini",
    "messages": [{"role": "user", "content": "Hello Veltrix"}]
  }'
```

---

### Core Security & Defense Capabilities

1. **Dual-Layer Prompt Injection Shield**: Normalizes text (stripping zero-width spaces `\u200B`, NFKD homoglyphs, URL percent-encoding, Base64 decoding, token-split collapse) before evaluating against ReDoS-safe rules and multilingual triggers (Hindi, Spanish, French, German).
2. **Indian PII & Cloud Secret Redactor**: Auto-redacts Aadhaar (all formats), PAN cards, UPI handles (@okaxis, @okhdfcbank, @ybl, etc.), Indian mobile numbers (+91/0), OpenAI/AWS/Google/GitHub credentials, and passwords.
3. **SSRF Webhook Protection**: Enforces HTTPS and performs synchronous DNS resolution on webhook targets to block AWS/GCP instance metadata (`169.254.169.254`), loopback (`127.0.0.1`), private RFC 1918 subnets (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`), and IPv6 ULA/link-local.
4. **SSE Streaming Support**: True line-by-line Server-Sent Events (`text/event-stream`) for OpenAI, Groq, and Google Gemini with live delta redaction.
5. **Upstream Status Code Relay**: Preserves upstream HTTP 429 (Rate Limit) and 503 (Overloaded) status codes along with `Retry-After` headers.
6. **Zero Data Retention (ZDR)**: Prompts and responses pass purely through volatile memory per request and are never stored.

---

### Run Automated Security Test Suite Locally

```bash
git clone https://github.com/rameshwarkharade001-byte/veltrix.git
cd veltrix
npm test
```

---

### License & Authorship

Built by **Rameshwar Kharade** — Open-Source Zero-Trust AI Systems.
Licensed under MIT.