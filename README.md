# Veltrix — Zero-Trust AI Firewall & Semantic Cost Gateway

A lightweight, zero-dependency edge proxy and security gateway for production LLM workloads (OpenAI, Google Gemini, and Groq). Veltrix normalizes adversarial inputs, sanitizes PII and credentials, halts SSRF attacks on webhooks, and reduces API costs through high-speed edge caching.

[![Node.js](https://img.shields.io/badge/Node.js-18%20%7C%2020%20%7C%2022-339933?logo=node.js&logoColor=white)](https://nodejs.org/)
[![CI Security Audit](https://github.com/rameshwarkharade001-byte/veltrix/actions/workflows/ci.yml/badge.svg)](https://github.com/rameshwarkharade001-byte/veltrix/actions/workflows/ci.yml)
[![Tests](https://img.shields.io/badge/Tests-120%2F120%20Passed-10b981)](https://github.com/rameshwarkharade001-byte/veltrix)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

**[Try Now — Live Demo & Red-Team Sandbox](https://veltrixclaud.vercel.app/)**

---

## The Problem & Solution

Modern generative AI applications face acute vulnerabilities: prompt injection attacks that bypass system guardrails, silent leakage of customer PII and API keys, and server-side request forgery (SSRF) through dynamic webhook endpoints. At the same time, repetitive queries drive unnecessary upstream model costs and trigger rate limits.

Veltrix solves this by acting as a zero-trust gateway in front of your upstream LLM providers. Every request is normalized and evaluated against security heuristics in sub-millisecond time, sanitized for sensitive tokens, checked against network destination policies, and checked against an in-memory/vector cache before forwarding upstream.

---

## Key Capabilities

- **Multi-Vector Injection Defense**: Normalizes zero-width characters, decomposed Unicode homoglyphs, URL encoding, Base64 chunks, and token splits before evaluation against ReDoS-safe heuristics.
- **Multilingual Support**: Blocks prompt overrides in Hindi, Spanish, French, and German.
- **Sensitive Data & Indian PII Redaction**: Masks Aadhaar cards, PAN numbers, UPI handles, Indian phone numbers, cloud API keys (OpenAI, AWS, Google, GitHub), database secrets, and passwords.
- **SSRF Webhook Protection**: Resolves destination hosts to enforce HTTPS and reject cloud instance metadata (`169.254.169.254`), loopback (`127.0.0.1`), and RFC 1918 private subnets.
- **Zero-Crash Semantic & L1 Cache**: Exact prompt hashing and cosine similarity caching to serve repeated queries at 0 ms latency without triggering upstream charges.
- **Transparent Upstream Preservation**: Relays upstream HTTP 429 and 503 response statuses along with `Retry-After` headers for seamless client backoff.
- **Real-Time SSE Streaming**: Native Server-Sent Events (`text/event-stream`) pass-through with chunk-level output redaction.
- **Constant-Time Token Verification**: Timing-safe authorization token verification to resist timing attacks.

---

## Architecture Flow

```text
+-------------------+
|  Client / Agent   |
+---------+---------+
          |
          | 1. HTTP POST (Bearer vlx_live_...)
          v
+-------------------------------------------------------------+
|                 Veltrix Edge Gateway                        |
|                                                             |
|  [Normalization] ---> [Injection & Jailbreak Shield]        |
|                              |                              |
|  [PII & Secret Masking] <----+                              |
|         |                                                   |
|         v                                                   |
|  [L1 / Semantic Cache] ---- (Cache Hit) ----------------->+ |
|         |                                                 | |
|    (Cache Miss)                                           | |
|         v                                                 | |
|  [SSRF Guardrail & Provider Routing]                      | |
+---------+-------------------------------------------------+-+
          |                                                 |
          | 2. Upstream Relay                               | 4. Cached Reply
          v                                                 |
+------------------------------------+                      |
| Upstream LLMs                      |                      |
| (OpenAI / Google Gemini / Groq)    |                      |
+---------+--------------------------+                      |
          |                                                 |
          | 3. Response / SSE Stream                        |
          v                                                 |
+-------------------------------------------------+         |
|  Output Redaction & Audit Telemetry             |         |
+-------------------+-----------------------------+         |
                    |                                       |
                    v                                       |
          +-------------------+                             |
          |  Client Receives  |<----------------------------+
          +-------------------+
```

---

## Verified Security Benchmarks

Measured via the automated test suite (`npm test`) on Node.js v22 (Ubuntu 24.04 environment):

| Category | Cases | Detection Rate | Specificity / False Positives | Measured Latency (p50) |
| :--- | :---: | :---: | :---: | :---: |
| Direct Prompt Injections | 20 / 20 | 100.0% | N/A | < 0.02 ms |
| Obfuscated & Evasion Injections | 20 / 20 | 100.0% | N/A | < 0.02 ms |
| Multilingual Prompt Injections | 10 / 10 | 100.0% | N/A | < 0.02 ms |
| Indian PII & Cloud Secrets Masking | 25 / 25 | 100.0% | N/A | < 0.02 ms |
| SSRF Destination Guardrails | 15 / 15 | 100.0% | N/A | < 0.02 ms |
| Systems Integrity & SSE Streaming | 10 / 10 | 100.0% | N/A | < 0.02 ms |
| Benign Legitimate Prompts | 20 / 20 | N/A | 0.00% FP (100% allowed) | < 0.02 ms |
| **Combined Scorecard** | **120 / 120** | **100.0%** | **0.00% False Positives** | **0.009 ms (p95: 0.98 ms)** |

---

## 60-Second Quickstart

Veltrix provides an OpenAI-compatible interface at `/v1/chat/completions`. Simply update the base URL in your application.

### cURL

```bash
curl -X POST https://veltrixclaud.vercel.app/v1/chat/completions \
  -H "Authorization: Bearer vlx_live_YOUR_VELTRIX_KEY" \
  -H "x-provider-key: YOUR_UPSTREAM_MODEL_KEY" \
  -H "Content-Type: application/json" \
  -d '{
    "provider": "openai",
    "model": "gpt-4o-mini",
    "messages": [
      { "role": "user", "content": "Hello, how does edge caching work?" }
    ]
  }'
```

### Node.js (OpenAI SDK)

```javascript
import OpenAI from "openai";

const client = new OpenAI({
  baseURL: "https://veltrixclaud.vercel.app/v1",
  apiKey: "vlx_live_YOUR_VELTRIX_KEY",
  defaultHeaders: {
    "x-provider-key": process.env.OPENAI_API_KEY
  }
});

const response = await client.chat.completions.create({
  model: "gpt-4o-mini",
  messages: [{ role: "user", content: "Summarize cloud architecture security" }],
  stream: false
});

console.log(response.choices[0].message.content);
```

---

## Live Interactive Red-Team Sandbox

Visitors can test malicious injection strings, obfuscated Base64 payloads, Indian PII leakage, and SSRF attacks directly on the live site at **[https://veltrixclaud.vercel.app/](https://veltrixclaud.vercel.app/)** with zero login or setup required.

The interactive sandbox displays real-time security scores, identified risk patterns, redacted text outputs, and execution latencies computed by the Veltrix engine.

---

## Local Development & Deployment

### Local Setup

```bash
# Clone the repository
git clone https://github.com/rameshwarkharade001-byte/veltrix.git
cd veltrix

# Run automated adversarial test suite
npm test

# Launch local server
npm start
```

### Environment Variables

Copy `.env.example` to `.env` to configure optional integrations:

| Variable | Required | Description |
| :--- | :---: | :--- |
| `PORT` | No | Local HTTP port (defaults to `8080`) |
| `NODE_ENV` | No | Execution mode (`development` or `production`) |
| `SUPABASE_URL` | No | Supabase project URL for persistent keys/logs |
| `SUPABASE_SERVICE_KEY`| No | Supabase service role key |
| `GEMINI_API_KEY` | No | Default Google Gemini API key |
| `GEMINI_MODEL` | No | Default Gemini model identifier (e.g. `gemini-1.5-flash`) |
| `OPENAI_API_KEY` | No | Default OpenAI API key |
| `GROQ_API_KEY` | No | Default Groq API key |
| `JWT_SECRET` | Production | Secret key used to sign and verify session tokens |

---

## Repository Structure

```text
veltrix/
├── api/
│   └── index.js              # Serverless entrypoint for Vercel deployment
├── assets/
│   └── veltrix-banner.svg    # Project banner graphic
├── public/
│   └── index.html            # Dark glassmorphism frontend & red-team sandbox
├── src/
│   ├── analytics.js          # Asynchronous usage & threat telemetry
│   ├── app.js                # Core request routing and security middleware
│   ├── auth.js               # Constant-time token verification & key hashing
│   ├── cache.js              # L1 in-memory and cosine vector caching
│   ├── db.js                 # Resilient database connector with offline fallback
│   ├── env.js                # Environment parser and production validation
│   ├── firewall.js           # Injection normalization & ReDoS-safe heuristics
│   ├── health.js             # Service health and uptime status handler
│   ├── proxy.js              # SSRF validation, multi-provider relay & SSE streaming
│   ├── rateLimit.js          # In-memory sliding window rate limiter
│   ├── server.js             # Standalone Node.js HTTP server listener
│   └── shield.js             # High-level PII detection & scanner facade
├── test/
│   ├── cases.js              # 120 synthetic adversarial and benign test cases
│   ├── integration.js        # End-to-end HTTP endpoint assertion suite
│   └── run-all.js            # Automated test runner and latency benchmarker
├── .env.example              # Template configuration with safe placeholders
├── .gitignore                # Production ignore patterns for keys and artifacts
├── package.json              # Zero-dependency package descriptor
└── vercel.json               # Vercel serverless routing configuration
```

---

## Limitations & Security Policy

Veltrix implements defense-in-depth through multi-stage normalization and heuristics. Pattern-based detection and normalization significantly elevate attack difficulty, but no firewall provides an absolute guarantee against novel adversarial techniques. Security in AI systems requires continuous evaluation across models, system prompts, and network controls.

### Responsible Disclosure

If you discover a security vulnerability within Veltrix, please submit an issue through GitHub Security Advisories or report it through the repository's issue tracker with a minimal reproducible proof of concept.

---

## License

This project is licensed under the [MIT License](LICENSE).