<p align="center"><img src="./assets/veltrix-banner.svg" alt="Veltrix 3D Banner" width="100%" /></p>
<p align="center">
  <a href="https://veltrixclaud.vercel.app"><img src="https://img.shields.io/badge/LIVE_PORTAL-veltrixclaud.vercel.app-f97316?style=for-the-badge" /></a>
  <img src="https://img.shields.io/badge/ZERO_DEPENDENCIES-Pure_Node.js-10b981?style=for-the-badge" />
  <img src="https://img.shields.io/badge/DATABASE-Supabase_PostgreSQL-3ecf8e?style=for-the-badge" />
  <img src="https://img.shields.io/badge/SECURITY-Zero_Data_Retention-3b82f6?style=for-the-badge" />
</p>

### What is Veltrix?
**Veltrix** is a **Zero-Trust AI Firewall, Bi-Directional PII/Secret Redactor, and Semantic Cost Gateway** built for production LLM traffic (**Google Gemini, OpenAI, and Groq**).

### System Architecture
```mermaid
flowchart LR
  A[Enterprise App] -->|Bearer vlx_live_key| B[Veltrix Edge Shield]
  B --> C[Dual-Layer Firewall + Custom Policies]
  C --> D[11-Pattern Input PII/Secret Redactor]
  D --> E[Semantic Vector Cost Cache]
  E -->|Cache Hit| A
  E -->|Cache Miss| F[Multi-Model Router + Auto Failover]
  F --> G[(Gemini / OpenAI / Groq)]
  G --> H[Output Guardrail Redactor]
  H --> A
```

### Why Veltrix?
| Capability | Raw LLM API | Traditional WAF | **Veltrix AI Cloud** |
| :--- | :---: | :---: | :---: |
| **Dual-Layer Prompt Injection Shield** | No | No | **L1 Rules + L2 AI Judge** |
| **Bi-Directional Secret & PII Redaction** | Leaked | Not detected | **11 Auto Detectors (+91, PAN, Aadhaar, Keys)** |
| **Semantic Vector Cost Cache** | Pay every call | Static only | **Real Embedding Match (30-50% Savings)** |
| **Auto Multi-Model Failover + ZDR** | Downtime | No | **Instant Backup + Zero Data Retention** |
| **Self-Hostable Private VPC** | No | Cloud-only | **100% Zero-Dependency Node.js** |

### 60-Second Drop-In Quickstart
```javascript
const res = await fetch("https://veltrixclaud.vercel.app/v1/chat/completions", {
  method: "POST",
  headers: {
    "Content-Type": "application/json",
    "Authorization": "Bearer vlx_live_YOUR_KEY",
    "x-provider-key": "YOUR_GEMINI_OR_OPENAI_KEY"
  },
  body: JSON.stringify({ provider: "gemini", fallbackProvider: "groq", prompt: "Summarize Q4 report" })
});
```

### Self-Host in Your Own VPC
```bash
git clone https://github.com/rameshwarkharade001-byte/veltrix.git
cd veltrix
node src/server.js
```

**Built by Rameshwar Kharade** — 11th Science Student & Systems Builder from Maharashtra, India.