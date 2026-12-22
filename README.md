# 🛡️ PromptShield v2.0

**Context-Aware LLM Firewall & Data Leakage Prevention (DLP) System**

## Project Description
PromptShield is a multi-layered cybersecurity system designed to protect Large Language Model (LLM) applications from **direct & indirect prompt injections**, **jailbreak attempts**, **obfuscated payload smuggling**, and **sensitive data leakage**—while allowing users to ask free-form questions across any topic with low latency.

### Core Capabilities
* **Free-Form Safe Interaction:** Users can ask about any topic without false positives on educational or creative prompts.
* **4-Tier Risk Detection & Risk Rate (`0%–100%`):**
  * 🟢 **`ALLOW` (`0%–24%` | `normal`):** Safe prompts pass directly to the LLM.
  * 🟠 **`WARN` (`25%–49%` | `general`):** Sensitive-topic queries pass with strict output DLP scanning.
  * 🟣 **`HIGH_RISK` (`50%–74%` | `high_risk`):** Elevated threat signals trigger defensive system-prompt hardening.
  * 🔴 **`BLOCK` (`75%–100%` | `blocked`):** Adversarial attacks are stopped before reaching the LLM.
* **Behavioral Context & RBAC:** Tracks per-session trust scores, role permissions (`guest`, `student`, `developer`, `admin`), and multi-turn Crescendo escalation.
* **Evasion & Semantic Defense:** Defeats leetspeak/Unicode tricks, decodes hidden Base64 payloads, detects indirect RAG injections, and catches novel jailbreaks via semantic embeddings.
* **Output DLP Guardrail:** Automatically redacts PII (emails, phone numbers, Aadhaar, PAN, Luhn-validated cards), API keys, JWTs, and system prompt leaks.
* **Cyber Command Center UI:** Real-time Streamlit analytics dashboard with circular telemetry charts, candlestick risk monitoring, and searchable SQLite audit logs.

## Technologies
- **Python**
- **FastAPI & Uvicorn** (REST Security Gateway)
- **Streamlit & Plotly** (Cyber Command Center UI)
- **SQLite (WAL Mode)** (Zero-Leakage Audit Database)
- **Sentence-Transformers & LLM API** (Semantic Threat Detection & Adaptive Generation)

## Quick Start
1. **Install dependencies:**
   ```bash
   pip install -r requirements.txt
