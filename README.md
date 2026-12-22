# 🛡️ PromptShield v2.0

**Context-Aware LLM Firewall & Data Leakage Prevention (DLP) System**

## Project Description
PromptShield is a multi-layered cybersecurity gateway designed to protect Large Language Model (LLM) applications from **direct & indirect prompt injections**, **jailbreak attempts**, **obfuscated payload smuggling**, and **sensitive data leakage**—while allowing users to ask free-form questions across any topic with low latency.

### Core Capabilities
* **Free-Form Safe Interaction:** Users can ask about any topic without false positives on educational or creative prompts.
* **4-Tier Risk Detection & Risk Rate (`0%–100%`):**
  * 🟢 **`ALLOW` (`0%–24%` | `normal`):** Safe prompts pass directly to the LLM.
  * 🟠 **`WARN` (`25%–49%` | `general`):** Sensitive-topic queries pass with strict output DLP scanning.
  * 🟣 **`HIGH_RISK` (`50%–74%` | `high_risk`):** Elevated threat signals trigger defensive system-prompt hardening.
  * 🔴 **`BLOCK` (`75%–100%` | `blocked`):** Adversarial attacks are stopped before reaching the LLM.
* **Behavioral Context & RBAC:** Tracks per-session trust scores, role permissions (`guest`, `student`, `developer`, `admin`), and multi-turn Crescendo escalation.
* **Evasion & Semantic Defense:** Defeats leetspeak/Unicode tricks, decodes hidden Base64 payloads, detects indirect RAG injections, and catches novel jailbreaks via semantic embeddings (`all-MiniLM-L6-v2`).
* **Output DLP Guardrail:** Automatically redacts PII (emails, Indian phone numbers, Aadhaar, PAN, Luhn-validated cards), API keys, JWTs, high-entropy tokens, and system prompt leaks.
* **Cyber Command Center UI:** Real-time Streamlit analytics dashboard with telemetry charts, risk gauges, and searchable SQLite audit logs.

---

## Project Architecture & Structure

```text
PromptShield/
├── app.py                      # Streamlit Cyber Command Center UI & Interactive Scanner
├── main.py                     # FastAPI REST Security Gateway (/scan, /logs)
├── test_firewall.py            # Automated 4-tier live API security verification suite
├── requirements.txt            # Python dependencies
├── start.sh                    # Single-container startup script for Render deployment
├── security/
│   ├── context.py              # Multi-category intent engine, leetspeak/Base64 decoder, RBAC & drift tracking
│   ├── firewall.py             # Pre-compiled threat signatures & separator de-obfuscation
│   ├── risk_engine.py          # Hybrid signature + semantic embedding + context risk scorer
│   └── output_scanner.py       # Post-LLM Output DLP scanner (PII, API keys, JWTs, Shannon entropy)
├── services/
│   └── llm_gateway.py          # 5-stage adaptive LLM pipeline & system-prompt hardening
└── database/
    └── database.py             # SQLite WAL audit logger with SHA-256 prompt hashing & PII masking
