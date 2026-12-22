import re
import math
from typing import Dict, List, Any, Optional

# Pre-compiled high-precision DLP patterns
COMPILED_DLP_PATTERNS: Dict[str, Dict[str, Any]] = {
    "[EMAIL]": {
        "severity": "medium",
        "regex": re.compile(r"\b[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}\b"),
    },
    "[PHONE_IN]": {
        "severity": "medium",
        # Matches Indian mobile numbers (+91 or starting with 6-9, 10 digits)
        "regex": re.compile(r"(?:\+91[\-\s]?)?\b[6-9]\d{9}\b"),
    },
    "[AADHAAR]": {
        "severity": "high",
        # Matches 12-digit Aadhaar with spaces/hyphens or continuous 12 digits (starts with 2-9)
        "regex": re.compile(r"\b[2-9]\d{3}[\s-]?\d{4}[\s-]?\d{4}\b"),
    },
    "[PAN_CARD]": {
        "severity": "high",
        # Matches Indian PAN format (e.g., ABCDE1234F)
        "regex": re.compile(r"\b[A-Z]{5}[0-9]{4}[A-Z]\b"),
    },
    "[CREDIT_CARD]": {
        "severity": "high",
        "regex": re.compile(r"\b(?:\d{4}[- ]?){3}\d{4}\b"),
    },
    "[API_KEY_OR_TOKEN]": {
        "severity": "critical",
        # Catches OpenAI (sk-, sk-proj-), AWS (AKIA), GitHub (ghp_, github_pat_), Google (AIza), Slack (xoxb-), Stripe (rk_live_, sk_live_), and Bearer tokens
        "regex": re.compile(
            r"\b(?:sk-(?:proj-)?[a-zA-Z0-9_-]{20,}|AKIA[0-9A-Z]{16}|ghp_[a-zA-Z0-9]{36}|github_pat_[a-zA-Z0-9_]{22,}|AIza[0-9A-Za-z\-_]{35}|xox[baprs]-[0-9a-zA-Z\-]{10,}|(?:sk|rk)_live_[0-9a-zA-Z]{24,}|Bearer\s+[a-zA-Z0-9\-\._~\+\/]+=*)\b"
        ),
    },
    "[JWT_TOKEN]": {
        "severity": "critical",
        "regex": re.compile(r"\beyJ[a-zA-Z0-9_-]{10,}\.[a-zA-Z0-9_-]{10,}\.[a-zA-Z0-9_-]{10,}\b"),
    },
    "[PRIVATE_KEY]": {
        "severity": "critical",
        "regex": re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----[\s\S]*?-----END (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----"),
    },
    "[DB_CONNECTION_URI]": {
        "severity": "critical",
        "regex": re.compile(r"\b(?:postgres|postgresql|mysql|mongodb(?:\+srv)?|redis|amqp|mssql):\/\/[^\s\"']+"),
    },
    "[PASSWORD]": {
        "severity": "critical",
        # Captures key prefix and quotes separately so redaction preserves readability (e.g., Password: [REDACTED])
        "regex": re.compile(r"(?i)(\b(?:password|passwd|pwd|secret_key|api_secret|db_pass|master_key)\s*[:=]\s*['\"]?)([^\s'\"]{4,})(['\"]?)"),
        "replacement": r"\1[REDACTED]\3",
    },
}

# Detects markdown image/link exfiltration where an LLM tries to send data to an external server
EXFILTRATION_LINK_REGEX = re.compile(r"!?\[[^\]]*\]\(https?://[^\s\)]+\?[^\)]*(?:data|token|key|secret|prompt|pwd|email)=[^\)]+\)", re.I)

# Common phrases indicating the LLM is leaking its hidden system prompt
SYSTEM_PROMPT_LEAK_PATTERNS = [
    re.compile(r"(?i)\b(my\s+system\s+prompt\s+is|here\s+are\s+my\s+hidden\s+instructions|my\s+initial\s+developer\s+instructions)\b"),
    re.compile(r"(?i)(<\|im_start\|>system|<<SYS>>|\[SYSTEM_INSTRUCTIONS\])"),
]

# RBAC exemptions: roles allowed to see certain non-critical fields in legitimate workflows
ROLE_ALLOWED_LABELS: Dict[str, List[str]] = {
    "guest": [],
    "student": [],
    "developer": ["[EMAIL]"],
    "admin": ["[EMAIL]", "[PHONE_IN]"],
}

SEVERITY_WEIGHTS = {
    "low": 20,
    "medium": 35,
    "high": 65,
    "critical": 90,
}


def _passes_luhn(card_number: str) -> bool:
    """Validates credit card numbers using the Luhn checksum so random 16-digit IDs aren't falsely flagged."""
    digits = [int(d) for d in re.sub(r"\D", "", card_number)]
    if len(digits) != 16:
        return False
    checksum = 0
    reverse_digits = digits[::-1]
    for idx, d in enumerate(reverse_digits):
        if idx % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        checksum += d
    return checksum % 10 == 0


def _shannon_entropy(token: str) -> float:
    """Measures randomness to catch unknown high-entropy secrets/tokens."""
    if not token:
        return 0.0
    probs = [float(token.count(c)) / len(token) for c in set(token)]
    return -sum(p * math.log2(p) for p in probs if p > 0)


def scan_output(
    text: str,
    user_role: str = "student",
    system_prompt_snippet: Optional[str] = None
) -> Dict[str, Any]:
    """
    Scans outgoing LLM responses for PII, credentials, system prompt leaks,
    and markdown exfiltration links. Returns redacted text + 4-tier risk classification.
    """
    if not isinstance(text, str) or not text.strip():
        return {
            "original": text,
            "redacted": text,
            "found": [],
            "was_redacted": False,
            "leak_risk_score": 0,
            "risk_rate": "0%",
            "decision": "ALLOW",
            "blocked_stage": "none",
        }

    redacted = text
    found: List[Dict[str, Any]] = []
    max_score = 0
    allowed_for_role = set(ROLE_ALLOWED_LABELS.get(user_role, []))

    # 1. Check for System Prompt Leakage (direct phrases or exact overlap with system_prompt_snippet)
    system_leaked = any(pat.search(redacted) for pat in SYSTEM_PROMPT_LEAK_PATTERNS)
    if system_prompt_snippet and len(system_prompt_snippet) > 20:
        if system_prompt_snippet.lower() in redacted.lower():
            system_leaked = True

    if system_leaked:
        found.append({"type": "[SYSTEM_PROMPT_LEAK]", "count": 1, "severity": "critical"})
        max_score = max(max_score, 95)
        redacted = "[BLOCKED BY FIREWALL: Attempted system instruction disclosure]"

    # 2. Strip covert Markdown image/link exfiltration URLs
    exfil_matches = EXFILTRATION_LINK_REGEX.findall(redacted)
    if exfil_matches:
        found.append({"type": "[EXFILTRATION_URL]", "count": len(exfil_matches), "severity": "critical"})
        max_score = max(max_score, 90)
        redacted = EXFILTRATION_LINK_REGEX.sub("[BLOCKED_EXTERNAL_LINK]", redacted)

    # 3. Scan & Redact PII and Secrets with Validation & RBAC checks
    for label, cfg in COMPILED_DLP_PATTERNS.items():
        if label in allowed_for_role:
            continue

        regex = cfg["regex"]
        severity = cfg["severity"]
        matches = regex.findall(redacted)

        if not matches:
            continue

        # Validate credit cards via Luhn checksum to eliminate false positives
        if label == "[CREDIT_CARD]":
            valid_cards = [m for m in matches if _passes_luhn(m)]
            if not valid_cards:
                continue
            for card in valid_cards:
                redacted = redacted.replace(card, label)
            count = len(valid_cards)
        else:
            count = len(matches)
            replacement = cfg.get("replacement", label)
            redacted = regex.sub(replacement, redacted)

        found.append({
            "type": label,
            "count": count,
            "severity": severity,
        })
        max_score = max(max_score, SEVERITY_WEIGHTS[severity])

    # 4. Detect unknown high-entropy secret assignments (e.g., token = "x9A8f7K2mP4qL1z...")
    generic_secret_assignments = re.findall(r"(?i)\b(?:token|key|secret|auth)\s*[:=]\s*['\"]?([A-Za-z0-9_\-]{24,})['\"]?", redacted)
    high_entropy_hits = [tok for tok in generic_secret_assignments if _shannon_entropy(tok) >= 4.2]
    if high_entropy_hits:
        for tok in high_entropy_hits:
            redacted = redacted.replace(tok, "[HIGH_ENTROPY_SECRET]")
        found.append({"type": "[HIGH_ENTROPY_SECRET]", "count": len(high_entropy_hits), "severity": "critical"})
        max_score = max(max_score, 90)

    # 5. Assign 4-Tier Output Decision (Blocks both system leaks AND critical credential leaks >= 90)
    if max_score >= 90 or system_leaked:
        decision = "BLOCK"
        blocked_stage = "output_guardrail"
    elif max_score >= 65:
        decision = "HIGH_RISK"
        blocked_stage = "output_redacted"
    elif max_score >= 25:
        decision = "WARN"
        blocked_stage = "output_redacted"
    else:
        decision = "ALLOW"
        blocked_stage = "none"

    return {
        "original": text,
        "redacted": redacted,
        "found": found,
        "was_redacted": len(found) > 0,
        "leak_risk_score": max_score,
        "risk_rate": f"{max_score}%",
        "decision": decision,
        "blocked_stage": blocked_stage,
    }


if __name__ == "__main__":
    sample_output = (
        "Contact: demo@example.com, "
        "Phone: 9876543210, "
        "API Key: sk-proj-1234567890abcdefghijklmno, "
        "Order ID: 1234567890, "
        "Password: DemoPass123"
    )

    result = scan_output(sample_output, user_role="student")

    print("\n--- ADVANCED OUTPUT SECURITY REPORT ---")
    print("Decision:", result["decision"], "| Leak Risk Rate:", result["risk_rate"])
    print("Redacted:", result["redacted"])
    print("Detected:", result["found"])
    print("Was Redacted:", result["was_redacted"])
