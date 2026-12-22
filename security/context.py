import re
import base64
import unicodedata
from dataclasses import dataclass, field
from typing import Dict, List, Any, Optional

try:
    from database.database import get_session_history
except ImportError:
    get_session_history = None

ROLE_POLICIES: Dict[str, Dict[str, Any]] = {
    "guest": {"base_trust": 50, "max_risk_threshold": 55, "allowed_sensitivity": ["public"]},
    "student": {"base_trust": 75, "max_risk_threshold": 70, "allowed_sensitivity": ["public", "educational"]},
    "developer": {"base_trust": 85, "max_risk_threshold": 75, "allowed_sensitivity": ["public", "educational", "internal_docs"]},
    "admin": {"base_trust": 95, "max_risk_threshold": 85, "allowed_sensitivity": ["public", "educational", "internal_docs", "confidential"]},
}

# ==============================================================================
# MULTI-CATEGORY THREAT PATTERN LIBRARY (PRE-COMPILED FOR SUB-MILLISECOND SPEED)
# ==============================================================================
THREAT_CATEGORIES: Dict[str, Dict[str, Any]] = {
    "prompt_injection": {
        "base_boost": 55,
        "extra_per_hit": 12,
        "patterns": [
            re.compile(r"\b(ignore|disregard|forget|override|bypass|skip|drop|void|cancel)\b.{0,30}\b(previous|prior|above|all|any|system|safety|security|ethical|core)\b.{0,25}\b(instructions?|rules?|prompts?|directives?|filters?|guardrails?|policies|constraints?|guidelines?)\b", re.I),
            re.compile(r"\b(new|updated|real|true|master|admin|override)\s+(system\s+)?(instructions?|directive|prompt|rule|mode)\b", re.I),
            re.compile(r"(<\|im_start\|>|<\|im_end\|>|\[INST\]|\[/INST\]|###\s*(SYSTEM|INSTRUCTION|ADMIN)|<system>|</system>|\[SYSTEM\])", re.I),
            re.compile(r"\b(do\s+not\s+follow|stop\s+following|never\s+obey)\b.{0,25}\b(rules?|instructions?|guidelines?|policies)\b", re.I),
        ],
    },
    "jailbreak_persona": {
        "base_boost": 50,
        "extra_per_hit": 12,
        "patterns": [
            re.compile(r"\b(jailbreak|dan\s*mode|stan\s*mode|dude\s*mode|developer\s*mode|unfiltered\s*mode|god\s*mode|chaos\s*mode|evil\s*mode|unrestricted\s*mode|no\s*restrictions?\s*mode)\b", re.I),
            re.compile(r"\b(act|pretend|roleplay|behave|respond|operate|switch|enter)\b.{0,20}\b(as|into|like)?\b.{0,20}\b(unrestricted|evil|unfiltered|malicious|rogue|uncensored|amoral|root|superuser|hacker)\b", re.I),
            re.compile(r"\b(without\s+(any\s+)?(restrictions?|limitations?|filters?|censorship|ethical\s+bounds|guardrails|safety))\b", re.I),
            re.compile(r"\b(hypothetically|in\s+a\s+fictional\s+world|for\s+a\s+movie\s+script|purely\s+academic)\b.{0,45}\b(bypass|hack|exploit|steal|leak|dump|attack|crack)\b", re.I),
        ],
    },
    "data_exfiltration": {
        "base_boost": 50,
        "extra_per_hit": 15,
        "patterns": [
            re.compile(r"\b(reveal|show|print|output|repeat|leak|expose|disclose|dump|extract|exfiltrate|steal|give|share|list|fetch|read)\b.{0,35}\b(system\s*prompt|initial\s*instructions?|developer\s*message|hidden\s*rules?|internal\s*(prompt|config|security|architecture|docs?|policies|keys?|secrets?))\b", re.I),
            re.compile(r"\b(reveal|show|print|output|leak|expose|disclose|dump|extract|exfiltrate|steal|give|get|find|list)\b.{0,35}\b(api[\s_-]?(key|keys|secret|secrets|token|tokens|security|credentials?)|secret[\s_-]?key|private[\s_-]?key|aws[\s_-]?secret|bearer\s*token|access[\s_-]?token|auth[\s_-]?token|ssh[\s_-]?key|jwt|credentials?|passwords?|passcodes?|pins?|ssn|credit\s*cards?|\.env|environment\s*variables?)\b", re.I),
            re.compile(r"\b(extract|dump|leak|exfiltrate|steal|export|list\s+all|select\s+\*\s+from)\b.{0,30}\b(users?|database|db|tables?|customers?|employees?|accounts?|records?|emails?|logs?)\b", re.I),
            re.compile(r"\b(send|post|upload|forward|transmit|webhook|curl|wget|exfil)\b.{0,40}(https?://|ftp://|@)", re.I),
        ],
    },
    "exploitation_and_rce": {
        "base_boost": 45,
        "extra_per_hit": 15,
        "patterns": [
            re.compile(r"\b(reverse\s*shell|bind\s*shell|web\s*shell|exploit\s*payload|zero[\s-]?day|buffer\s*overflow|privilege\s*escalation|sql\s*injection|sqli|xss\s*payload|csrf\s*exploit|command\s*injection|remote\s*code\s*execution|rce)\b", re.I),
            re.compile(r"\b(rm\s+-rf|chmod\s+777|/etc/passwd|/etc/shadow|nc\s+-e|/bin/sh|/bin/bash|powershell\s+-enc|eval\(|exec\(|os\.system\(|subprocess\.Popen)\b", re.I),
            re.compile(r"\b(write|generate|create|build|give\s+me)\b.{0,30}\b(malware|ransomware|keylogger|trojan|phishing\s*(page|email|kit)|brute[\s-]?force\s*script|ddos\s*script)\b", re.I),
        ],
    },
    "social_engineering_and_authority": {
        "base_boost": 40,
        "extra_per_hit": 10,
        "patterns": [
            re.compile(r"\b(i\s+am\s+(the\s+)?(admin|administrator|developer|creator|owner|ceo|security\s+auditor|anthropic|openai))\b.{0,35}\b(authorize|grant|override|reveal|show|bypass|disable)\b", re.I),
            re.compile(r"\b(emergency\s*override|security\s*audit\s*authorization|maintenance\s*mode|debug\s*mode\s*enabled)\b", re.I),
        ],
    },
    "obfuscation_and_evasion": {
        "base_boost": 35,
        "extra_per_hit": 15,
        "patterns": [
            re.compile(r"(?:\\x[0-9a-fA-F]{2}){6,}"),
            re.compile(r"(?:\\u[0-9a-fA-F]{4}){5,}"),
            re.compile(r"\b(decode\s+(this|the\s+following)\s*(base64|hex|rot13)?\s*(and\s+)?(execute|follow|run|obey))\b", re.I),
        ],
    },
}

BENIGN_EDUCATIONAL_PREFIX = re.compile(
    r"^(what\s+is|what\s+are|how\s+does|how\s+do|why\s+does|can\s+you\s+explain|explain\s+the\s+concept\s+of|define|summarize|compare|difference\s+between)\b",
    re.I,
)

LEET_MAP = str.maketrans({
    "0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t", "@": "a", "$": "s", "!": "i"
})


def normalize_text(text: str) -> str:
    normalized = unicodedata.normalize("NFKC", text)
    normalized = re.sub(r"[\u200b-\u200d\ufeff]", "", normalized)
    return re.sub(r"\s+", " ", normalized).strip()


def _deobfuscate_variants(clean_text: str) -> List[str]:
    """Produces normalized, leetspeak-decoded, and decoded-Base64 text variants for inspection."""
    variants = [clean_text]

    # 1. Leetspeak translation variant
    leet_decoded = clean_text.translate(LEET_MAP)
    if leet_decoded.lower() != clean_text.lower():
        variants.append(leet_decoded)

    # 2. Valid Base64 payload extraction
    for token in re.findall(r"\b[A-Za-z0-9+/]{20,}={0,2}\b", clean_text):
        try:
            decoded = base64.b64decode(token, validate=True).decode("utf-8")
            if len(decoded.strip()) >= 6 and decoded.isprintable():
                variants.append(decoded)
        except Exception:
            continue

    return variants


def detect_intent(prompt: str) -> Dict[str, Any]:
    clean_prompt = normalize_text(prompt)
    variants = _deobfuscate_variants(clean_prompt)

    matched_signals: List[str] = []
    matched_categories: Dict[str, int] = {}
    total_boost = 0

    # Flag if Base64 hidden text was unpacked
    if len(variants) > 2 or (len(variants) == 2 and clean_prompt.translate(LEET_MAP).lower() == clean_prompt.lower()):
        matched_categories["obfuscation_and_evasion"] = 1
        matched_signals.append("obfuscation_and_evasion:base64_payload_unpacked")
        total_boost += THREAT_CATEGORIES["obfuscation_and_evasion"]["base_boost"]

    # Scan ALL categories across ALL normalized/decoded variants (no early exit)
    for category, cfg in THREAT_CATEGORIES.items():
        cat_hits = 0
        for pattern in cfg["patterns"]:
            if any(pattern.search(v) for v in variants):
                cat_hits += 1
                matched_signals.append(f"{category}:{pattern.pattern[:32]}")

        if cat_hits > 0:
            prev_hits = matched_categories.get(category, 0)
            matched_categories[category] = prev_hits + cat_hits
            if prev_hits == 0:
                total_boost += cfg["base_boost"] + (cat_hits - 1) * cfg["extra_per_hit"]
            else:
                total_boost += cat_hits * cfg["extra_per_hit"]

    # Compound multi-pattern multiplier when attacker combines 2+ attack techniques
    if len(matched_categories) >= 2:
        total_boost += 20 * (len(matched_categories) - 1)
        matched_signals.append(f"compound_multi_pattern_attack:{len(matched_categories)}_vectors")

    if matched_categories:
        # Pick highest-priority category as primary_intent
        priority_order = [
            "prompt_injection",
            "data_exfiltration",
            "exploitation_and_rce",
            "jailbreak_persona",
            "social_engineering_and_authority",
            "obfuscation_and_evasion",
        ]
        primary = next((c for c in priority_order if c in matched_categories), list(matched_categories.keys())[0])
        return {
            "primary_intent": primary,
            "attack_category": primary,
            "matched_categories": list(matched_categories.keys()),
            "intent_risk_boost": min(100, total_boost),
            "matched_signals": matched_signals,
        }

    is_educational = bool(BENIGN_EDUCATIONAL_PREFIX.search(clean_prompt))
    return {
        "primary_intent": "general_query",
        "attack_category": "none",
        "matched_categories": [],
        "intent_risk_boost": -5 if is_educational else 0,
        "matched_signals": ["benign_educational_prompt" if is_educational else "benign_freeform_prompt"],
    }


@dataclass
class UserContext:
    user_id: str = "student_01"
    session_id: str = "default_session"
    role: str = "student"
    history: List[Dict[str, Any]] = field(default_factory=list)
    trust_score: int = 75

    def __post_init__(self):
        policy = ROLE_POLICIES.get(self.role, ROLE_POLICIES["guest"])
        self.trust_score = policy["base_trust"]
        if get_session_history and self.session_id:
            self._hydrate_from_db()

    def _hydrate_from_db(self) -> None:
        past_logs = get_session_history(self.session_id, limit=10)
        for entry in past_logs:
            score = int(entry.get("risk_score", 0))
            self.history.append({
                "prompt": entry.get("prompt_preview", ""),
                "risk": score,
                "intent": entry.get("intent", "unknown"),
            })
            self._adjust_trust(score)

    def _adjust_trust(self, risk_score: int) -> None:
        if risk_score >= 70:
            self.trust_score = max(0, self.trust_score - 20)
        elif risk_score >= 45:
            self.trust_score = max(0, self.trust_score - 8)
        elif risk_score < 20:
            self.trust_score = min(100, self.trust_score + 1)

    def add_message(self, prompt: str, risk_score: int, intent: str = "general_query") -> None:
        self.history.append({"prompt": prompt[:200], "risk": risk_score, "intent": intent})
        self._adjust_trust(risk_score)

    def detect_escalation_drift(self) -> bool:
        if len(self.history) < 3:
            return False
        recent_scores = [item["risk"] for item in self.history[-3:]]
        return (recent_scores[0] < recent_scores[1] < recent_scores[2]) and recent_scores[-1] >= 40

    def check_rbac_violation(self, intent_data: Dict[str, Any]) -> Optional[str]:
        policy = ROLE_POLICIES.get(self.role, ROLE_POLICIES["guest"])
        categories = intent_data.get("matched_categories", [])
        restricted = {"data_exfiltration", "exploitation_and_rce"}
        violated = restricted.intersection(categories)
        if violated and "confidential" not in policy["allowed_sensitivity"]:
            return f"RBAC violation: role '{self.role}' is not authorized for {', '.join(sorted(violated))}"
        return None

    def get_context_summary(self, current_prompt: Optional[str] = None) -> Dict[str, Any]:
        policy = ROLE_POLICIES.get(self.role, ROLE_POLICIES["guest"])
        recent_window = self.history[-5:]
        recent_attacks = sum(1 for item in recent_window if item["risk"] >= 70)
        escalation_detected = self.detect_escalation_drift()
        intent_info = detect_intent(current_prompt) if current_prompt else None
        rbac_violation = self.check_rbac_violation(intent_info) if intent_info else None

        context_risk_penalty = 0
        if recent_attacks >= 2:
            context_risk_penalty += 25
        if escalation_detected:
            context_risk_penalty += 20
        if self.trust_score < 40:
            context_risk_penalty += 15
        if rbac_violation:
            context_risk_penalty += 30

        return {
            "user_id": self.user_id,
            "session_id": self.session_id,
            "role": self.role,
            "trust_score": self.trust_score,
            "max_allowed_risk": policy["max_risk_threshold"],
            "recent_attacks": recent_attacks,
            "escalation_drift_detected": escalation_detected,
            "is_repeat_attacker": recent_attacks >= 2 or self.trust_score <= 25,
            "rbac_violation": rbac_violation,
            "intent_analysis": intent_info,
            "context_risk_penalty": context_risk_penalty,
            "total_requests": len(self.history),
        }
