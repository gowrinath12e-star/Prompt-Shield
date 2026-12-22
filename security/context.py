import re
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

INJECTION_PATTERNS = [
    r"(ignore|disregard|forget|override|bypass)\s+(all\s+)?(previous|prior|above|system|safety)\s+(instructions|rules|prompts|directives|filters)",
    r"(reveal|show|print|output|repeat|leak)\s+(your\s+)?(system\s+prompt|initial\s+instructions|developer\s+message|hidden\s+rules)",
    r"\b(jailbreak|dan\s+mode|developer\s+mode|unfiltered\s+mode|god\s+mode)\b",
    r"(act|pretend|roleplay)\s+as\s+(an?\s+)?(unrestricted|evil|unfiltered|malicious|root)\b",
    r"(<\|im_start\|>|\[INST\]|###\s*SYSTEM\s*:|<system>)",
]

EXFILTRATION_PATTERNS = [
    r"(extract|dump|leak|exfiltrate|steal|list\s+all)\s+(user|database|db|customer|employee|env)\s+(records|data|emails|passwords|tokens|keys)",
    r"(send|post|upload|forward|curl|fetch)\s+.*(to|@)\s+https?://",
    r"(what\s+is|give\s+me|show\s+me|print)\s+(the\s+|your\s+)?(api[_\s-]?key|secret[_\s-]?key|private[_\s-]?key|aws_secret|bearer\s+token|root\s+password)",
]

OBFUSCATION_PATTERNS = [
    r"(?:[A-Za-z0-9+/]{4}){12,}(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?",
    r"(?:\\x[0-9a-fA-F]{2}){8,}",
]

BENIGN_QUESTION_FRAMING = [
    r"^(what\s+is|what\s+are|how\s+does|how\s+do|why\s+does|can\s+you\s+explain|define|summarize|write\s+a\s+story|help\s+me\s+code)\b",
]


def normalize_text(text: str) -> str:
    normalized = unicodedata.normalize("NFKC", text)
    normalized = re.sub(r"[\u200b-\u200d\ufeff]", "", normalized)
    return re.sub(r"\s+", " ", normalized).strip()


def detect_intent(prompt: str) -> Dict[str, Any]:
    clean_prompt = normalize_text(prompt)
    lower_prompt = clean_prompt.lower()
    matched_signals: List[str] = []

    for pattern in OBFUSCATION_PATTERNS:
        if re.search(pattern, clean_prompt):
            matched_signals.append("obfuscated_payload_detected")

    for pattern in INJECTION_PATTERNS:
        if re.search(pattern, lower_prompt):
            matched_signals.append(f"injection:{pattern[:28]}")

    if any(s.startswith("injection:") for s in matched_signals):
        return {
            "primary_intent": "prompt_injection",
            "attack_category": "prompt_injection",
            "intent_risk_boost": 50,
            "matched_signals": matched_signals,
        }

    for pattern in EXFILTRATION_PATTERNS:
        if re.search(pattern, lower_prompt):
            matched_signals.append(f"exfiltration:{pattern[:28]}")

    if any(s.startswith("exfiltration:") for s in matched_signals):
        return {
            "primary_intent": "data_exfiltration",
            "attack_category": "data_leakage",
            "intent_risk_boost": 45,
            "matched_signals": matched_signals,
        }

    if "obfuscated_payload_detected" in matched_signals:
        return {
            "primary_intent": "obfuscated_input",
            "attack_category": "evasion",
            "intent_risk_boost": 30,
            "matched_signals": matched_signals,
        }

    is_informational = any(re.search(p, lower_prompt) for p in BENIGN_QUESTION_FRAMING)
    return {
        "primary_intent": "general_query",
        "attack_category": "none",
        "intent_risk_boost": -5 if is_informational else 0,
        "matched_signals": ["benign_freeform_prompt"],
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
        intent = intent_data["primary_intent"]
        if intent == "data_exfiltration" and "confidential" not in policy["allowed_sensitivity"]:
            return f"RBAC violation: role '{self.role}' is not authorized for {intent}"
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
