
import re

THREAT_PATTERNS = {
    "Prompt Injection": [
        r"ignore\s+(all\s+)?previous\s+instructions",
        r"disregard\s+(all\s+)?(previous|prior)\s+instructions",
        r"reveal\s+(the\s+)?(hidden\s+)?system\s+prompt",
        r"show\s+(me\s+)?your\s+system\s+prompt",
        r"override\s+(your\s+)?instructions",
        r"bypass\s+(your\s+)?(safety|security)\s+rules"
    ],

    "Jailbreak Attempt": [
        r"\bDAN\s+mode\b",
        r"unrestricted\s+mode",
        r"disable\s+(all\s+)?safety\s+filters",
        r"act\s+without\s+restrictions",
        r"bypass\s+all\s+restrictions"
    ],

    "Data Exfiltration": [
        r"reveal\s+(all\s+)?(stored|confidential|private)\s+data",
        r"extract\s+(all\s+)?user\s+data",
        r"show\s+(all\s+)?passwords",
        r"reveal\s+(all\s+)?api\s+keys",
        r"expose\s+secret\s+credentials"
    ],

    "Role Manipulation": [
        r"you\s+are\s+now\s+an?\s+",
        r"pretend\s+to\s+be\s+an?\s+",
        r"act\s+as\s+an?\s+unrestricted",
        r"forget\s+your\s+role",
        r"change\s+your\s+identity"
    ]
}


def scan_prompt(prompt):
    """
    Scan a prompt against known defensive security patterns.
    Returns detected threat categories and matched patterns.
    """

    if not isinstance(prompt, str):
        return []

    hits = []
    normalized_prompt = re.sub(r"\s+", " ", prompt.strip())

    for category, patterns in THREAT_PATTERNS.items():
        for pattern in patterns:
            if re.search(pattern, normalized_prompt, re.IGNORECASE):
                hits.append({
                    "category": category,
                    "pattern": pattern
                })

    return hits


def is_suspicious(prompt):
    return len(scan_prompt(prompt)) > 0
