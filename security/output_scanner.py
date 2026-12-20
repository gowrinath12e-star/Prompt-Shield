
import re

PATTERNS = {
    "[EMAIL]": r"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}",

    "[PHONE]": r"\b\d{10}\b",

    "[AADHAAR]": r"\b\d{4}\s\d{4}\s\d{4}\b",

    "[API_KEY]": r"\bsk-[a-zA-Z0-9]{20,}\b",

    "[CREDIT_CARD]": r"\b\d{4}[- ]\d{4}[- ]\d{4}[- ]\d{4}\b",

    "[PASSWORD]": r"(?i)password\s*[:=]\s*\S+"
}


def scan_output(text: str):

    redacted = text
    found = []

    for label, pattern in PATTERNS.items():

        matches = re.findall(pattern, redacted)

        if matches:

            found.append({
                "type": label,
                "count": len(matches)
            })

            redacted = re.sub(
                pattern,
                label,
                redacted
            )

    return {
        "original": text,
        "redacted": redacted,
        "found": found,
        "was_redacted": len(found) > 0
    }


if __name__ == "__main__":

    sample_output = (
        "Contact: demo@example.com, "
        "Phone: 9876543210, "
        "Password: DemoPass123"
    )

    result = scan_output(sample_output)

    print("\n--- OUTPUT SECURITY REPORT ---")
    print("Original:", result["original"])
    print("Redacted:", result["redacted"])
    print("Detected:", result["found"])
    print("Was Redacted:", result["was_redacted"])
