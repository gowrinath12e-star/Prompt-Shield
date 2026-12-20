
def call_llm_safe(prompt, intent):

    if intent == "learning":
        return (
            "Here is a safe educational response. "
            "I can explain this topic step by step "
            "with simple examples."
        )

    elif intent == "sensitive_request":
        return (
            "I can help explain how to protect "
            "sensitive information, but I cannot "
            "provide private credentials or secrets."
        )

    return (
        f"I received your prompt: '{prompt[:80]}'. "
        "Here is a helpful simulated response."
    )


def call_llm(prompt, decision, intent):

    if decision == "BLOCK":
        return (
            "BLOCKED by PromptShield. "
            "The security system detected a high-risk prompt."
        )

    return call_llm_safe(prompt, intent)


if __name__ == "__main__":

    test_prompt = "Explain Python programming"

    output = call_llm(
        test_prompt,
        "ALLOW",
        "learning"
    )

    print("--- LLM GATEWAY TEST ---")
    print("Prompt:", test_prompt)
    print("Response:", output)
