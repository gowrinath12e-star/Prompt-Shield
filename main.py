
from fastapi import FastAPI
from pydantic import BaseModel

from security.firewall import scan_prompt
from security.context import UserContext
from security.risk_engine import calculate_risk
from security.output_scanner import scan_output
from services.llm_gateway import call_llm
from database.database import init_db, save_log, get_logs

app = FastAPI(title="PromptShield API")

# Store user contexts temporarily in memory
user_contexts = {}


class PromptRequest(BaseModel):
    prompt: str
    user_id: str = "student_01"
    role: str = "student"


@app.on_event("startup")
def startup():
    init_db()


@app.get("/")
def home():
    return {
        "message": "PromptShield API is running!"
    }


@app.post("/scan")
def scan(request: PromptRequest):

    # 1. Get or create user context
    if request.user_id not in user_contexts:
        user_contexts[request.user_id] = UserContext(
            user_id=request.user_id,
            role=request.role
        )

    user = user_contexts[request.user_id]

    # 2. Calculate risk
    result = calculate_risk(request.prompt, user)

    # 3. Generate simulated LLM response
    raw_output = call_llm(
        request.prompt,
        result["decision"],
        result["intent"]
    )

    # 4. Scan and redact output
    output_result = scan_output(raw_output)

    # 5. Save security log
    save_log(
        user.user_id,
        request.prompt,
        result,
        output_result["was_redacted"]
    )

    # 6. Update user history
    user.add_message(request.prompt, result["score"])

    return {
        "prompt": request.prompt,
        "risk_score": result["score"],
        "decision": result["decision"],
        "intent": result["intent"],
        "threats": result["hits"],
        "reasons": result["reasons"],
        "response": output_result["redacted"],
        "redaction_detected": output_result["was_redacted"],
        "redacted_items": output_result["found"],
        "context": user.get_context_summary()
    }


@app.get("/logs")
def logs():
    data = get_logs()
    return data.to_dict(orient="records")
