from contextlib import asynccontextmanager
from typing import Dict, Optional
from fastapi import FastAPI, Query
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field

from security.context import UserContext
from services.llm_gateway import process_prompt
from database.database import init_db, get_logs

# In-memory cache keyed by user_id:session_id:role (auto-hydrates from SQLite on miss)
USER_CONTEXTS: Dict[str, UserContext] = {}


@asynccontextmanager
async def lifespan(app: FastAPI):
    init_db()
    yield


app = FastAPI(
    title="PromptShield Context-Aware LLM Firewall API",
    version="2.0.0",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


class PromptRequest(BaseModel):
    prompt: str = Field(..., min_length=1, description="Any free-form user prompt")
    user_id: str = "student_01"
    session_id: str = "default_session"
    role: str = "student"
    rag_context: Optional[str] = None


def _get_or_create_context(req: PromptRequest) -> UserContext:
    ctx_key = f"{req.user_id}:{req.session_id}:{req.role}"
    if ctx_key not in USER_CONTEXTS:
        USER_CONTEXTS[ctx_key] = UserContext(
            user_id=req.user_id,
            session_id=req.session_id,
            role=req.role,
        )
    return USER_CONTEXTS[ctx_key]


@app.get("/")
def home():
    return {
        "status": "online",
        "service": "PromptShield Context-Aware LLM Firewall",
        "version": "2.0.0",
        "tiers": ["ALLOW", "WARN", "HIGH_RISK", "BLOCK"],
    }


@app.post("/scan")
def scan(request: PromptRequest):
    user_ctx = _get_or_create_context(request)

    # Runs full 5-stage pipeline: Input Risk -> Policy Enforcement -> LLM -> Output DLP -> SQLite Log
    result = process_prompt(
        prompt=request.prompt,
        user_context=user_ctx,
        rag_context=request.rag_context,
        persist_log=True,
    )

    return {
        "prompt": request.prompt,
        "session_id": request.session_id,
        "risk_score": result["risk_score"],
        "risk_rate": result["risk_rate"],
        "prompt_type": result["prompt_type"],   # normal | general | high_risk | blocked
        "decision": result["decision"],         # ALLOW | WARN | HIGH_RISK | BLOCK
        "intent": result["intent"],
        "reasons": result["reasons"],
        "response": result["response"],
        "was_redacted": result["was_redacted"],
        "dlp_findings": result["dlp_findings"],
        "trust_score": result["trust_score"],
        "latency_ms": result["latency_ms"],
        "context": user_ctx.get_context_summary(),
    }


@app.get("/logs")
def logs(
    limit: int = Query(default=100, ge=1, le=500),
    decision: Optional[str] = Query(default=None, description="Filter by ALLOW, WARN, HIGH_RISK, or BLOCK"),
):
    return get_logs(limit=limit, decision_filter=decision)
