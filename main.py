import asyncio
import json
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import List, Optional

from fastapi import FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from app.agent import SecurityAgent
from app.audit import init_audit_db, list_block_records
from app.config import get_zhipu_config
from app.guardrails_service import get_guardrails_status

STATIC_DIR = Path(__file__).parent / "static"
_executor = ThreadPoolExecutor(max_workers=4)

app = FastAPI(title="重保蓝队安全助手", version="1.0.0")
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

init_audit_db()

_agent: Optional[SecurityAgent] = None


def get_agent() -> SecurityAgent:
    global _agent
    if _agent is None:
        _agent = SecurityAgent()
    return _agent


def reset_agent():
    global _agent
    _agent = None


@app.on_event("startup")
def _load_agent():
    """启动时加载 Agent（威胁情报工具变更后需重启服务）。"""
    reset_agent()
    get_agent()


class ChatMessage(BaseModel):
    role: str
    content: str


class ChatRequest(BaseModel):
    message: str = Field(..., min_length=1, max_length=4000)
    history: List[ChatMessage] = Field(default_factory=list)
    operator: str = Field(default="", max_length=64)


class TokenUsage(BaseModel):
    prompt_tokens: int = 0
    completion_tokens: int = 0
    total_tokens: int = 0
    estimated: bool = False


class ChatResponse(BaseModel):
    reply: str
    tool_steps: List[dict]
    history: List[dict]
    progress: List[dict] = Field(default_factory=list)
    token_usage: TokenUsage = Field(default_factory=TokenUsage)
    threat_intel: Optional[dict] = None
    block_result: Optional[dict] = None


def _build_messages(req: ChatRequest) -> List[dict]:
    messages = [{"role": m.role, "content": m.content} for m in req.history]
    messages.append({"role": "user", "content": req.message})
    return messages


@app.get("/")
async def index():
    return FileResponse(STATIC_DIR / "index.html")


@app.get("/api/health")
async def health():
    cfg = get_zhipu_config()
    key = cfg.get("api_key", "")
    configured = bool(key) and not key.startswith("YOUR_")
    return {
        "status": "ok",
        "model": cfg["model"],
        "api_key_configured": configured,
        "guardrails": get_guardrails_status(),
    }


def _client_ip(request: Request) -> str:
    forwarded = request.headers.get("x-forwarded-for", "")
    if forwarded:
        return forwarded.split(",")[0].strip()
    if request.client:
        return request.client.host
    return ""


@app.get("/api/audit/blocks")
async def audit_blocks(limit: int = 50, operator: str = ""):
    return {"records": list_block_records(limit=limit, operator=operator)}


@app.post("/api/chat", response_model=ChatResponse)
async def chat(req: ChatRequest, request: Request):
    try:
        agent = get_agent()
    except ValueError as e:
        raise HTTPException(status_code=503, detail=str(e))

    messages = _build_messages(req)
    try:
        result = agent.chat(
            messages,
            operator=req.operator.strip(),
            client_ip=_client_ip(request),
        )
        return ChatResponse(**result)
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"智谱 AI 调用失败: {e}")


@app.post("/api/chat/stream")
async def chat_stream(req: ChatRequest, request: Request):
    try:
        agent = get_agent()
    except ValueError as e:
        raise HTTPException(status_code=503, detail=str(e))

    messages = _build_messages(req)
    operator = req.operator.strip()
    client_ip = _client_ip(request)
    loop = asyncio.get_event_loop()
    queue: asyncio.Queue = asyncio.Queue()

    def on_progress(event: dict):
        asyncio.run_coroutine_threadsafe(
            queue.put({"type": "progress", "data": event}),
            loop,
        )

    def run_agent():
        try:
            result = agent.chat(
                messages,
                on_progress=on_progress,
                operator=operator,
                client_ip=client_ip,
            )
            asyncio.run_coroutine_threadsafe(
                queue.put({"type": "done", "data": result}),
                loop,
            )
        except Exception as e:
            asyncio.run_coroutine_threadsafe(
                queue.put({"type": "error", "message": str(e)}),
                loop,
            )

    loop.run_in_executor(_executor, run_agent)

    async def event_generator():
        while True:
            item = await queue.get()
            yield f"data: {json.dumps(item, ensure_ascii=False, default=str)}\n\n"
            if item.get("type") in ("done", "error"):
                break

    return StreamingResponse(
        event_generator(),
        media_type="text/event-stream",
        headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
    )


app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")
