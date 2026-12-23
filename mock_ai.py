

from fastapi import FastAPI
from pydantic import BaseModel, Field

app = FastAPI(
    title="Sovereign Trust Layer Mock AI",
    version="0.2.0"
)

# Counts requests that actually reach the AI service.
AI_REQUEST_COUNT = 0


class GenerateRequest(BaseModel):
    prompt: str = Field(min_length=1, max_length=10000)


@app.get("/health")
async def health():
    return {
        "status": "ok",
        "service": "mock-ai"
    }


@app.get("/stats")
async def stats():
    return {
        "generate_requests": AI_REQUEST_COUNT
    }


@app.post("/generate")
async def generate(request: GenerateRequest):
    global AI_REQUEST_COUNT
    AI_REQUEST_COUNT += 1

    return {
        "response": (
            "Mock AI response: Your request passed "
            "the Sovereign AI Trust Layer. "
            f"Received {len(request.prompt)} characters."
        )
    }

