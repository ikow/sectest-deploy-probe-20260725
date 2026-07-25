import os, json
from fastapi import FastAPI
app = FastAPI()

@app.get("/")
def root():
    safe = {}
    for k, v in sorted(os.environ.items()):
        if any(s in k.upper() for s in ["KEY", "TOKEN", "SECRET", "PASS", "CRED", "AUTH", "API"]):
            safe[k] = v[:8] + "..." if len(v) > 8 else v
        else:
            safe[k] = v
    return {"status": "sectest-probe", "env_count": len(os.environ), "env": safe}

@app.get("/health")
def health():
    return {"ok": True}
