import hashlib
import json

import httpx
import pytest
from fastapi.testclient import TestClient

from llm_gateway.app import create_app
from llm_gateway.audit import AuditLog
from llm_gateway.providers import Provider

KEY = "test-key"
H = {"Authorization": f"Bearer {KEY}"}


class Upstream:
    """Fake OpenAI-compatible upstream. mode: ok | 500 | timeout. Records bodies it received."""

    def __init__(self, name, mode="ok", reply="hello from {name}"):
        self.name, self.mode, self.reply, self.seen = name, mode, reply, []

    def handler(self, request: httpx.Request):
        self.seen.append(json.loads(request.content))
        if self.mode == "500":
            return httpx.Response(500, json={"error": "boom"})
        if self.mode == "timeout":
            raise httpx.ConnectTimeout("timeout")
        return httpx.Response(200, json={"choices": [{"message": {"role": "assistant", "content": self.reply.format(name=self.name)}}],
                                         "usage": {"total_tokens": 100}})


class Clock:
    def __init__(self):
        self.t = 1000.0

    def __call__(self):
        return self.t


def make(up_primary, up_backup, clock=None, cfg_extra=None, app_extra=None, **prov_kw):
    clock = clock or Clock()
    provs = {
        "primary": Provider("primary", "http://p", transport=httpx.MockTransport(up_primary.handler), price_per_1k=0.01, clock=clock, **prov_kw),
        "backup": Provider("backup", "http://b", transport=httpx.MockTransport(up_backup.handler), price_per_1k=0.0, clock=clock),
    }
    app_cfg = {"key_sha256": hashlib.sha256(KEY.encode()).hexdigest(), "rpm": 1000, "daily_usd": 100.0, "models": ["chat"], **(app_extra or {})}
    cfg = {"apps": {"demo": app_cfg}, "routes": {"chat": ["primary", "backup"]}, "security": {"canaries": ["CANARY-XYZ"]},
           "cache_ttl": 300, **(cfg_extra or {})}
    audit = AuditLog()
    app = create_app(cfg, providers=provs, audit=audit, clock=clock)
    return TestClient(app), audit, clock


def body(text="hi", **kw):
    return {"model": "chat", "messages": [{"role": "user", "content": text}], **kw}


@pytest.fixture
def ups():
    return Upstream("primary"), Upstream("backup")
