import hashlib
import json
import time
import uuid
from datetime import datetime, timezone

from fastapi import FastAPI, Request
from starlette.concurrency import run_in_threadpool
from fastapi.responses import JSONResponse, Response
from prometheus_client import generate_latest, CONTENT_TYPE_LATEST

from . import metrics
from .audit import AuditLog, sha
from .limits import Budget, Cache, RateLimiter
from .providers import Provider, ProviderError
from .security import canary_leaked, injection_hits, redact


def _err(status, code, msg, rid):
    return JSONResponse({"error": {"code": code, "message": msg, "request_id": rid}}, status_code=status)


def create_app(cfg: dict, providers: dict | None = None, audit: AuditLog | None = None,
               clock=time.monotonic) -> FastAPI:
    """cfg: {apps: {name: {key_sha256, rpm, daily_usd, models}}, routes: {alias: [provider names]},
             providers: {name: {...}}, security: {...}, cache_ttl}"""
    app = FastAPI(title="llm-gateway")
    sec = {"redact": True, "block_injection": True, "canaries": [], "redact_output": True, **cfg.get("security", {})}
    provs = providers or {n: Provider(n, **{**p, "clock": clock}) for n, p in cfg["providers"].items()}
    limiter, budget = RateLimiter(clock), Budget()
    cache = Cache(ttl=cfg.get("cache_ttl", 300), clock=clock)
    audit = audit or AuditLog(cfg.get("audit_path"))
    keys = {a["key_sha256"]: (name, a) for name, a in cfg["apps"].items()}
    app.state.audit, app.state.providers = audit, provs

    @app.get("/healthz")
    def health():
        return {"ok": True, "providers": {n: p.state for n, p in provs.items()}}

    @app.get("/metrics")
    def prom():
        for n, p in provs.items():
            metrics.BREAKER.labels(n).set(1 if p.state == "open" else 0)
        return Response(generate_latest(metrics.registry), media_type=CONTENT_TYPE_LATEST)

    @app.post("/v1/chat/completions")
    async def chat(request: Request):
        t0, rid = time.perf_counter(), uuid.uuid4().hex[:12]
        rec = {"request_id": rid}

        def done(outcome, resp, app_name="-", **extra):
            metrics.REQS.labels(app_name, outcome).inc()
            metrics.LAT.labels(outcome).observe(time.perf_counter() - t0)
            audit.write(app=app_name, outcome=outcome, ms=round((time.perf_counter() - t0) * 1000, 2), **rec, **extra)
            return resp

        auth = request.headers.get("authorization", "")
        digest = hashlib.sha256(auth.removeprefix("Bearer ").strip().encode()).hexdigest()
        found = keys.get(digest)
        if not found:
            return done("unauthorized", _err(401, "unauthorized", "missing or invalid API key", rid))
        name, a = found
        try:
            body = await request.json()
            msgs = body["messages"]
            assert isinstance(msgs, list) and msgs
        except Exception:
            return done("bad_request", _err(400, "bad_request", "body must be JSON with a non-empty messages list", rid), name)
        alias = body.get("model", "")
        if a.get("models") and alias not in a["models"]:
            return done("forbidden_model", _err(403, "forbidden_model", f"model {alias!r} not allowed for this app", rid), name)
        if alias not in cfg["routes"]:
            return done("unknown_model", _err(404, "unknown_model", f"no route for {alias!r}", rid), name)
        if not limiter.allow(name, a.get("rpm", 60)):
            return done("rate_limited", _err(429, "rate_limited", "rate limit exceeded", rid), name)
        day = datetime.now(timezone.utc).strftime("%Y-%m-%d")
        if budget.over(name, day, a.get("daily_usd", 1e9)):
            return done("budget_exceeded", _err(429, "budget_exceeded", "daily budget exhausted", rid), name)

        # Security layer, input side. Only user/tool-supplied text is screened for injection;
        # the app's own system message is trusted.
        redactions = {}
        clean = []
        for m in msgs:
            c = m.get("content")
            if isinstance(c, str):
                if m.get("role") != "system":
                    hits = injection_hits(c)
                    if hits and sec["block_injection"]:
                        rec["injection"] = hits
                        return done("blocked_injection", _err(400, "blocked_injection", "request blocked by prompt-injection screen", rid), name)
                if sec["redact"]:
                    c, cnt = redact(c)
                    for k, v in cnt.items():
                        redactions[k] = redactions.get(k, 0) + v
                        metrics.REDACTIONS.labels(k).inc(v)
                m = {**m, "content": c}
            clean.append(m)
        payload = {**body, "messages": clean}
        rec["prompt_sha"], rec["redactions"] = sha(json.dumps(clean, sort_keys=True)), redactions

        ckey = sha(json.dumps({k: payload.get(k) for k in ("model", "messages", "temperature", "max_tokens")}, sort_keys=True))
        cached = cache.get(ckey)
        if cached is not None:
            return done("cache_hit", JSONResponse(cached, headers={"x-gateway-cache": "hit", "x-request-id": rid}), name, provider="cache")

        errors = []
        for pname in cfg["routes"][alias]:
            p = provs[pname]
            if not p.available():
                errors.append(f"{pname}: circuit open")
                metrics.UPSTREAM.labels(pname, "skipped_open").inc()
                continue
            try:
                resp = await run_in_threadpool(p.chat, payload)
            except ProviderError as exc:
                errors.append(str(exc))
                metrics.UPSTREAM.labels(pname, "error").inc()
                continue
            metrics.UPSTREAM.labels(pname, "ok").inc()
            text = (resp.get("choices") or [{}])[0].get("message", {}).get("content") or ""
            leaked = canary_leaked(text, sec["canaries"])
            if leaked:
                rec["canary_leak"] = len(leaked)
                return done("blocked_output_canary", _err(502, "blocked_output", "response withheld: it contained a protected canary", rid), name, provider=pname)
            if sec["redact_output"] and text:
                clean_text, cnt = redact(text)
                if cnt:
                    resp["choices"][0]["message"]["content"] = clean_text
                    rec["output_redactions"] = cnt
            usage = resp.get("usage", {}).get("total_tokens") or (len(json.dumps(clean)) + len(text)) // 4
            usd = usage / 1000 * p.price_per_1k
            budget.add(name, day, usd)
            cache.put(ckey, resp)
            return done("ok", JSONResponse(resp, headers={"x-gateway-provider": pname, "x-request-id": rid}), name,
                        provider=pname, tokens=usage, usd=round(usd, 6), attempts=len(errors) + 1)
        return done("all_providers_failed", _err(502, "all_providers_failed", "; ".join(errors), rid), name, errors=errors)

    return app
