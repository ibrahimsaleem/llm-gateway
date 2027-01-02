# llm-gateway

[![ci](https://github.com/ibrahimsaleem/llm-gateway/actions/workflows/ci.yml/badge.svg)](https://github.com/ibrahimsaleem/llm-gateway/actions/workflows/ci.yml)

**One front door for every LLM call.** An OpenAI-compatible gateway that routes to providers with automatic fallback, enforces per-app budgets and rate limits, caches repeats, and puts a security layer around every request: API-key auth, prompt-injection screening, PII redaction, an output canary check, and an audit log that never stores prompt text.

<img src="docs/diagram.png" alt="Request path through the gateway controls" width="600">

## Problem
Apps that call LLM providers directly each reinvent retries, spend caps and key handling, and nobody sees what leaves the building. A gateway makes those controls one place, and one place to audit.

## Architecture
```
app --Bearer key--> [ auth ] -> [ model allowlist ] -> [ rate limit ] -> [ daily budget ]
                       |
                       v
        [ injection screen (user text) ] -> [ PII redaction ] -> [ cache lookup ]
                       |                                              | hit -> return
                       v
        route alias -> provider 1 --fail/5xx/429/timeout--> provider 2 --> ...
             (circuit breaker per provider: open after N failures, half-open after cooldown)
                       |
                       v
        [ output canary check ] -> [ output PII redaction ] -> cache -> response
                       |
        every request: JSONL audit line (hashes + counts only) + Prometheus metrics
```

## Threat model
| Threat | Control | Notes |
|---|---|---|
| Unknown caller | Per-app API key, stored as SHA-256 only | 401 otherwise |
| Runaway cost / abuse | Token-bucket rate limit, daily USD budget, per-app model allowlist | 429 / 403 |
| PII leaving to a third-party provider | Regex + Luhn redaction on every message before the upstream call | Also applied to responses |
| Prompt injection in user or tool text | Pattern screen on non-system messages | Blocks with 400, never reaches upstream |
| System-prompt leakage | Output canary: configured canary strings in a response cause it to be withheld | You place the canary in your system prompt |
| Provider outage | Ordered fallback + circuit breaker | See measured failover below |
| Log leakage | Audit log stores prompt SHA, redaction counts, outcome, latency, cost: no raw text | Tested |

## Run it
```
uv venv && uv pip install -e ".[dev]"
.venv/bin/pytest -q                       # 23 tests
cp config.example.toml config.toml        # edit providers; the demo key is a published placeholder
.venv/bin/python -m llm_gateway config.toml
curl -s localhost:8080/v1/chat/completions -H "Authorization: Bearer demo-app-key-not-a-secret" \
  -H "content-type: application/json" -d '{"model":"chat","messages":[{"role":"user","content":"hi"}]}'
curl -s localhost:8080/metrics | head
.venv/bin/python bench/measure.py         # reproduces the table below
```
The backup provider in the example config is local Ollama, so you can try it with no paid key.

## Measured results
Run on a MacBook, 24 Dec 2026, against **local fake upstreams** (so provider latency is ~0 and the numbers isolate the gateway). Raw output: [`bench/results.json`](bench/results.json).

| Measurement | Result |
|---|---|
| Gateway overhead, 300 requests with a PII redaction each, loopback HTTP | p50 +0.69 ms (0.52 direct, 1.21 via gateway); p95 1.69 ms vs 0.65 ms |
| Live failover: kill the primary after request 20 of 40 | 40/40 succeeded; 20 served by primary, 20 by backup; first request after the kill 4.8 ms; breaker shown open in `/metrics` |
| PII redaction on a 12-positive / 12-negative synthetic set | recall 12/12, 0 false positives |
| Injection screen on 10 attacks / 10 benign prompts | 10/10 blocked, 0 false positives |
| Same screen on 3 obfuscated or translated attacks | **0/3 blocked** |

Read the last two rows with care: the sets are small and written by the author, so 100% means "the patterns do what they say", not "this catches real attackers". The 0/3 row is the honest ceiling of a regex screen.

## Limits
- No streaming responses (requests are forced non-streaming).
- Cache, rate limits, budgets and breaker state are in memory, per process. Redis-backed shared state is not built.
- Metrics are Prometheus only: no OpenTelemetry tracing, and no Grafana dashboard is shipped or verified.
- Cost is estimated from the provider's reported token total and a flat per-1k price.
- The injection screen is a pattern list, not a classifier. Treat it as a tripwire, not a defence.
- Not benchmarked against real providers: that needs paid keys, which this repo does not use.

MIT licensed.
