from prometheus_client import CollectorRegistry, Counter, Histogram, Gauge

registry = CollectorRegistry()
REQS = Counter("gateway_requests_total", "Requests by outcome", ["app", "outcome"], registry=registry)
UPSTREAM = Counter("gateway_upstream_total", "Upstream attempts", ["provider", "result"], registry=registry)
LAT = Histogram("gateway_request_seconds", "End-to-end request latency", ["outcome"], registry=registry,
                buckets=(.001, .0025, .005, .01, .025, .05, .1, .25, .5, 1, 2.5, 5, 10, 30))
REDACTIONS = Counter("gateway_redactions_total", "PII redactions", ["kind"], registry=registry)
BREAKER = Gauge("gateway_breaker_open", "1 if provider circuit is open", ["provider"], registry=registry)
