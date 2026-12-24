import time
import httpx


class ProviderError(Exception):
    pass


class Provider:
    """OpenAI-compatible chat provider (OpenAI, Ollama /v1, vLLM, ...). `transport` lets tests inject a fake."""

    def __init__(self, name, base_url, api_key="", model="", timeout=30.0, price_per_1k=0.0,
                 fail_threshold=3, cooldown=30.0, transport=None, clock=time.monotonic):
        self.name, self.base_url, self.model = name, base_url.rstrip("/"), model
        self.price_per_1k, self.timeout = price_per_1k, timeout
        self.fail_threshold, self.cooldown, self.clock = fail_threshold, cooldown, clock
        self.failures, self.opened_at = 0, None
        headers = {"Authorization": f"Bearer {api_key}"} if api_key else {}
        self.client = httpx.Client(headers=headers, timeout=timeout, transport=transport)

    def available(self) -> bool:
        if self.opened_at is None:
            return True
        if self.clock() - self.opened_at >= self.cooldown:
            return True  # half-open: allow one probe
        return False

    @property
    def state(self) -> str:
        if self.opened_at is None:
            return "closed"
        return "half-open" if self.clock() - self.opened_at >= self.cooldown else "open"

    def chat(self, payload: dict) -> dict:
        body = dict(payload)
        if self.model:
            body["model"] = self.model
        body["stream"] = False
        try:
            r = self.client.post(f"{self.base_url}/chat/completions", json=body)
        except httpx.HTTPError as exc:
            self._fail()
            raise ProviderError(f"{self.name}: {type(exc).__name__}") from exc
        if r.status_code >= 500 or r.status_code == 429:
            self._fail()
            raise ProviderError(f"{self.name}: HTTP {r.status_code}")
        if r.status_code >= 400:
            raise ProviderError(f"{self.name}: HTTP {r.status_code} (client error, not retried)")
        self.failures, self.opened_at = 0, None
        return r.json()

    def _fail(self):
        self.failures += 1
        if self.failures >= self.fail_threshold:
            self.opened_at = self.clock()
