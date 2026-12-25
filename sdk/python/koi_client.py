"""Zero-dependency Python 3 client for the Koi v1 local API and KOI/2 preface."""

from __future__ import annotations

import json
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from typing import Any


class KoiApiError(RuntimeError):
    """Structured error returned by Koi's /v1/ API."""

    def __init__(self, status: int, code: str, message: str) -> None:
        super().__init__(f"Koi HTTP {status} ({code}): {message}")
        self.status = status
        self.code = code
        self.message = message


@dataclass(frozen=True)
class Koi2Preface:
    """Parsed KOI/2 member-identity preface line from a local member IPC stream."""

    kind: str  # "member" | "local"
    name: str
    caller_key_id: str | None = None
    target_key_id: str | None = None


def parse_koi2_preface(line: str) -> Koi2Preface | None:
    """Parses a single KOI/2 preface line emitted by Koi's local member listener."""
    parts = line.strip().split()
    if len(parts) == 3 and parts[0] == "KOI/2" and parts[1] == "LOCAL":
        return Koi2Preface(kind="local", name=parts[2])
    if len(parts) == 5 and parts[0] == "KOI/2" and parts[1] == "MEMBER":
        if len(parts[3]) == 64 and len(parts[4]) == 64:
            return Koi2Preface(
                kind="member",
                name=parts[2],
                caller_key_id=parts[3],
                target_key_id=parts[4],
            )
    return None


class KoiClient:
    """Thin loopback HTTP client for a local Koi daemon (never uses OS HTTP proxies)."""

    def __init__(
        self,
        base_url: str = "http://127.0.0.1:5641",
        token: str | None = None,
        timeout: float = 10.0,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.token = token
        self.timeout = timeout
        self._opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

    def _request(self, method: str, path: str, body: Any | None = None) -> bytes:
        headers: dict[str, str] = {}
        data: bytes | None = None
        if body is not None:
            data = json.dumps(body).encode("utf-8")
            headers["Content-Type"] = "application/json"
        if self.token:
            headers["Authorization"] = f"Bearer {self.token}"
        req = urllib.request.Request(
            f"{self.base_url}{path}", data=data, headers=headers, method=method
        )
        try:
            with self._opener.open(req, timeout=self.timeout) as resp:
                return resp.read()
        except urllib.error.HTTPError as exc:
            raw = exc.read().decode("utf-8", errors="replace")
            try:
                parsed = json.loads(raw)
                code = str(parsed.get("code") or "http_error")
                msg = str(parsed.get("error") or raw)
            except Exception:
                code, msg = "http_error", raw
            raise KoiApiError(exc.code, code, msg) from exc

    def status(self) -> dict[str, Any]:
        return json.loads(self._request("GET", "/v1/status"))

    def metrics_text(self) -> str:
        return self._request("GET", "/metrics").decode("utf-8")

    def query(
        self,
        source: str,
        output: str = "rows",
        query: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        return json.loads(
            self._request(
                "POST",
                "/v1/query",
                {"source": source, "output": output, "query": query or {}},
            )
        )

    def replace_offers(self, owner: str, offers: list[dict[str, Any]]) -> dict[str, Any]:
        return json.loads(
            self._request("PUT", "/v1/offers", {"owner": owner, "offers": offers})
        )

    def explain(self, target: str) -> dict[str, Any]:
        encoded = urllib.parse.quote(target, safe="")
        return json.loads(self._request("GET", f"/v1/explain/{encoded}"))

    def ssh_ca(self) -> dict[str, Any]:
        return json.loads(self._request("GET", "/v1/certmesh/ssh/ca"))

    def crl_pem(self) -> str:
        return self._request("GET", "/v1/certmesh/crl").decode("utf-8")
