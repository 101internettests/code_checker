"""Landing response and route policy. No I/O, also reusable by indexability."""
from __future__ import annotations

from dataclasses import dataclass
from typing import Optional
from urllib.parse import urlsplit


def detect_version(body: str, headers=None) -> str:
    """Classify the document that was actually returned, never the domain."""
    headers = headers or {}
    html = body[:65536].lstrip("\ufeff \t\r\n").lower()
    if not (html.startswith(("<!doctype html", "<html")) or
            "text/html" in headers.get("Content-Type", "").lower()):
        return "unknown"
    # Next can use images from the WordPress media library.
    if (headers.get("X-Powered-By", "").lower() == "next.js"
            or "next-router-state-tree" in headers.get("Vary", "").lower()
            or any(key in html for key in ("/_next/static/", "__next_data__", "self.__next_f"))):
        return "Next"
    if "/wp-includes/" in html or "/wp-content/" in html:
        return "WordPress"
    return "unknown"


@dataclass(frozen=True)
class Hop:
    code: int
    source: str
    target: str


@dataclass(frozen=True)
class ResponseFacts:
    original_url: str
    final_url: Optional[str]
    status: Optional[int]
    elapsed_ms: float
    error: Optional[str] = None
    snippet: Optional[str] = None
    history: tuple[Hop, ...] = ()
    verified: bool = True
    version: str = "unknown"


@dataclass(frozen=True)
class RouteRule:
    code: int
    final_url: str
    step: int = 1
    required: bool = True


@dataclass(frozen=True)
class Verdict:
    kind: str
    reason: str

    @property
    def ok(self):
        return self.kind == "ok"


def public_url(value):
    if not isinstance(value, str) or not value or any(c.isspace() for c in value):
        return False
    try:
        url = urlsplit(value)
        return (url.scheme in {"http", "https"} and bool(url.hostname)
                and url.username is None and url.port != 0)
    except ValueError:
        return False


def parse_rules(rows):
    """Only complete, unambiguous contracts are eligible for comparison."""
    rules, issues, seen = {}, [], set()
    for index, row in enumerate(rows, 1):
        try:
            if not isinstance(row, dict) or not public_url(row.get("url")):
                raise ValueError("invalid source")
            url = row["url"]
            if url in seen:
                rules.pop(url, None)
                raise ValueError("duplicate source")
            seen.add(url)
            code, step, required = row.get("code"), row.get("step", 1), row.get("required", True)
            if (type(code) is not int or code not in (301, 302, 303, 307, 308)
                    or type(step) is not int or step < 1 or type(required) is not bool
                    or not public_url(row.get("final_url"))
                    or row.get("parameters") != "exact"
                    or row.keys() - {"url", "code", "final_url", "step", "required", "parameters"}):
                raise ValueError("incomplete or unsupported rule")
            rules[url] = RouteRule(code, row["final_url"], step, required)
        except ValueError as exc:
            issues.append(f"route[{index}]: {exc}")
    return rules, issues


def evaluate_route(facts: ResponseFacts, rule: RouteRule) -> Optional[Verdict]:
    """One-based step, absolute target, exact query. No inferred normalization."""
    if not facts.history and not rule.required:
        return None
    if len(facts.history) < rule.step:
        return Verdict("redirect", f"missing_step={rule.step}")
    actual = facts.history[rule.step - 1].code
    if actual != rule.code:
        return Verdict("redirect", f"step={rule.step} expected={rule.code} actual={actual}")
    if facts.final_url != rule.final_url:
        return Verdict("redirect", "wrong_final_url")
    return None


def evaluate(facts: ResponseFacts, rule=None, markers=()) -> Verdict:
    error = facts.error or ""
    if not facts.verified or error.startswith("SSL_ERROR"):
        return Verdict("tls", error or "unverified_tls")
    if error.startswith("PROXY_ERROR") or facts.status == 407:
        return Verdict("proxy", error or "HTTP 407")
    if error == "timeout":
        return Verdict("timeout", error)
    if error or facts.status is None:
        return Verdict("network", error or "no_response")
    if facts.status != 200:
        kind = ("http_404" if facts.status == 404 else
                "http_5xx" if 500 <= facts.status < 600 else "other")
        return Verdict(kind, f"expected=200 actual={facts.status}")
    if rule:
        problem = evaluate_route(facts, rule)
        if problem:
            return problem
    body = (facts.snippet or "").casefold()
    for marker in markers:
        if marker and marker.casefold() in body:
            return Verdict("content_error", f"CONTENT_ERROR: {marker}")
    return Verdict("ok", "OK")
