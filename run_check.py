from __future__ import annotations

import hashlib
import html
import json
import logging
import os
import random
import re
import socket
import ssl
import time
from collections import Counter, defaultdict
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Dict, List, Optional, Tuple
from urllib.parse import urljoin, urlsplit, urlunsplit
from zoneinfo import ZoneInfo

import pandas as pd
import requests
import tldextract
from dotenv import load_dotenv


from landing_policy import Hop, ResponseFacts, Verdict, detect_version, evaluate, parse_rules, public_url

# Use the package's bundled suffix list; grouping must not make network requests.
extract_domain = tldextract.TLDExtract(suffix_list_urls=(), cache_dir=None)

# --------------- Configuration ---------------
DEFAULT_TIMEOUT_SECONDS = 20
DEFAULT_TZ = os.environ.get("TZ", "Europe/Moscow")


# --------------- Logging ---------------
LOGS_DIR = os.path.join(os.path.dirname(__file__), "logs")
logger = logging.getLogger(__name__)
_PROXY_MISSING_ENV_LOGGED = False
ERROR_ALERT_MENTION = "@Vlados_DudeQA_bot"


# --------------- Env ---------------
def load_config() -> dict:
    # Do NOT override existing env (e.g., Jenkins), local .env only fills missing values
    load_dotenv(override=False)

    config = {
        "urls_file": os.getenv("URLS_FILE", ""),
        "url_column_name": os.getenv("URL_COLUMN_NAME", "url"),
        "timeout_seconds": int(os.getenv("TIMEOUT_SECONDS", str(DEFAULT_TIMEOUT_SECONDS))),
        "policy_file": os.getenv("MONITOR_POLICY_FILE", "").strip(),
        "results_file": os.getenv("MONITOR_RESULTS_FILE", os.path.join(LOGS_DIR, "results.jsonl")),
        "build": os.getenv("BUILD_NUMBER", "local"),
        "build_url": os.getenv("BUILD_URL", ""),
        "environment": os.getenv("MONITOR_ENV", "unspecified"),
        "bot_token": os.getenv("BOT_TOKEN", ""),
        "chat_id": os.getenv("CHAT_ID", ""),
        "use_telegram_proxy": os.getenv("USE_TELEGRAM_PROXY", "false").lower() in {"1", "true", "yes"},
        "telegram_proxy_url": os.getenv("TELEGRAM_PROXY_URL", "").strip(),
        "telegram_proxy_auth_secret": os.getenv("TELEGRAM_PROXY_AUTH_SECRET", "").strip(),
        "telegram_proxy_creds": os.getenv("TELEGRAM_PROXY_CREDS", "").strip(),
        "telegram_proxy_timeout_sec": os.getenv("TELEGRAM_PROXY_TIMEOUT_SEC", "15").strip(),
        "alerts_enabled": os.getenv("ALERTS_ENABLED", "true").lower() in {"1", "true", "yes"},
        "timezone": os.getenv("TZ", DEFAULT_TZ),
        # отправлять ли сообщение об успешной проверке
        "success_alerts_enabled": os.getenv("SUCCESS_ALERTS_ENABLED", "true").lower() in {"1", "true", "yes"},
        # путь до stats.json (если задан, пишем сводку)
        "stats_file": os.getenv("STATS_FILE", "").strip(),
        # путь для хранения состояния алертов между прогонами
        "alert_state_file": os.getenv("ALERT_STATE_FILE", "").strip(),
        # Proxy settings: enable and provide comma/semicolon/newline-separated list of full proxy URLs
        # Example item: http://USER:PASS@185.126.86.225:8000
        "proxies_enabled": os.getenv("PROXIES_ENABLED", "false").lower() in {"1", "true", "yes"},
        "proxy_urls_raw": os.getenv("PROXY_URLS", ""),
        # Percentage (0..100) of requests to send directly (without proxy) when proxies are enabled
        "proxy_direct_percent": os.getenv("PROXY_DIRECT_PERCENT", "0"),
        # Registrable domains that must always bypass proxies, separated by comma/semicolon/newline
        "proxy_bypass_domains_raw": os.getenv("PROXY_BYPASS_DOMAINS", ""),
        # Retry through the next configured proxy after a failed request.
        "proxy_fallback_enabled": os.getenv("PROXY_FALLBACK_ENABLED", "true").lower() in {"1", "true", "yes"},
        # Content validation: treat 200 responses as errors if body contains any of these substrings
        # Example: "Fatal error;Uncaught Exception"
        "content_error_substrings_raw": os.getenv("CONTENT_ERROR_SUBSTRINGS", "Fatal error")
    }

    # Normalize proxy URLs list
    raw_list = config.get("proxy_urls_raw", "")
    if raw_list:
        # split by common separators and strip blanks
        parts = []
        for sep in ["\n", ";", ",", " "]:
            if sep in raw_list:
                raw_list = raw_list.replace(sep, "\n")
        parts = [p.strip() for p in raw_list.split("\n") if p.strip()]
    else:
        parts = []
    config["proxy_urls"] = parts

    # Normalize direct percent
    try:
        direct_percent = int(str(config.get("proxy_direct_percent", "0")).strip())
    except Exception:
        direct_percent = 0
    if direct_percent < 0:
        direct_percent = 0
    if direct_percent > 100:
        direct_percent = 100
    config["proxy_direct_percent"] = direct_percent

    raw_bypass = str(config.get("proxy_bypass_domains_raw", ""))
    for sep in ["\n", ";", ",", " "]:
        if sep in raw_bypass:
            raw_bypass = raw_bypass.replace(sep, "\n")
    config["proxy_bypass_domains"] = sorted({
        domain.strip().lower()
        for domain in raw_bypass.split("\n")
        if domain.strip()
    })

    # Parse content error substrings list
    raw_content = str(config.get("content_error_substrings_raw", "")).strip()
    if raw_content:
        tmp = raw_content
        for sep in ["\n", ";", ","]:
            if sep in tmp:
                tmp = tmp.replace(sep, "\n")
        content_list = [p.strip() for p in tmp.split("\n") if p.strip()]
    else:
        content_list = []
    config["content_error_substrings"] = content_list

    try:
        config["telegram_proxy_timeout_sec"] = float(config.get("telegram_proxy_timeout_sec", "15"))
    except Exception:
        config["telegram_proxy_timeout_sec"] = 15.0

    try:
        logger.info(
            "Config: ALERTS_ENABLED=%s SUCCESS_ALERTS_ENABLED=%s USE_TELEGRAM_PROXY=%s PROXY_FALLBACK_ENABLED=%s PROXY_BYPASS_DOMAINS=%s",
            config["alerts_enabled"],
            config.get("success_alerts_enabled", True),
            config.get("use_telegram_proxy", False),
            config.get("proxy_fallback_enabled", False),
            ",".join(config.get("proxy_bypass_domains", [])) or "-",
        )
    except Exception:
        pass

    return config


# --------------- Helpers ---------------
def now_local_str(tz_name: str) -> str:
    dt = datetime.now(ZoneInfo(tz_name)).replace(microsecond=0)
    return dt.strftime("%d.%m.%Y %H:%M")


def stats_day(tz_name: str) -> str:
    dt = datetime.now(ZoneInfo(tz_name))
    return dt.strftime("%Y-%m-%d")


def format_duration(seconds: float) -> str:
    total_seconds = int(round(seconds))
    hours = total_seconds // 3600
    minutes = (total_seconds % 3600) // 60
    secs = total_seconds % 60
    return f"{hours:02d}:{minutes:02d}:{secs:02d}"


def extract_site_domain(url: str) -> Tuple[str, str]:
    """
    Returns (site_base_domain, host).
    site_base_domain is registrable domain like example.com
    host is hostname like moskva.example.com
    """
    parsed = extract_domain(url)
    return (f"{parsed.domain}.{parsed.suffix}" if parsed.suffix else parsed.domain), urlsplit(url).hostname


def _proxy_config(proxy_url: str) -> Dict[str, str]:
    # Provide same proxy for http and https schemes
    return {"http": proxy_url, "https": proxy_url}


def _select_proxy(proxy_urls: List[str], index: int = 0) -> Optional[Dict[str, str]]:
    """Return a proxy by configured order, without randomly reusing one."""
    if not proxy_urls or index < 0 or index >= len(proxy_urls):
        return None
    return _proxy_config(proxy_urls[index])


def _should_use_direct(direct_percent: int) -> bool:
    if direct_percent <= 0:
        return False
    if direct_percent >= 100:
        return True
    return (random.random() * 100.0) < float(direct_percent)


# --------------- Alert State (persistent) ---------------
def _state_key(site: str, page: Optional[str], error_type: str) -> str:
    page_part = page or ""
    return f"{site}||{page_part}||{error_type}"


def load_alert_state(path: str) -> Dict[str, dict]:
    if not path:
        return {}
    try:
        if not os.path.exists(path):
            return {}
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
            return data if isinstance(data, dict) else {}
    except Exception as e:
        logger.error("Failed to load alert state %s: %s", path, e)
        return {}


def save_alert_state(path: str, state: Dict[str, dict]):
    if not path:
        return
    try:
        p = Path(path)
        if p.parent and not p.parent.exists():
            p.parent.mkdir(parents=True, exist_ok=True)
        tmp = p.with_name(p.name + ".tmp")
        tmp.write_text(json.dumps(state, ensure_ascii=False, indent=2), encoding="utf-8")
        tmp.replace(p)
    except Exception as e:
        logger.error("Failed to save alert state %s: %s", path, e)


def should_notify(consecutive_runs: int, last_step: int) -> Tuple[bool, Optional[int]]:
    # Notify on thresholds 1,4,12,50
    thresholds = [1, 4, 12, 50]
    for t in thresholds:
        if consecutive_runs == t and last_step < t:
            return True, t
    return False, None


# --------------- SSL Check ---------------
def check_ssl_valid(domain: str, timeout: int = 30) -> Tuple[bool, Optional[str]]:
    """Check SSL certificate validity for a domain on 443.
    Returns (is_valid, detail_message).
    """
    context = ssl.create_default_context()
    try:
        with socket.create_connection((domain, 443), timeout=timeout) as sock:
            with context.wrap_socket(sock, server_hostname=domain) as ssock:
                cert = ssock.getpeercert()
                if not cert:
                    return False, "SSL_CERT_ERROR: сертификат не получен"
                # The default SSL context verifies expiry, trust and host identity.
                return True, None
    except ssl.SSLCertVerificationError as e:
        return False, f"SSL_CERT_ERROR: ошибка верификации сертификата: {e}"
    except Exception as e:
        return False, f"SSL_CONNECTION_ERROR: {e}"


def is_certificate_error(detail: Optional[str]) -> bool:
    """Return true only for a certificate-specific SSL failure."""
    if not detail:
        return False
    return detail.startswith(("SSL_CERT_ERROR:", "SSL_CERT_EXPIRED:"))


# --------------- HTTP Request ---------------
def request_with_timing(url, timeout, verify_ssl=True, proxies=None) -> ResponseFacts:
    start = time.perf_counter()
    response = None
    error = None
    try:
        response = requests.get(url, timeout=timeout, allow_redirects=True,
                                verify=verify_ssl, proxies=proxies)
    except requests.exceptions.TooManyRedirects as exc:
        response, error = exc.response, "REDIRECT_LOOP"
    except requests.Timeout:
        error = "timeout"
    except requests.exceptions.SSLError:
        error = "SSL_ERROR"
    except requests.exceptions.ProxyError:
        error = "PROXY_ERROR"
    except requests.exceptions.ConnectionError as exc:
        detail = str(exc).lower()
        if any(s in detail for s in ("name or service not known", "nodename nor servname",
                                     "temporary failure in name resolution", "getaddrinfo failed",
                                     "failed to resolve")):
            error = "DNS_ERROR"
        elif "connection refused" in detail:
            error = "CONNECTION_REFUSED"
        elif "connection reset" in detail or "reset by peer" in detail:
            error = "CONNECTION_RESET"
        else:
            error = "CONNECTION_ERROR"
    except requests.RequestException:
        error = "REQUEST_ERROR"

    elapsed = (time.perf_counter() - start) * 1000
    if response is None:
        return ResponseFacts(url, None, None, elapsed, error, verified=verify_ssl)
    history = tuple(Hop(r.status_code, r.url, urljoin(r.url, r.headers["Location"]))
                    for r in response.history)
    body = response.text
    version = detect_version(body, response.headers)
    return ResponseFacts(url, response.url, response.status_code, elapsed, error,
                         body[:8192], history, verify_ssl, version)


# --------------- Telegram ---------------
def _env_bool(name: str, default: bool = False) -> bool:
    raw = os.getenv(name)
    if raw is None:
        return default
    return raw.strip().lower() in {"1", "true", "yes", "y", "on"}


def send_telegram_message(
    bot_token: str,
    chat_id: str,
    text: str,
    *,
    use_telegram_proxy: Optional[bool] = None,
    telegram_proxy_url: Optional[str] = None,
    telegram_proxy_auth_secret: Optional[str] = None,
    telegram_proxy_creds: Optional[str] = None,
    telegram_proxy_timeout_sec: Optional[float] = None,
):
    global _PROXY_MISSING_ENV_LOGGED

    # Mention the QA owner only for error alerts, not for recovery or success messages.
    if ("❌" in text or "[CRITICAL]" in text) and ERROR_ALERT_MENTION not in text:
        text = f"{ERROR_ALERT_MENTION}\n{text}"

    use_proxy = _env_bool("USE_TELEGRAM_PROXY", False) if use_telegram_proxy is None else bool(use_telegram_proxy)
    if telegram_proxy_timeout_sec is None:
        try:
            timeout = float(os.getenv("TELEGRAM_PROXY_TIMEOUT_SEC", "15"))
        except Exception:
            timeout = 15.0
    else:
        timeout = float(telegram_proxy_timeout_sec)

    if use_proxy:
        proxy_url = (telegram_proxy_url or os.getenv("TELEGRAM_PROXY_URL") or "").strip()
        auth_secret = (telegram_proxy_auth_secret or os.getenv("TELEGRAM_PROXY_AUTH_SECRET") or "").strip()
        creds = (telegram_proxy_creds or os.getenv("TELEGRAM_PROXY_CREDS") or "").strip()

        missing = []
        if not proxy_url:
            missing.append("TELEGRAM_PROXY_URL")
        if not auth_secret:
            missing.append("TELEGRAM_PROXY_AUTH_SECRET")
        if not creds:
            missing.append("TELEGRAM_PROXY_CREDS")

        if missing:
            if not _PROXY_MISSING_ENV_LOGGED:
                logger.error("Telegram proxy missing required env vars: %s", ", ".join(missing))
                _PROXY_MISSING_ENV_LOGGED = True
            return

        try:
            resp = requests.post(
                proxy_url,
                headers={
                    "Content-Type": "application/json",
                    "X-Authentication": auth_secret,
                },
                json={
                    "title": html.escape("Runtime alert"),
                    "text": html.escape(text),
                    "creds": creds,
                    "parse_mode": "HTML",
                    "disable_notification": False,
                },
                timeout=timeout,
            )
            if not resp.ok:
                logger.error("Telegram proxy error: status=%s", resp.status_code)
            return
        except requests.Timeout:
            logger.error("Telegram proxy timeout after %ss", timeout)
            return
        except requests.RequestException as e:
            logger.error("Telegram proxy transport error: %s", type(e).__name__)
            return
        except Exception as e:
            logger.error("Telegram proxy unexpected error: %s", type(e).__name__)
            return

    if not bot_token or not chat_id:
        logger.warning("Telegram not configured: BOT_TOKEN/CHAT_ID missing")
        return
    try:
        resp = requests.post(
            f"https://api.telegram.org/bot{bot_token}/sendMessage",
            json={"chat_id": chat_id, "text": text},
            timeout=10
        )
        if not resp.ok:
            logger.error("Telegram API error: status=%s", resp.status_code)
    except Exception as e:
        logger.error("Failed to send Telegram message: %s", type(e).__name__)


# --------------- Core Logic ---------------
# Removed from monitoring even if the external Jenkins workbook is stale.
RETIRED_HOSTS = frozenset({
    "beeline-home.online",
    "beelline-internet.ru",
    "internet-mts-home.online",
    "rt-internet.online",
    "rtk-home-internet.ru",
    "rtk-internet.online",
})


def retired_landing(url: str) -> bool:
    try:
        host = (urlsplit(url).hostname or "").lower().rstrip(".")
    except ValueError:
        return False  # Malformed URLs must remain visible in the existing diagnostics.
    return any(host == root or host.endswith("." + root) for root in RETIRED_HOSTS)


def read_url_list(file_path: str, url_column_name: str) -> List[str]:
    if not os.path.exists(file_path):
        raise FileNotFoundError(f"URLS file not found: {file_path}")
    df = pd.read_excel(file_path)
    cols_lower = {c.lower(): c for c in df.columns}
    col = cols_lower.get(url_column_name.lower()) or cols_lower.get("url")
    if not col:
        # Fallback to first column
        col = df.columns[0]
    urls = [str(u).strip() for u in df[col].dropna().tolist() if str(u).strip()]
    active = [url for url in urls if not retired_landing(url)]
    logger.info("Excluded retired landing URLs: %d", len(urls) - len(active))
    return active


def group_urls_by_site(urls: List[str]) -> Dict[str, List[str]]:
    groups: Dict[str, List[str]] = {}
    for u in urls:
        site, _ = extract_site_domain(u)
        if not site:
            continue
        groups.setdefault(site, []).append(u)
    return groups


@dataclass(frozen=True)
class Attempt:
    path: str
    facts: ResponseFacts
    verdict: Verdict


@dataclass(frozen=True)
class Page:
    url: str
    attempts: tuple
    selected: int
    comparison: str = ""

    @property
    def result(self):
        return self.attempts[self.selected]


WP_ATTEMPTS = 8


def same_page(url, final_url):
    """Allow HTTPS upgrades and a canonical trailing slash, never a different city."""
    if not final_url:
        return False
    src, dst = urlsplit(url), urlsplit(final_url)
    return (src.netloc == dst.netloc and src.query == dst.query
            and src.path.rstrip("/") == dst.path.rstrip("/")
            and (src.scheme == dst.scheme or (src.scheme, dst.scheme) == ("http", "https")))


def check_page(url, site, cfg):
    bypass = site.lower() in cfg.get("proxy_bypass_domains", [])
    proxies = cfg.get("proxy_urls", [])
    direct = (bypass or not cfg.get("proxies_enabled") or not proxies
              or _should_use_direct(cfg.get("proxy_direct_percent", 0)))
    primary = None if direct else 0
    rule = cfg.get("routes", {}).get(url)

    def attempt(index):
        path = "direct" if index is None else f"proxy-{index + 1}"
        proxy = None if index is None else _select_proxy(proxies, index)
        facts = request_with_timing(url, cfg["timeout_seconds"], verify_ssl=True, proxies=proxy)
        return Attempt(path, facts, evaluate(facts, rule, cfg.get("content_error_substrings", [])))

    def next_missing(item):
        return (item.facts.version == "Next" and item.verdict.kind == "http_404"
                and not rule and same_page(url, item.facts.final_url))

    def compare_wordpress(attempts, index):
        # requests.get creates a clean session on every call. Check the exact URL,
        # never the homepage, and do not count a different page as confirmation.
        for _ in range(WP_ATTEMPTS):
            current = attempt(index)
            attempts.append(current)
            f = current.facts
            if current.verdict.kind not in {"ok", "http_404"}:
                break  # TLS, HTTP 5xx, content and transport errors stay visible.
            if f.version == "WordPress" and same_page(url, f.final_url):
                comparison = "next_404_wp_200" if current.verdict.ok else "both_404"
                return Page(url, tuple(attempts), len(attempts) - 1, comparison)
        else:
            return Page(url, tuple(attempts), len(attempts) - 1, "wp_unconfirmed")
        return Page(url, tuple(attempts), len(attempts) - 1)

    first = attempt(primary)
    if next_missing(first):
        return compare_wordpress([first], primary)
    fallback = 0 if direct else 1
    if first.verdict.ok or bypass or not cfg.get("proxy_fallback_enabled") or fallback >= len(proxies):
        return Page(url, (first,), 0)
    second = attempt(fallback)
    # A different version cannot disprove a WordPress 404.
    if first.verdict.kind == "http_404" and first.facts.version == "WordPress" and second.facts.version == "Next":
        comparison = "both_404" if next_missing(second) else ""
        if second.verdict.ok or comparison:
            return Page(url, (first, second), 0, comparison)
    if next_missing(second) and first.verdict.kind in {"network", "timeout", "proxy"}:
        return compare_wordpress([first, second], fallback)
    keep_first = first.verdict.kind == "tls" or second.verdict.kind == "proxy" or next_missing(second)
    if second.verdict.kind in {"network", "timeout"} and first.verdict.kind != "proxy":
        keep_first = True
    return Page(url, (first, second), 0 if keep_first else 1)


def display_url(url):
    if not url:
        return None
    parts = urlsplit(url)
    path = re.sub(r"\+?\d{10,}", "[masked]", parts.path)
    return urlunsplit((parts.scheme, parts.netloc.rsplit("@", 1)[-1], path,
                       "masked" if parts.query else "", ""))


def case_id(url):
    return hashlib.sha256(url.encode()).hexdigest()[:20]


def page_record(page, cfg):
    rule = cfg.get("routes", {}).get(page.url)
    expected = {"status": 200}
    if rule:
        expected.update(step=rule.step, code=rule.code, required=rule.required,
                        final_url=display_url(rule.final_url), parameters="exact")
    attempts = []
    for attempt in page.attempts:
        f = attempt.facts
        attempts.append({
            "path": attempt.path, "version": f.version, "ms": round(f.elapsed_ms), "status": f.status,
            "final_url": display_url(f.final_url), "result": attempt.verdict.kind,
            "reason": attempt.verdict.reason,
            "history": [{"code": h.code, "from": display_url(h.source),
                         "to": display_url(h.target)} for h in f.history],
        })
    return {"case_id": case_id(page.url), "url": display_url(page.url), "expected": expected,
            "attempts": attempts, "selected": page.selected, "version": page.result.facts.version,
            "comparison": page.comparison or None,
            "result": page.comparison if page.comparison == "wp_unconfirmed" else page.result.verdict.kind}


def record(cfg, stage, data):
    item = {"stage": stage, "build": cfg.get("build", "local"),
            "environment": cfg.get("environment", "unspecified"), **data}
    line = json.dumps(item, ensure_ascii=False)
    logger.info("MONITOR %s", line)
    if cfg.get("results_file"):
        try:
            with open(cfg["results_file"], "a", encoding="utf-8") as out:
                out.write(line + "\n")
        except OSError as exc:
            logger.error("Results write failed: %s", type(exc).__name__)
            cfg.update(results_file="", report_error=True)


@dataclass
class CertificateGroup:
    name: str
    hosts: set
    representative: Optional[str]
    status: str = "skipped"
    reason: str = ""


def certificate_groups(site, urls, cfg):
    hosts = {urlsplit(u).hostname for u in urls if urlsplit(u).scheme == "https"}
    configured = cfg.get("ssl_groups", {}).get(site)
    if cfg.get("policy_invalid"):
        return [CertificateGroup(site, hosts, None, reason="invalid_policy")] if hosts else []
    if configured is None:
        if not hosts:
            return []
        # Preserve site grouping unless independent certificates are explicitly mapped.
        # Prefer a stable subdomain. Never synthesize a root or www outside the registry.
        representative = min(hosts, key=lambda host: (host == site, host))
        return [CertificateGroup(site, hosts, representative)]
    remaining = hosts.copy()
    groups = []
    for name, spec in configured.items():
        members = hosts.intersection(spec["hosts"])
        remaining -= members
        rep = spec.get("representative")
        if not rep and members == {site}:
            rep = site
        reason = ("missing_representative" if not rep else
                  "representative_not_in_registry" if rep not in members else "")
        groups.append(CertificateGroup(name, members, rep, reason=reason))
    if remaining:
        groups.append(CertificateGroup("unmapped", remaining, None, reason="unmapped_hosts"))
    return groups


def probe_groups(groups, cfg):
    for group in groups:
        if group.reason:
            continue
        try:
            ok, detail = check_ssl_valid(group.representative, timeout=cfg["timeout_seconds"])
        except OSError:
            ok, detail = False, "SSL_CONNECTION_ERROR"
        group.status = "ok" if ok else "tls" if is_certificate_error(detail) else "unavailable"
        group.reason = (detail or "").split(":", 1)[0]


def load_policy(cfg):
    path = cfg.get("policy_file")
    if not path:
        return
    with open(path, encoding="utf-8-sig") as f:
        data = json.load(f)
    if (not isinstance(data, dict) or data.keys() - {"routes", "ssl_groups"}
            or not isinstance(data.get("routes", []), list)
            or not isinstance(data.get("ssl_groups", {}), dict)):
        raise ValueError("Invalid monitoring policy")
    cfg["routes"], cfg["rule_issues"] = parse_rules(data.get("routes", []))
    cfg["ssl_groups"] = data.get("ssl_groups", {})
    for site, groups in cfg["ssl_groups"].items():
        assigned = set()
        if (not re.fullmatch(r"[a-z0-9.-]+", site)
                or not isinstance(groups, dict) or not groups):
            raise ValueError("Invalid certificate groups")
        for name, spec in groups.items():
            if (not re.fullmatch(r"[\w.-]+", name) or name == "unmapped"
                    or not isinstance(spec, dict) or not isinstance(spec.get("hosts"), list)
                    or not spec["hosts"] or spec.keys() - {"hosts", "representative"}):
                raise ValueError("Invalid certificate group")
            for host in spec["hosts"]:
                if (not isinstance(host, str) or (not host.endswith("." + site) and host != site)
                        or host in assigned or not re.fullmatch(r"[a-z0-9.-]+", host)):
                    raise ValueError("Invalid or overlapping host")
                assigned.add(host)
            rep = spec.get("representative")
            if rep is not None and not isinstance(rep, str):
                raise ValueError("Invalid representative")
            if rep and (rep not in spec["hosts"] or (rep == site and len(spec["hosts"]) > 1)):
                raise ValueError("Invalid representative")


# State keys for existing categories remain readable after the upgrade.
LABELS = {"http_404": "404", "http_5xx": "5xx", "other": "неожиданный HTTP-статус",
          "redirect": "ошибка редиректа", "content_error": "ошибка содержимого",
          "timeout": "таймаут", "network": "ошибка сети",
          "proxy": "ошибка прокси, доступность сайта не подтверждена"}


def register_error(state, key, timestamp, reason):
    entry = state.setdefault(key, {})
    if not entry.get("active"):
        entry.update(first_seen=timestamp, consecutive_runs=0, last_notified_step=0)
    entry.setdefault("first_seen", timestamp)
    runs = entry["consecutive_runs"] = int(entry.get("consecutive_runs", 0)) + 1
    entry.update(active=True, last_status_code=reason)
    notify, step = should_notify(runs, int(entry.get("last_notified_step", 0)))
    if notify:
        entry["last_notified_step"] = step
        return f"Прогон ошибки: {step}. Первая фиксация: {entry['first_seen']}"
    return None


def notify_site(site, cfg, timestamp, groups, pages):
    state = load_alert_state(cfg.get("alert_state_file", ""))

    def send(title, *details):
        lines = [title, f"Сайт: {site}", f"Время проверки: {timestamp}", *details]
        if cfg.get("build_url"):
            lines.append(cfg["build_url"])
        send_telegram_message(cfg["bot_token"], cfg["chat_id"], "\n".join(lines)[:3500])

    def listing(items):
        more = f"\nЕщё страниц: {len(items) - 10}" if len(items) > 10 else ""
        return "\n".join(items[:10]) + more

    # A failing probe and any number of failing GETs share one incident per group.
    for group, failures in groups:
        key = _state_key(site, None if group.name == site else group.name, "ssl_site")
        old = state.get(key, {})
        failed_ids = {case_id(p.url) for p in failures}
        outstanding = set(old.get("affected", [])) | failed_ids
        info = f"Группа: {group.name}. Представитель: {group.representative or 'не задан'}"
        if failed_ids or group.status == "tls":
            repeat = register_error(state, key, timestamp, group.reason or "SSL_ERROR")
            state[key]["affected"] = sorted(outstanding)
            if repeat:
                send("❌ [ALERT] Ошибка SSL/TLS", info, repeat,
                     f"Страниц с ошибкой TLS: {len(failures)}",
                     listing([display_url(p.url) for p in failures]))
        elif old.get("active") and group.status == "ok":
            confirmed = {case_id(p.url) for p in pages if p.result.verdict.ok and not p.comparison
                         and urlsplit(p.url).hostname in group.hosts}
            if outstanding <= confirmed and not cfg.get("policy_invalid"):
                del state[key]
                send("✅ [ALERT] SSL/TLS восстановлен", info)

    active, triggered, recovered = defaultdict(list), defaultdict(list), []
    for page in pages:
        verdict = page.result.verdict
        if page.comparison in {"next_404_wp_200", "wp_unconfirmed"}:
            continue  # No alert and no false recovery when versions differ.
        url, label = page.url, display_url(page.url)
        page_id = case_id(url)
        # Do not call an old route healthy when its contract has disappeared.
        if verdict.ok and (url not in cfg.get("routes", {}) and (
                _state_key(site, page_id, "redirect") in state
                or _state_key(site, url, "redirect") in state)):
            cfg["lost_routes"] = cfg.get("lost_routes", 0) + 1
            logger.warning("UNCONFIRMED_ROUTE missing_rule case_id=%s", page_id)
            continue
        if verdict.ok and any(urlsplit(url).hostname in g.hosts and g.status == "tls"
                              for g, _ in groups):
            continue
        was_active = False
        for kind in LABELS:
            key = _state_key(site, page_id, kind)
            legacy = _state_key(site, url, kind)
            if legacy in state:
                state[key] = state.pop(legacy)
            if kind != verdict.kind and key in state:
                # Changing category is not a recovery. Unobserved URLs are untouched.
                was_active |= bool(state.pop(key).get("active"))
        if verdict.ok:
            if was_active:
                recovered.append(label)
        elif verdict.kind != "tls":
            key = _state_key(site, page_id, verdict.kind)
            repeat = register_error(state, key, timestamp, verdict.reason)
            version = "Next и WordPress" if page.comparison == "both_404" else page.result.facts.version
            detail = f"{label} — {version}, {verdict.reason}"
            active[verdict.kind].append(detail)
            if repeat:
                triggered[verdict.kind].append((detail, repeat))
    for kind, events in triggered.items():
        affected = active[kind]
        title = f"❌ [ALERT] {LABELS[kind]}"
        if (len(affected) > 5 or kind in {"network", "proxy", "timeout"}
                or len(affected) == len(pages)):
            send(title, f"Страниц: {len(affected)}", events[0][1], listing(affected))
        else:
            for detail, repeat in events:
                send(title, detail, repeat)
    if recovered:
        send("✅ [ALERT] Страницы восстановлены", f"Страниц: {len(recovered)}", listing(recovered))
    save_alert_state(cfg.get("alert_state_file", ""), state)


def run_for_site(site, urls, cfg):
    timestamp = now_local_str(cfg["timezone"])
    groups = certificate_groups(site, urls, cfg)
    probe_groups(groups, cfg)
    pages = []
    for url in urls:
        try:
            page = check_page(url, site, cfg)
        except Exception as exc:
            logger.error("CHECK_INCOMPLETE case_id=%s error=%s", case_id(url), type(exc).__name__)
            continue
        pages.append(page)
        record(cfg, "page", page_record(page, cfg))

    ssl_results = []
    counts = Counter()
    unmapped = []
    differences = unconfirmed = 0
    for page in pages:
        verdict = page.result.verdict
        if page.comparison == "wp_unconfirmed":
            unconfirmed += 1
            logger.warning("WP_UNCONFIRMED url=%s", display_url(page.url))
            continue
        if page.comparison == "next_404_wp_200":
            differences += 1
        if verdict.ok:
            continue
        kind = verdict.kind
        counts[{"http_404": "404", "http_5xx": "5xx", "content_error": "content"}.get(kind, kind)] += 1
        if kind == "tls" and not any(urlsplit(page.url).hostname in g.hosts for g in groups):
            unmapped.append(page)
        logger.error("PAGE_ERROR site=%s type=%s url=%s detail=%s",
                     site, kind, display_url(page.url), verdict.reason)

    # An HTTP entry can redirect to HTTPS even if no HTTPS host was listed.
    if unmapped:
        groups.append(CertificateGroup(site if not groups else "redirect-tls",
                                       {urlsplit(p.url).hostname for p in unmapped},
                                       None, reason="no_https_entry"))
    for group in groups:
        failures = [p for p in pages if p.result.verdict.kind == "tls"
                    and urlsplit(p.url).hostname in group.hosts]
        ssl_results.append((group, failures))
        record(cfg, "ssl", {"site": site, "group": group.name, "probe": group.status,
                            "host": group.representative, "reason": group.reason,
                            "failed_pages": len(failures)})

    if cfg["alerts_enabled"]:
        notify_site(site, cfg, timestamp, ssl_results, pages)

    failed = sum(counts.values())
    ssl_errors = sum(g.status == "tls" or bool(failures) for g, failures in ssl_results)
    missing_ssl = sum(g.status in {"skipped", "unavailable"} for g in groups)
    summary = dict(num_pages=len(pages), num_ok=len(pages)-failed-unconfirmed, num_failed=failed,
                   next_404_wp_200=differences, wp_unconfirmed=unconfirmed,
                   ssl_invalid=bool(ssl_errors), ssl_errors=ssl_errors, ssl_missing=missing_ssl,
                   error_counts=dict(counts))
    logger.info("RESULT site=%s checked=%d ok=%d failed=%d next_404_wp_200=%d wp_unconfirmed=%d ssl=%d ssl_missing=%d",
                site, len(pages), summary["num_ok"], failed, differences, unconfirmed, ssl_errors, missing_ssl)
    return summary


def update_stats(cfg, total, success, incomplete):
    if not cfg.get("stats_file"):
        return
    path = Path(cfg["stats_file"])
    day = stats_day(cfg["timezone"])
    data = json.loads(path.read_text(encoding="utf-8")) if path.exists() else {}
    entry = data.setdefault(day, {})
    increments = {"runs": 1, "success": int(success), "failure": int(not success),
                  "total_pages": total["num_pages"], "failed_pages": total["num_failed"],
                  "next_404_wp_200": total["next_404_wp_200"], "wp_unconfirmed": total["wp_unconfirmed"],
                  "ssl_issues_sites": total["ssl_sites"], "ssl_issues_groups": total["ssl_errors"],
                  "incomplete_runs": int(incomplete), "redirect_errors": total["redirect"],
                  "unconfirmed_routes": total["rule_issues"], "ssl_unchecked": total["ssl_missing"]}
    if "failure" not in entry:
        entry["failure"] = entry.get("fail", 0)
    for name, value in increments.items():
        entry[name] = int(entry.get(name, 0)) + value
    entry["last_timestamp"] = now_local_str(cfg["timezone"])
    entry["summary"] = f"Сводка: успешно {entry['success']}, неуспешно {entry['failure']}"
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
    tmp.replace(path)
    logger.info("Stats updated for %s: %s", day, entry["summary"])


def main():
    cfg = load_config()
    started = time.perf_counter()
    total = Counter()
    urls = []
    try:
        if cfg.get("results_file"):
            output = Path(cfg["results_file"])
            output.parent.mkdir(parents=True, exist_ok=True)
            output.write_text("", encoding="utf-8")
    except OSError as exc:
        logger.error("Results file unavailable: %s", type(exc).__name__)
        cfg.update(results_file="", report_error=True)
    try:
        urls = list(dict.fromkeys(read_url_list(cfg["urls_file"], cfg["url_column_name"])))
    except Exception as exc:
        logger.error("URL registry unavailable: %s", type(exc).__name__)
    try:
        load_policy(cfg)
    except (ValueError, OSError, TypeError) as exc:
        logger.error("Invalid policy: %s", type(exc).__name__)
        cfg.update(routes={}, ssl_groups={}, rule_issues=["invalid policy"], policy_invalid=True)
    for issue in cfg.get("rule_issues", []):
        logger.warning("UNCONFIRMED_ROUTE %s", issue)
    total["rule_issues"] = len(cfg.get("rule_issues", []))
    for url in cfg.get("routes", {}).keys() - set(urls):
        total["rule_issues"] += 1
        logger.warning("UNCONFIRMED_ROUTE missing_source case_id=%s", case_id(url))
    groups = group_urls_by_site([u for u in urls if public_url(u)])
    for site in cfg.get("ssl_groups", {}).keys() - groups.keys():
        total["ssl_missing"] += len(cfg["ssl_groups"][site])
        logger.warning("SSL_SKIPPED site=%s reason=site_absent", site)
    logger.info("Loaded %d URLs across %d sites", len(urls), len(groups))
    if not urls:
        logger.error("INCOMPLETE: no URLs to check")

    for site, site_urls in groups.items():
        try:
            result = run_for_site(site, site_urls, cfg)
            for name in ("num_pages", "num_ok", "num_failed", "next_404_wp_200", "wp_unconfirmed", "ssl_errors", "ssl_missing"):
                total[name] += result[name]
            total["ssl_sites"] += int(result["ssl_invalid"])
            total.update(result["error_counts"])
        except Exception as exc:
            logger.error("INCOMPLETE site=%s error=%s", site, type(exc).__name__)

    total["rule_issues"] += cfg.get("lost_routes", 0)
    incomplete = bool(not urls or total["num_pages"] != len(urls) or total["ssl_missing"]
                      or total["wp_unconfirmed"] or total["rule_issues"] or cfg.get("report_error"))
    success = not (incomplete or total["num_failed"] or total["ssl_sites"])
    logger.info(
        "RUN SUMMARY checked=%d ok=%d failed=%d 404=%d 5xx=%d timeout=%d network=%d "
        "proxy=%d content=%d other=%d ssl_sites=%d tls=%d redirect=%d expected=%d "
        "ssl_unchecked=%d unconfirmed_routes=%d next_404_wp_200=%d wp_unconfirmed=%d incomplete=%s success=%s",
        total["num_pages"], total["num_ok"], total["num_failed"], total["404"], total["5xx"],
        total["timeout"], total["network"], total["proxy"], total["content"], total["other"],
        total["ssl_sites"], total["tls"], total["redirect"], len(urls), total["ssl_missing"],
        total["rule_issues"], total["next_404_wp_200"], total["wp_unconfirmed"], incomplete, success)
    if cfg.get("results_file"):
        record(cfg, "summary", {"expected": len(urls), "checked": total["num_pages"],
                                "ok": total["num_ok"], "failed": total["num_failed"],
                                "next_404_wp_200": total["next_404_wp_200"], "wp_unconfirmed": total["wp_unconfirmed"],
                                "ssl_errors": total["ssl_errors"], "ssl_missing": total["ssl_missing"],
                                "unconfirmed_routes": total["rule_issues"],
                                "success": success, "incomplete": incomplete})
    update_stats(cfg, total, success, incomplete)
    if success and cfg.get("success_alerts_enabled"):
        send_telegram_message(
            cfg["bot_token"], cfg["chat_id"],
            f"✅ Проверка пройдена\nПроверено ссылок: {len(urls)}\n"
            f"Время проверки: {now_local_str(cfg['timezone'])}\n"
            f"Длительность: {format_duration(time.perf_counter() - started)}")
    return success


def cli():
    # Finish reporting and persisting run state before returning the result to Jenkins.
    return 0 if main() else 1


if __name__ == "__main__":
    os.makedirs(LOGS_DIR, exist_ok=True)
    logging.basicConfig(
        level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s",
        handlers=[logging.FileHandler(os.path.join(LOGS_DIR, "availability.log"), encoding="utf-8"),
                  logging.StreamHandler()])
    raise SystemExit(cli())
