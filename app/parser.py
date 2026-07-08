from __future__ import annotations

import asyncio
import base64
import json
import re
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable
from urllib.parse import parse_qsl, unquote, urlencode, urlsplit, urlunsplit
from urllib.request import Request, urlopen

from app import config
from app.logger import error, info


@dataclass(frozen=True)
class ParsedConfig:
    raw: str
    canonical: str
    protocol: str
    host: str
    port: int


def load_cache(path: Path = config.CACHE_PATH) -> dict[str, dict]:
    if not path.exists():
        return {}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, OSError):
        return {}
    if isinstance(data, dict):
        return data
    if isinstance(data, list):
        return {str(item.get("host")): item for item in data if isinstance(item, dict) and item.get("host")}
    return {}


def save_cache(cache: dict[str, dict], path: Path = config.CACHE_PATH) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(cache, ensure_ascii=False, indent=2, sort_keys=True), encoding="utf-8")


def blacklist_ttl_seconds(fail_count: int) -> int:
    return 12 * 3600 if fail_count >= 3 else 6 * 3600


def is_blacklisted(host: str, cache: dict[str, dict], now: float | None = None) -> bool:
    item = cache.get(host)
    if not item:
        return False
    now = time.time() if now is None else now
    try:
        fail_count = int(item.get("fail_count", 0))
        last_fail_time = float(item.get("last_fail_time", 0))
    except (TypeError, ValueError):
        return False
    return now - last_fail_time < blacklist_ttl_seconds(fail_count)


def register_failure(host: str, cache: dict[str, dict]) -> None:
    previous = cache.get(host, {})
    try:
        fail_count = int(previous.get("fail_count", 0))
    except (TypeError, ValueError):
        fail_count = 0
    cache[host] = {
        "host": host,
        "fail_count": fail_count + 1,
        "last_fail_time": int(time.time()),
    }


def register_success(host: str, cache: dict[str, dict]) -> None:
    cache.pop(host, None)


def _decode_base64(value: str) -> str | None:
    padded = value.strip().replace("-", "+").replace("_", "/")
    padded += "=" * (-len(padded) % 4)
    try:
        return base64.b64decode(padded).decode("utf-8", errors="replace")
    except Exception:
        return None


def _normalize_host(host: str | None) -> str | None:
    if not host:
        return None
    normalized = unquote(host).lower().strip().strip("[]")
    return normalized or None


def _default_port(protocol: str) -> int | None:
    return {
        "vless": 443,
        "trojan": 443,
        "vmess": 443,
        "hysteria": 443,
        "hysteria2": 443,
        "hy2": 443,
        "ss": 443,
        "ssr": 443,
        "tuic": 443,
        "socks": 1080,
        "socks4": 1080,
        "socks5": 1080,
        "mtproto": 443,
    }.get(protocol)


def _parsed(raw: str, protocol: str, host: str | None, port: int | str | None, canonical: str | None = None) -> ParsedConfig | None:
    normalized_host = _normalize_host(host)
    if not normalized_host:
        return None
    try:
        normalized_port = int(port or _default_port(protocol) or 0)
    except (TypeError, ValueError):
        return None
    if not 1 <= normalized_port <= 65535:
        return None
    canonical_value = canonical or f"{protocol}://{normalized_host}:{normalized_port}"
    return ParsedConfig(raw=raw, canonical=canonical_value, protocol=protocol, host=normalized_host, port=normalized_port)


def _parse_vmess(raw: str) -> ParsedConfig | None:
    body = raw.split("://", 1)[1]
    decoded = _decode_base64(body)
    if not decoded:
        return None
    try:
        data = json.loads(decoded)
    except json.JSONDecodeError:
        return None
    host = data.get("add") or data.get("host")
    port = data.get("port")
    uuid = str(data.get("id", ""))
    network = str(data.get("net", ""))
    tls = str(data.get("tls", ""))
    canonical = f"vmess://{uuid}@{_normalize_host(host) or ''}:{port}?net={network}&tls={tls}"
    return _parsed(raw, "vmess", str(host or ""), port, canonical)


def _parse_ss(raw: str) -> ParsedConfig | None:
    split = urlsplit(raw)
    try:
        explicit_port = split.port
    except ValueError:
        explicit_port = None
    body = raw.split("://", 1)[1].split("#", 1)[0].split("?", 1)[0]
    if split.hostname and (explicit_port or "@" in body):
        return _parse_url_config(raw, "ss")

    decoded = _decode_base64(body)
    if not decoded:
        return None
    match = re.search(r"@([^:@/]+):(\d+)$", decoded)
    if not match:
        return None
    host, port = match.groups()
    return _parsed(raw, "ss", host, port, f"ss://{host}:{port}")


def _parse_ssr(raw: str) -> ParsedConfig | None:
    body = raw.split("://", 1)[1]
    decoded = _decode_base64(body)
    if not decoded:
        return None
    main = decoded.split("/?", 1)[0]
    parts = main.split(":")
    if len(parts) < 2:
        return None
    host, port = parts[0], parts[1]
    return _parsed(raw, "ssr", host, port, f"ssr://{host}:{port}")


def _parse_mtproto(raw: str) -> ParsedConfig | None:
    split = urlsplit(raw)
    query = dict(parse_qsl(split.query, keep_blank_values=True))
    if split.scheme == "tg" and split.netloc == "proxy":
        return _parsed(raw, "mtproto", query.get("server"), query.get("port"), None)
    if split.netloc.lower() in {"t.me", "telegram.me"} and split.path.lower().strip("/") == "proxy":
        return _parsed(raw, "mtproto", query.get("server"), query.get("port"), None)
    return None


def _parse_url_config(raw: str, protocol: str | None = None) -> ParsedConfig | None:
    split = urlsplit(raw)
    scheme = protocol or split.scheme.lower()
    if scheme == "hy2":
        scheme = "hysteria2"
    host = split.hostname
    try:
        port = split.port or _default_port(scheme)
    except ValueError:
        return None
    if not host:
        return None
    user = unquote(split.username or "")
    params = [
        (key, value)
        for key, value in parse_qsl(split.query, keep_blank_values=True)
        if key.lower() not in {"name"}
    ]
    sorted_query = urlencode(sorted(params), doseq=True)
    netloc = f"{user}@{_normalize_host(host)}:{port}" if user else f"{_normalize_host(host)}:{port}"
    canonical = urlunsplit((scheme, netloc, split.path, sorted_query, ""))
    return _parsed(raw, scheme, host, port, canonical)


def parse_config(line: str) -> ParsedConfig | None:
    raw = line.strip()
    if not raw or raw.startswith("#") or "://" not in raw:
        return None

    scheme = urlsplit(raw).scheme.lower()
    if scheme in {"https", "tg"}:
        return _parse_mtproto(raw)
    if scheme == "hy2":
        scheme = "hysteria2"
    if scheme not in config.ALLOWED_PROTOCOLS:
        return None
    if scheme == "vmess":
        return _parse_vmess(raw)
    if scheme == "ss":
        return _parse_ss(raw)
    if scheme == "ssr":
        return _parse_ssr(raw)
    return _parse_url_config(raw, scheme)


def deduplicate(lines: Iterable[str], cache: dict[str, dict]) -> tuple[list[ParsedConfig], int]:
    seen: set[str] = set()
    result: list[ParsedConfig] = []
    duplicates = 0
    for line in lines:
        parsed = parse_config(line)
        if not parsed or is_blacklisted(parsed.host, cache):
            continue
        if parsed.canonical in seen:
            duplicates += 1
            continue
        seen.add(parsed.canonical)
        result.append(parsed)
        if len(result) >= config.MAX_INPUT_CONFIGS:
            break
    return result, duplicates


def _fetch_source_sync(url: str) -> list[str]:
    request = Request(url, headers={"User-Agent": "vpn-keys-updater/1.0"})
    with urlopen(request, timeout=20) as response:
        body = response.read().decode("utf-8", errors="replace")
    return body.splitlines()


async def fetch_all_sources() -> list[str] | None:
    all_lines: list[str] = []
    for source in config.SOURCES:
        try:
            lines = await asyncio.to_thread(_fetch_source_sync, source)
        except Exception as exc:
            error(f"source fetch failed: {source}: {exc}")
            return None
        info(f"source fetched: {source}, lines={len(lines)}")
        all_lines.extend(lines)
    return all_lines
