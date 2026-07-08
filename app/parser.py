from __future__ import annotations

import asyncio
import json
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


def _default_port(protocol: str) -> int | None:
    return {"vless": 443, "trojan": 443, "hysteria2": 443, "hy2": 443, "ss": 443}.get(protocol)


def parse_config(line: str) -> ParsedConfig | None:
    raw = line.strip()
    if not raw or raw.startswith("#") or "://" not in raw:
        return None

    split = urlsplit(raw)
    protocol = split.scheme.lower()
    if protocol not in config.ALLOWED_PROTOCOLS:
        return None

    host = split.hostname
    if not host:
        return None
    host = unquote(host).lower().strip("[]")
    port = split.port or _default_port(protocol)
    if not port:
        return None

    user = unquote(split.username or "")
    params = [
        (key, value)
        for key, value in parse_qsl(split.query, keep_blank_values=True)
        if key.lower() not in {"name"}
    ]
    sorted_query = urlencode(sorted(params), doseq=True)
    netloc = f"{user}@{host}:{port}" if user else f"{host}:{port}"
    canonical = urlunsplit((protocol, netloc, split.path, sorted_query, ""))
    return ParsedConfig(raw=raw, canonical=canonical, protocol=protocol, host=host, port=port)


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
    request = Request(url, headers={"User-Agent": "rjsxrd-validator/1.0"})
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
