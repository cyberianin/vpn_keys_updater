from __future__ import annotations

import asyncio
import base64
import json
import re
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable
from urllib.parse import parse_qsl, quote, unquote, urlencode, urlsplit, urlunsplit
from urllib.request import Request, urlopen

from app import config
from app.logger import error, info, warning


@dataclass(frozen=True)
class ParsedConfig:
    raw: str
    canonical: str
    protocol: str
    host: str
    port: int


CONFIG_RE = re.compile(
    r"(?i)(?:vless|trojan|vmess|ssr|ss|hysteria2|hy2|hysteria|tuic|socks5|socks4|socks)://[^\s<>'\"\\]+"
)
TG_PROXY_RE = re.compile(r"(?i)(?:tg://proxy|https://t\.me/proxy|https://telegram\.me/proxy)\?[^\s<>'\"\\]+")
TRAILING_CHARS = ").,;]}'\""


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
    compact = re.sub(r"\s+", "", value.strip()).replace("-", "+").replace("_", "/")
    if len(compact) < 16:
        return None
    compact += "=" * (-len(compact) % 4)
    try:
        decoded = base64.b64decode(compact, validate=False).decode("utf-8", errors="replace")
    except Exception:
        return None
    return decoded if "://" in decoded else None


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
    raw = line.strip().strip(TRAILING_CHARS)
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


def _configured_sources() -> list[str]:
    if config.SOURCES_PATH.exists():
        sources = [
            line.strip()
            for line in config.SOURCES_PATH.read_text(encoding="utf-8").splitlines()
            if line.strip() and not line.lstrip().startswith("#")
        ]
        if sources:
            return sources
    return config.DEFAULT_SOURCES


def _request_json(url: str) -> object:
    request = Request(url, headers={"Accept": "application/vnd.github+json", "User-Agent": "vpn-keys-updater/1.0"})
    with urlopen(request, timeout=config.SOURCE_FETCH_TIMEOUT) as response:
        return json.loads(response.read().decode("utf-8", errors="replace"))


def _fetch_text(url: str) -> str:
    request = Request(url, headers={"User-Agent": "vpn-keys-updater/1.0"})
    with urlopen(request, timeout=config.SOURCE_FETCH_TIMEOUT) as response:
        body = response.read(config.MAX_SOURCE_BYTES + 1)
    if len(body) > config.MAX_SOURCE_BYTES:
        raise ValueError(f"source file too large: {url}")
    return body.decode("utf-8", errors="replace")


def _github_api_contents(owner: str, repo: str, branch: str, path: str) -> str:
    encoded_path = "/".join(quote(part) for part in path.strip("/").split("/") if part)
    suffix = f"/contents/{encoded_path}" if encoded_path else "/contents"
    return f"https://api.github.com/repos/{owner}/{repo}{suffix}?ref={quote(branch)}"


def _github_raw(owner: str, repo: str, branch: str, path: str) -> str:
    return f"https://raw.githubusercontent.com/{owner}/{repo}/{branch}/{path.strip('/')}"


def _github_parts(url: str) -> tuple[str, str, str, str, str] | None:
    split = urlsplit(url)
    if split.netloc.lower() != "github.com":
        return None
    parts = [part for part in split.path.split("/") if part]
    if len(parts) < 2:
        return None
    owner, repo = parts[0], parts[1]
    if len(parts) >= 5 and parts[2] in {"tree", "blob"}:
        return owner, repo, parts[2], parts[3], "/".join(parts[4:])
    return owner, repo, "repo", "main", ""


def _looks_like_source_file(path: str) -> bool:
    normalized = "/" + path.replace("\\", "/").lower().lstrip("/")
    if any(part in normalized for part in config.SKIP_SOURCE_PATH_PARTS):
        return False
    suffix = Path(path).suffix.lower()
    return suffix in config.SOURCE_FILE_EXTENSIONS


def _is_allowed_source_url(url: str) -> bool:
    split = urlsplit(url)
    return _looks_like_source_file(unquote(split.path))


def _expand_github_contents(owner: str, repo: str, branch: str, path: str, remaining: list[str]) -> None:
    if len(remaining) >= config.MAX_SOURCE_FILES:
        return
    data = _request_json(_github_api_contents(owner, repo, branch, path))
    entries = data if isinstance(data, list) else [data]
    for entry in entries:
        if len(remaining) >= config.MAX_SOURCE_FILES or not isinstance(entry, dict):
            break
        entry_type = entry.get("type")
        entry_path = str(entry.get("path") or "")
        if entry_type == "dir":
            _expand_github_contents(owner, repo, branch, entry_path, remaining)
        elif entry_type == "file" and _looks_like_source_file(entry_path):
            remaining.append(str(entry.get("download_url") or _github_raw(owner, repo, branch, entry_path)))


def _expand_source(source: str) -> list[str]:
    source = source.strip()
    if not source:
        return []
    raw_split = urlsplit(source)
    if raw_split.netloc.lower() == "raw.githubusercontent.com":
        return [source] if _is_allowed_source_url(source) else []

    github = _github_parts(source)
    if not github:
        return [source]

    owner, repo, kind, branch, path = github
    if kind == "blob":
        return [_github_raw(owner, repo, branch, path)] if _looks_like_source_file(path) else []

    files: list[str] = []
    _expand_github_contents(owner, repo, branch, path, files)
    return files


def _extract_candidates(text: str) -> list[str]:
    candidates: list[str] = []
    candidates.extend(match.group(0).strip(TRAILING_CHARS) for match in CONFIG_RE.finditer(text))
    candidates.extend(match.group(0).strip(TRAILING_CHARS) for match in TG_PROXY_RE.finditer(text))

    decoded = _decode_base64(text)
    if decoded and decoded != text:
        candidates.extend(_extract_candidates(decoded))
    else:
        for line in text.splitlines():
            decoded_line = _decode_base64(line)
            if decoded_line and decoded_line != line:
                candidates.extend(_extract_candidates(decoded_line))

    return candidates


def _fetch_source_sync(source: str) -> list[str]:
    urls = _expand_source(source)
    if not urls:
        return []
    all_lines: list[str] = []
    for url in urls[: config.MAX_SOURCE_FILES]:
        try:
            text = _fetch_text(url)
        except Exception as exc:
            warning(f"source file skipped: {url}: {exc}")
            continue
        candidates = _extract_candidates(text)
        info(f"source file fetched: {url}, candidates={len(candidates)}")
        all_lines.extend(candidates)
        if len(all_lines) >= config.MAX_INPUT_CONFIGS * 3:
            break
    return all_lines


async def fetch_all_sources() -> list[str] | None:
    all_lines: list[str] = []
    for source in _configured_sources():
        try:
            lines = await asyncio.to_thread(_fetch_source_sync, source)
        except Exception as exc:
            warning(f"source skipped: {source}: {exc}")
            continue
        info(f"source processed: {source}, candidates={len(lines)}")
        all_lines.extend(lines)
        if len(all_lines) >= config.MAX_INPUT_CONFIGS * 3:
            break
    if not all_lines:
        error("no source configs found")
        return None
    return all_lines
