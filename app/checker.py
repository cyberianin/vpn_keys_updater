from __future__ import annotations

import asyncio
import base64
import json
import tempfile
from pathlib import Path
from urllib.parse import parse_qsl, unquote, urlsplit

from app import config
from app.logger import warning
from app.parser import ParsedConfig, register_failure, register_success


def _query(raw: str) -> dict[str, str]:
    return dict(parse_qsl(urlsplit(raw).query, keep_blank_values=True))


def _user(raw: str) -> str:
    return unquote(urlsplit(raw).username or "")


def _decode_base64(value: str) -> str | None:
    padded = value.strip().replace("-", "+").replace("_", "/")
    padded += "=" * (-len(padded) % 4)
    try:
        return base64.b64decode(padded).decode("utf-8", errors="replace")
    except Exception:
        return None


def _insecure_enabled(params: dict[str, str]) -> bool:
    return str(params.get("allowInsecure") or params.get("insecure") or "").lower() in {"1", "true", "yes"}


def _vmess_data(raw: str) -> dict | None:
    decoded = _decode_base64(raw.split("://", 1)[1])
    if not decoded:
        return None
    try:
        data = json.loads(decoded)
    except json.JSONDecodeError:
        return None
    return data if isinstance(data, dict) else None


def _ss_credentials(raw: str) -> tuple[str, str] | None:
    params = _query(raw)
    method = params.get("method")
    password = params.get("password")
    user = _user(raw)
    if user and ":" in user:
        method, password = user.split(":", 1)
    if method and password:
        return method, password

    body = raw.split("://", 1)[1].split("#", 1)[0].split("?", 1)[0]
    decoded = _decode_base64(body)
    if decoded and "@" in decoded:
        credentials = decoded.rsplit("@", 1)[0]
        if ":" in credentials:
            return tuple(credentials.split(":", 1))  # type: ignore[return-value]
    return None


def _sing_box_outbound(item: ParsedConfig) -> dict | None:
    params = _query(item.raw)
    protocol = "hysteria2" if item.protocol == "hy2" else item.protocol

    if protocol == "vless":
        outbound = {
            "type": "vless",
            "tag": "proxy",
            "server": item.host,
            "server_port": item.port,
            "uuid": _user(item.raw),
            "packet_encoding": "xudp",
        }
        flow = params.get("flow")
        if flow:
            outbound["flow"] = flow
        security = params.get("security")
        if security == "tls":
            outbound["tls"] = {
                "enabled": True,
                "server_name": params.get("sni") or params.get("host") or item.host,
                "insecure": _insecure_enabled(params),
            }
        elif security == "reality":
            outbound["tls"] = {
                "enabled": True,
                "server_name": params.get("sni") or item.host,
                "utls": {"enabled": True, "fingerprint": params.get("fp", "chrome")},
                "reality": {
                    "enabled": True,
                    "public_key": params.get("pbk", ""),
                    "short_id": params.get("sid", ""),
                },
            }
        return outbound

    if protocol == "trojan":
        return {
            "type": "trojan",
            "tag": "proxy",
            "server": item.host,
            "server_port": item.port,
            "password": _user(item.raw),
            "tls": {
                "enabled": True,
                "server_name": params.get("sni") or params.get("host") or item.host,
                "insecure": _insecure_enabled(params),
            },
        }

    if protocol == "vmess":
        data = _vmess_data(item.raw)
        if not data:
            return None
        outbound = {
            "type": "vmess",
            "tag": "proxy",
            "server": item.host,
            "server_port": item.port,
            "uuid": str(data.get("id", "")),
            "security": str(data.get("scy") or data.get("security") or "auto"),
            "alter_id": int(data.get("aid") or 0),
        }
        if str(data.get("tls", "")).lower() == "tls":
            outbound["tls"] = {
                "enabled": True,
                "server_name": str(data.get("sni") or data.get("host") or item.host),
                "insecure": False,
            }
        return outbound

    if protocol == "hysteria2":
        return {
            "type": "hysteria2",
            "tag": "proxy",
            "server": item.host,
            "server_port": item.port,
            "password": _user(item.raw) or params.get("password", ""),
            "tls": {
                "enabled": True,
                "server_name": params.get("sni") or item.host,
                "insecure": _insecure_enabled(params),
            },
        }

    if protocol == "ss":
        credentials = _ss_credentials(item.raw)
        if not credentials:
            return None
        method, password = credentials
        return {
            "type": "shadowsocks",
            "tag": "proxy",
            "server": item.host,
            "server_port": item.port,
            "method": method,
            "password": password,
        }

    if protocol in {"socks", "socks4", "socks5"}:
        outbound = {
            "type": "socks",
            "tag": "proxy",
            "server": item.host,
            "server_port": item.port,
            "version": "4" if protocol == "socks4" else "5",
        }
        username = _user(item.raw)
        password = unquote(urlsplit(item.raw).password or "")
        if username:
            outbound["username"] = username
        if password:
            outbound["password"] = password
        return outbound

    return None


def _sing_box_config(item: ParsedConfig, listen_port: int) -> dict | None:
    outbound = _sing_box_outbound(item)
    if not outbound:
        return None
    return {
        "log": {"level": "error"},
        "inbounds": [
            {
                "type": "mixed",
                "tag": "mixed-in",
                "listen": "127.0.0.1",
                "listen_port": listen_port,
            }
        ],
        "outbounds": [outbound, {"type": "direct", "tag": "direct"}],
        "route": {"final": "proxy"},
    }


async def tcp_check(item: ParsedConfig) -> bool:
    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(item.host, item.port),
            timeout=config.TCP_TIMEOUT,
        )
        writer.close()
        await writer.wait_closed()
        return True
    except Exception:
        return False


async def _http_get_via_proxy(proxy_port: int, url: str) -> bool:
    host = urlsplit(url).hostname or ""
    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection("127.0.0.1", proxy_port),
            timeout=config.ENDPOINT_TIMEOUT,
        )
        request = (
            f"GET {url} HTTP/1.1\r\n"
            f"Host: {host}\r\n"
            "User-Agent: vpn-keys-updater/1.0\r\n"
            "Connection: close\r\n\r\n"
        )
        writer.write(request.encode("ascii"))
        await writer.drain()
        head = await asyncio.wait_for(reader.read(256), timeout=config.ENDPOINT_TIMEOUT)
        writer.close()
        await writer.wait_closed()
        return head.startswith(b"HTTP/1.1 200") or head.startswith(b"HTTP/1.0 200")
    except Exception:
        return False


async def handshake_check(item: ParsedConfig, listen_port: int) -> bool:
    runtime_config = _sing_box_config(item, listen_port)
    if not runtime_config:
        return False

    process: asyncio.subprocess.Process | None = None
    with tempfile.NamedTemporaryFile("w", encoding="utf-8", suffix=".json", delete=False) as file:
        json.dump(runtime_config, file, ensure_ascii=False)
        temp_path = Path(file.name)

    try:
        process = await asyncio.create_subprocess_exec(
            config.SING_BOX_BIN,
            "run",
            "-c",
            str(temp_path),
            stdout=asyncio.subprocess.DEVNULL,
            stderr=asyncio.subprocess.DEVNULL,
        )
        await asyncio.sleep(0.35)
        if process.returncode is not None:
            return False
        for endpoint in config.ENDPOINTS:
            try:
                if await asyncio.wait_for(
                    _http_get_via_proxy(listen_port, endpoint),
                    timeout=config.HANDSHAKE_TIMEOUT,
                ):
                    return True
            except asyncio.TimeoutError:
                continue
        return False
    except FileNotFoundError:
        warning("sing-box binary not found; handshake checks cannot pass")
        return False
    finally:
        if process and process.returncode is None:
            process.kill()
            try:
                await asyncio.wait_for(process.wait(), timeout=2)
            except asyncio.TimeoutError:
                warning("sing-box process did not exit after kill")
        try:
            temp_path.unlink(missing_ok=True)
        except OSError:
            pass


async def validate_configs(items: list[ParsedConfig], cache: dict[str, dict]) -> tuple[list[ParsedConfig], int, int]:
    semaphore = asyncio.Semaphore(config.MAX_CONCURRENT_CHECKS)
    ports = asyncio.Queue()
    for offset in range(config.MAX_CONCURRENT_CHECKS):
        ports.put_nowait(config.PROXY_TEST_PORT + offset)

    tcp_passed = 0
    handshake_passed = 0
    valid: list[ParsedConfig] = []
    counters_lock = asyncio.Lock()

    async def validate_one(item: ParsedConfig) -> None:
        nonlocal tcp_passed, handshake_passed
        async with semaphore:
            if not await tcp_check(item):
                register_failure(item.host, cache)
                return
            async with counters_lock:
                tcp_passed += 1

            if item.protocol in config.TCP_ONLY_PROTOCOLS:
                register_success(item.host, cache)
                async with counters_lock:
                    if len(valid) < config.MAX_OUTPUT_CONFIGS:
                        valid.append(item)
                return

            listen_port = await ports.get()
            try:
                ok = await handshake_check(item, listen_port)
            finally:
                ports.put_nowait(listen_port)
            if not ok:
                register_failure(item.host, cache)
                return
            register_success(item.host, cache)
            async with counters_lock:
                handshake_passed += 1
                if len(valid) < config.MAX_OUTPUT_CONFIGS:
                    valid.append(item)

    await asyncio.gather(*(validate_one(item) for item in items))
    return valid, tcp_passed, handshake_passed
