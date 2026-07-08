from __future__ import annotations

import os
from pathlib import Path


ROOT_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = ROOT_DIR / "data"
PUBLIC_DIR = ROOT_DIR / "public"
TEMPLATES_DIR = ROOT_DIR / "templates"
CACHE_PATH = DATA_DIR / "cache.json"
LOCK_PATH = ROOT_DIR / ".checker.lock"
HASH_STATE_PATH = DATA_DIR / "public_hashes.json"

SOURCES = [
    "https://raw.githubusercontent.com/whoahaow/rjsxrd/main/bypass/bypass-all.txt",
]

ALLOWED_PROTOCOLS = {"vless", "trojan", "hysteria2", "hy2", "ss"}
HYSTERIA_PROTOCOLS = {"hysteria2", "hy2"}

MAX_INPUT_CONFIGS = int(os.getenv("MAX_INPUT_CONFIGS", "3000"))
MAX_OUTPUT_CONFIGS = int(os.getenv("MAX_OUTPUT_CONFIGS", "400"))
MAX_CONCURRENT_CHECKS = int(os.getenv("MAX_CONCURRENT_CHECKS", "32"))

TCP_TIMEOUT = float(os.getenv("TCP_TIMEOUT", "2.0"))
HANDSHAKE_TIMEOUT = float(os.getenv("HANDSHAKE_TIMEOUT", "4.0"))
ENDPOINT_TIMEOUT = float(os.getenv("ENDPOINT_TIMEOUT", "2.0"))
LOCK_TTL_SECONDS = int(os.getenv("LOCK_TTL_SECONDS", "900"))

SING_BOX_BIN = os.getenv("SING_BOX_BIN", "sing-box")
PROXY_TEST_PORT = int(os.getenv("PROXY_TEST_PORT", "20808"))

ENDPOINTS = [
    "http://httpbin.org/ip",
    "http://api.ipify.org",
    "http://ifconfig.me/ip",
]

