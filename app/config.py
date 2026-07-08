from __future__ import annotations

import os
from pathlib import Path


ROOT_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = ROOT_DIR / "data"
DOCS_DIR = ROOT_DIR / "docs"
TEMPLATES_DIR = ROOT_DIR / "templates"
SOURCES_PATH = ROOT_DIR / "sources.txt"
CACHE_PATH = DATA_DIR / "cache.json"
LOCK_PATH = ROOT_DIR / ".checker.lock"
HASH_STATE_PATH = DATA_DIR / "docs_hashes.json"

DEFAULT_SOURCES = [
    "https://github.com/whoahaow/rjsxrd/tree/main/githubmirror/bypass",
]

SOURCE_FILE_EXTENSIONS = {".txt", ".json", ".yaml", ".yml", ".conf", ".list", ".md"}
SKIP_SOURCE_PATH_PARTS = {
    "/.github/",
    "/.gitlab/",
    "/.circleci/",
    "/workflows/",
    "/node_modules/",
    "/vendor/",
    "/__pycache__/",
}
MAX_SOURCE_FILES = int(os.getenv("MAX_SOURCE_FILES", "40"))
MAX_SOURCE_BYTES = int(os.getenv("MAX_SOURCE_BYTES", str(2 * 1024 * 1024)))
SOURCE_FETCH_TIMEOUT = float(os.getenv("SOURCE_FETCH_TIMEOUT", "20"))

ALLOWED_PROTOCOLS = {
    "vless",
    "trojan",
    "vmess",
    "ss",
    "ssr",
    "hysteria",
    "hysteria2",
    "hy2",
    "tuic",
    "socks",
    "socks4",
    "socks5",
    "mtproto",
}
HYSTERIA_PROTOCOLS = {"hysteria", "hysteria2", "hy2"}
SING_BOX_PROTOCOLS = {"vless", "trojan", "vmess", "ss", "hysteria2", "hy2", "socks", "socks4", "socks5"}
TCP_ONLY_PROTOCOLS = {"ssr", "hysteria", "tuic", "mtproto"}

MAX_INPUT_CONFIGS = int(os.getenv("MAX_INPUT_CONFIGS", "3000"))
MAX_OUTPUT_CONFIGS = int(os.getenv("MAX_OUTPUT_CONFIGS", "400"))
MAX_CONCURRENT_CHECKS = int(os.getenv("MAX_CONCURRENT_CHECKS", "12"))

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
