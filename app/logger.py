from __future__ import annotations

from datetime import datetime, timezone, timedelta


UTC3 = timezone(timedelta(hours=3))


def log(level: str, message: str) -> None:
    now = datetime.now(UTC3).strftime("%Y-%m-%d %H:%M:%S UTC+3")
    print(f"[{now}] [{level.upper()}] {message}", flush=True)


def info(message: str) -> None:
    log("INFO", message)


def error(message: str) -> None:
    log("ERROR", message)


def warning(message: str) -> None:
    log("WARNING", message)
