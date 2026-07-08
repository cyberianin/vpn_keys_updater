from __future__ import annotations

import asyncio
import random
import sys
import time

from app import config
from app.checker import validate_configs
from app.deployer import deploy
from app.generator import generate
from app.logger import error, info
from app.parser import deduplicate, fetch_all_sources, load_cache, save_cache


def acquire_lock() -> bool:
    now = time.time()
    if config.LOCK_PATH.exists():
        age = now - config.LOCK_PATH.stat().st_mtime
        if age <= config.LOCK_TTL_SECONDS:
            info("fresh lock exists; exiting")
            return False
        info("stale lock removed")
        config.LOCK_PATH.unlink(missing_ok=True)
    config.LOCK_PATH.write_text(str(int(now)), encoding="utf-8")
    return True


def release_lock() -> None:
    config.LOCK_PATH.unlink(missing_ok=True)


async def run() -> int:
    started = time.perf_counter()
    config.DATA_DIR.mkdir(parents=True, exist_ok=True)
    config.PUBLIC_DIR.mkdir(parents=True, exist_ok=True)

    if not acquire_lock():
        return 0

    try:
        cache = load_cache()
        lines = await fetch_all_sources()
        if lines is None:
            error("source error; generation and git deploy skipped")
            return 0

        parsed, duplicates = deduplicate(lines, cache)
        random.shuffle(parsed)
        info(f"received lines={len(lines)}")
        info(f"removed duplicates={duplicates}")
        info(f"configs queued={len(parsed)}")

        valid, tcp_passed, handshake_passed = await validate_configs(parsed, cache)
        save_cache(cache)
        info(f"passed tcp={tcp_passed}")
        info(f"passed handshake={handshake_passed}")

        if not valid:
            error("no valid configs; generation and git deploy skipped")
            return 0

        health = generate(valid)
        info(f"generated public feeds: total_valid_configs={health['total_valid_configs']}")

        if not deploy():
            error("deploy failed; generated public data kept")

        elapsed = time.perf_counter() - started
        info(f"execution time={elapsed:.2f}s")
        return 0
    finally:
        release_lock()


if __name__ == "__main__":
    sys.exit(asyncio.run(run()))
