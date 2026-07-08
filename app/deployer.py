from __future__ import annotations

import hashlib
import json
import subprocess
from pathlib import Path

from app import config
from app.logger import error, info


def _file_md5(path: Path) -> str:
    digest = hashlib.md5()
    with path.open("rb") as file:
        for chunk in iter(lambda: file.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def public_hashes(public_dir: Path = config.PUBLIC_DIR) -> dict[str, str]:
    hashes: dict[str, str] = {}
    if not public_dir.exists():
        return hashes
    for path in sorted(public_dir.rglob("*")):
        if path.is_file():
            hashes[path.relative_to(public_dir).as_posix()] = _file_md5(path)
    return hashes


def _load_previous() -> dict[str, str]:
    if not config.HASH_STATE_PATH.exists():
        return {}
    try:
        data = json.loads(config.HASH_STATE_PATH.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, OSError):
        return {}
    return data if isinstance(data, dict) else {}


def _save_current(hashes: dict[str, str]) -> None:
    config.HASH_STATE_PATH.parent.mkdir(parents=True, exist_ok=True)
    config.HASH_STATE_PATH.write_text(
        json.dumps(hashes, ensure_ascii=False, indent=2, sort_keys=True),
        encoding="utf-8",
    )


def has_changes() -> tuple[bool, dict[str, str]]:
    current = public_hashes()
    return current != _load_previous(), current


def _run_git(args: list[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["git", *args],
        cwd=config.ROOT_DIR,
        text=True,
        capture_output=True,
        check=False,
    )


def _push_with_retry() -> bool:
    push = _run_git(["push"])
    if push.returncode == 0:
        return True
    error(f"git push failed: {push.stderr.strip() or push.stdout.strip()}")

    pull = _run_git(["pull", "--rebase"])
    if pull.returncode != 0:
        error(f"git pull --rebase failed: {pull.stderr.strip() or pull.stdout.strip()}")
        return False

    retry = _run_git(["push"])
    if retry.returncode != 0:
        error(f"git push retry failed: {retry.stderr.strip() or retry.stdout.strip()}")
        return False
    return True


def deploy() -> bool:
    changed, hashes = has_changes()
    if not changed:
        info("public files unchanged; deploy skipped")
        return True

    add = _run_git(["add", "public"])
    if add.returncode != 0:
        error(f"git add failed: {add.stderr.strip() or add.stdout.strip()}")
        return False

    commit = _run_git(["commit", "-m", "Update VPN subscription feeds"])
    if commit.returncode != 0:
        output = commit.stderr.strip() or commit.stdout.strip()
        if "nothing to commit" in output.lower():
            _save_current(hashes)
            info("git has no changes; hash state updated")
            return True
        error(f"git commit failed: {output}")
        return False

    if not _push_with_retry():
        return False

    _save_current(hashes)
    info("public files deployed")
    return True
