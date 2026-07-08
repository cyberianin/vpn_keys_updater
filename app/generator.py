from __future__ import annotations

import base64
import json
import random
import shutil
from datetime import datetime, timedelta, timezone
from pathlib import Path

from app import config
from app.parser import ParsedConfig


UTC3 = timezone(timedelta(hours=3))
GROUP_ORDER = ["mix", "all", "vless", "trojan", "vmess", "ss", "hysteria", "tuic", "socks", "mtproto", "ssr"]
GROUP_NAMES = {
    "all": "ALL",
    "mix": "MIX",
    "vless": "VLESS",
    "trojan": "TROJAN",
    "vmess": "VMess",
    "ss": "Shadowsocks",
    "ssr": "ShadowsocksR",
    "hysteria": "Hysteria",
    "tuic": "TUIC",
    "socks": "SOCKS",
    "mtproto": "MTProto",
}
MIX_GROUPS = ("vless", "trojan", "vmess", "ss", "hysteria")


def _feed_group(protocol: str) -> str:
    if protocol in config.HYSTERIA_PROTOCOLS:
        return "hysteria"
    if protocol in {"socks", "socks4", "socks5"}:
        return "socks"
    return protocol


def _b64_lines(items: list[ParsedConfig]) -> str:
    content = "\n".join(item.raw for item in items)
    return base64.b64encode(content.encode("utf-8")).decode("ascii")


def _clean_docs(docs_dir: Path) -> None:
    docs_dir.mkdir(parents=True, exist_ok=True)
    for child in docs_dir.iterdir():
        if child.is_dir():
            shutil.rmtree(child)
        else:
            child.unlink()


def _chunks(items: list[ParsedConfig], size: int = 150) -> list[list[ParsedConfig]]:
    return [items[index : index + size] for index in range(0, len(items), size)]


def _write_feed(docs_dir: Path, name: str, items: list[ParsedConfig], chunked: bool = True) -> list[str]:
    files: list[str] = []
    if not items:
        return files
    if not chunked:
        filename = f"{name}.txt"
        (docs_dir / filename).write_text(_b64_lines(items), encoding="utf-8")
        return [filename]
    for index, chunk in enumerate(_chunks(items), start=1):
        filename = f"{name}_150_{index}.txt" if len(items) > 150 else f"{name}.txt"
        (docs_dir / filename).write_text(_b64_lines(chunk), encoding="utf-8")
        files.append(filename)
    return files


def _card(name: str, href: str, count: int, updated: str, note: str) -> str:
    return f"""
        <article class="rounded-lg border border-slate-800 bg-slate-950/70 p-5 shadow-xl shadow-black/20">
          <div class="flex min-h-32 flex-col justify-between gap-4">
            <div>
              <h2 class="text-lg font-semibold text-white">{name}</h2>
              <p class="mt-1 text-sm text-slate-400">{count} конфигов</p>
              <p class="mt-1 text-xs text-slate-500">{note}</p>
              <p class="mt-1 text-xs text-slate-500">Обновлено: {updated} UTC+3</p>
            </div>
            <div>
              <a class="text-sm text-cyan-300 hover:text-cyan-200" href="./{href}">Открыть файл</a>
              <button data-url="./{href}" class="copy-btn mt-4 w-full rounded-md bg-cyan-400 px-4 py-2 text-sm font-semibold text-slate-950 transition hover:bg-cyan-300">Скопировать ссылку</button>
              <p class="copy-feedback mt-2 h-5 text-sm text-emerald-300"></p>
            </div>
          </div>
        </article>
        """


def generate(valid: list[ParsedConfig], docs_dir: Path = config.DOCS_DIR) -> dict:
    _clean_docs(docs_dir)
    (docs_dir / ".nojekyll").write_text("", encoding="utf-8")

    limited = valid[: config.MAX_OUTPUT_CONFIGS]
    grouped: dict[str, list[ParsedConfig]] = {group: [] for group in GROUP_ORDER if group not in {"all", "mix"}}
    for item in limited:
        grouped.setdefault(_feed_group(item.protocol), []).append(item)

    for items in grouped.values():
        random.shuffle(items)

    all_items = limited[:]
    random.shuffle(all_items)
    all_files = _write_feed(docs_dir, "all", all_items, chunked=False)

    written: dict[str, list[str]] = {"all": all_files}
    for group, items in grouped.items():
        written[group] = _write_feed(docs_dir, group, items)

    mix_items: list[ParsedConfig] = []
    for group in MIX_GROUPS:
        pool = grouped.get(group, [])[:]
        random.shuffle(pool)
        mix_items.extend(pool[:15])
    random.shuffle(mix_items)
    written["mix"] = _write_feed(docs_dir, "mix", mix_items, chunked=False)

    updated = datetime.now(UTC3).strftime("%d.%m.%Y %H:%M")
    counts = {group: len(items) for group, items in grouped.items()}
    health = {
        "status": "ok",
        "last_update_utc3": updated,
        "total_valid_configs": len(limited),
        "counts": counts,
        "files": written,
        "verification": {
            "sing_box_checked": sorted(config.SING_BOX_PROTOCOLS),
            "tcp_checked": sorted(config.TCP_ONLY_PROTOCOLS),
        },
    }
    (docs_dir / "health.json").write_text(
        json.dumps(health, ensure_ascii=False, indent=2),
        encoding="utf-8",
    )

    cards_data: list[tuple[str, str, int, str, str]] = []
    if written.get("mix"):
        cards_data.append(("mix", written["mix"][0], len(mix_items), "Подборка основных VPN-протоколов"))
    if written.get("all"):
        cards_data.append(("all", written["all"][0], len(all_items), "Все прошедшие проверку конфиги"))
    for group in GROUP_ORDER:
        if group in {"mix", "all"} or not written.get(group):
            continue
        note = "Проверка через sing-box" if group not in {"ssr", "tuic", "mtproto"} else "TCP-проверка доступности"
        cards_data.append((group, written[group][0], len(grouped.get(group, [])), note))

    template = (config.TEMPLATES_DIR / "index.html").read_text(encoding="utf-8")
    cards = "\n".join(
        _card(GROUP_NAMES.get(group, group.upper()), href, count, updated, note)
        for group, href, count, note in cards_data
    )
    html = template.replace("{{CARDS}}", cards).replace("{{UPDATED}}", updated)
    (docs_dir / "index.html").write_text(html, encoding="utf-8")
    return health
