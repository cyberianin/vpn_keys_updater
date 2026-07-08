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


def _feed_group(protocol: str) -> str:
    if protocol in config.HYSTERIA_PROTOCOLS:
        return "hysteria"
    return protocol


def _b64_lines(items: list[ParsedConfig]) -> str:
    content = "\n".join(item.raw for item in items)
    return base64.b64encode(content.encode("utf-8")).decode("ascii")


def _clean_public(public_dir: Path) -> None:
    public_dir.mkdir(parents=True, exist_ok=True)
    for child in public_dir.iterdir():
        if child.is_dir():
            shutil.rmtree(child)
        else:
            child.unlink()


def _chunks(items: list[ParsedConfig], size: int = 150) -> list[list[ParsedConfig]]:
    return [items[index : index + size] for index in range(0, len(items), size)]


def generate(valid: list[ParsedConfig], public_dir: Path = config.PUBLIC_DIR) -> dict:
    _clean_public(public_dir)

    grouped: dict[str, list[ParsedConfig]] = {"vless": [], "trojan": [], "hysteria": [], "ss": []}
    for item in valid[: config.MAX_OUTPUT_CONFIGS]:
        grouped.setdefault(_feed_group(item.protocol), []).append(item)

    for group, items in grouped.items():
        if not items:
            continue
        for index, chunk in enumerate(_chunks(items), start=1):
            (public_dir / f"{group}_150_{index}.txt").write_text(_b64_lines(chunk), encoding="utf-8")

    mix_items: list[ParsedConfig] = []
    for group in ("vless", "trojan", "hysteria"):
        pool = grouped.get(group, [])[:]
        random.shuffle(pool)
        mix_items.extend(pool[:10])
    random.shuffle(mix_items)
    (public_dir / "mix.txt").write_text(_b64_lines(mix_items), encoding="utf-8")

    updated = datetime.now(UTC3).strftime("%d.%m.%Y %H:%M")
    health = {
        "status": "ok",
        "last_update_utc3": updated,
        "total_valid_configs": len(valid[: config.MAX_OUTPUT_CONFIGS]),
        "vless_count": len(grouped["vless"]),
        "trojan_count": len(grouped["trojan"]),
        "hysteria_count": len(grouped["hysteria"]),
    }
    (public_dir / "health.json").write_text(
        json.dumps(health, ensure_ascii=False, indent=2),
        encoding="utf-8",
    )

    template = (config.TEMPLATES_DIR / "index.html").read_text(encoding="utf-8")
    files = [
        ("VLESS", "vless_150_1.txt", health["vless_count"]),
        ("TROJAN", "trojan_150_1.txt", health["trojan_count"]),
        ("HYSTERIA", "hysteria_150_1.txt", health["hysteria_count"]),
        ("MIX", "mix.txt", len(mix_items)),
    ]
    cards = "\n".join(
        f"""
        <article class="rounded-lg border border-slate-800 bg-slate-950/70 p-5 shadow-xl shadow-black/20">
          <div class="flex items-start justify-between gap-4">
            <div>
              <h2 class="text-lg font-semibold text-white">{name}</h2>
              <p class="mt-1 text-sm text-slate-400">{count} конфигов</p>
              <p class="mt-1 text-xs text-slate-500">Обновлено: {updated} UTC+3</p>
            </div>
            <a class="text-sm text-cyan-300 hover:text-cyan-200" href="./{href}">Файл</a>
          </div>
          <button data-url="./{href}" class="copy-btn mt-5 w-full rounded-md bg-cyan-400 px-4 py-2 text-sm font-semibold text-slate-950 transition hover:bg-cyan-300">Копировать ссылку</button>
          <p class="copy-feedback mt-2 h-5 text-sm text-emerald-300"></p>
        </article>
        """
        for name, href, count in files
    )
    html = template.replace("{{CARDS}}", cards).replace("{{UPDATED}}", updated)
    (public_dir / "index.html").write_text(html, encoding="utf-8")
    return health
