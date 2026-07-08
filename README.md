# VPN Keys Backend

Асинхронный микросервис валидации и генерации CDN-фидов VPN-подписок.

## Запуск

```bash
docker compose up --build
```

Локально нужен `sing-box` в `PATH`:

```bash
python main.py
```

## Выходные файлы

Генерация пишет файлы в `public/`:

- `vless_150_1.txt`
- `trojan_150_1.txt`
- `hysteria_150_1.txt`
- `mix.txt`
- `health.json`
- `index.html`

При ошибке источника генерация и git-deploy не запускаются, существующий `public/` остается нетронутым.
