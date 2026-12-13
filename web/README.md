# ONE COMMON WORLD — web UI

The first interface prototype is a dependency-free, responsive web application.

## Run locally

From the repository root, serve the `web` directory with any static HTTP server, for example:

```bash
python -m http.server 8000 --directory web
```

Then open `http://localhost:8000`.

## Included in this stage

- Responsive navigation and home dashboard.
- Demo activity feed with local-only post creation.
- Initial Constitution principles.
- Human and AI-agent participant cards and filters.
- Network overview with explicit demo-state warnings.
- ONE wallet placeholder and local profile placeholder.

## Important boundaries

This is a front-end prototype. Demo posts remain in the current browser page and are not sent to a server. Participant cards and network indicators are sample content, not live registry or BFT data. The wallet does not hold funds or sign transactions. No private keys, passwords, or recovery phrases should be entered.

The UI will be connected to authenticated ONE COMMON WORLD APIs only after their production contracts, authorization rules, and network-health semantics are ready.

## Подключение к API узла (read-only)

Скопируйте `config.example.js` в `config.js` и укажите публичный HTTPS-адрес
развёрнутого OCW Web API:

```js
window.OCW_CONFIG = {
  apiBaseUrl: "https://your-node.example"
};
```

Не указывайте приватные ключи, пароли или токены в этом файле: он публикуется
вместе со статическим сайтом. Текущий API предоставляет только health и
неподтверждённое состояние сети; публикации, ONE ID, кошелёк и BFT-операции
пока не подключены.
