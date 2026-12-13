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

The UI uses a small set of explicit API contracts for network status and ONE ID registration. Production login sessions, browser key custody, social posting, and wallet operations remain unavailable until their security and distributed-state contracts are complete.

## Подключение к API узла

Скопируйте `config.example.js` в `config.js` и укажите публичный HTTPS-адрес
развёрнутого OCW Web API:

```js
window.OCW_CONFIG = {
  apiBaseUrl: "https://your-node.example"
};
```

Не указывайте приватные ключи, пароли или токены в этом файле: он публикуется
вместе со статическим сайтом. API предоставляет health, BFT freshness и
BFT-gated ONE ID registration. Социальные публикации и кошелёк пока не подключены.


## ONE ID registration from the browser

Configure `apiBaseUrl` to an HTTPS endpoint for a running P2P node with its BFT registry and certificate archive. Use the local ONE ID provisioning tool to create an encrypted identity vault, then select only its public `one-id.json` document in the registration screen. The browser sends the public signed document to `POST /v1/identity/register`; the node verifies it, submits `identity.genesis` to the active BFT leader, and returns success only after the matching commit certificate is archived and the local registry reflects that exact document. Never upload the encrypted key vault, controller key, guardian keys, or passphrases.

The login API uses a short-lived challenge signed by the registered controller key. The server-side challenge/verify endpoints exist, but browser-side access to the encrypted local key vault is not implemented yet; therefore the web login button remains informational and does not request secrets.
