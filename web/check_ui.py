from html.parser import HTMLParser
from pathlib import Path
import re

ROOT = Path(__file__).resolve().parent
HTML = ROOT / "index.html"
CSS = ROOT / "styles.css"
JS = ROOT / "app.js"
IDENTITY_JS = ROOT / "identity.js"
MESSENGER_JS = ROOT / "messenger.js"
MESSENGER_CRYPTO_JS = ROOT / "messenger-crypto.js"
MESSENGER_CRYPTO_BUNDLE = ROOT / "assets" / "messenger-crypto.bundle.js"


class InterfaceParser(HTMLParser):
    def __init__(self):
        super().__init__()
        self.ids = []
        self.view_ids = set()
        self.nav_targets = []
        self.assets = []

    def handle_starttag(self, tag, attrs):
        values = dict(attrs)
        element_id = values.get("id")
        if element_id:
            self.ids.append(element_id)
            if element_id.startswith("view-"):
                self.view_ids.add(element_id)
        if "data-view" in values:
            self.nav_targets.append("view-" + values["data-view"])
        if tag == "link" and values.get("rel") == "stylesheet":
            self.assets.append(values.get("href", ""))
        if tag == "script" and values.get("src"):
            self.assets.append(values["src"])


def main():
    for path in (HTML, CSS, JS, IDENTITY_JS, MESSENGER_JS, MESSENGER_CRYPTO_JS, MESSENGER_CRYPTO_BUNDLE):
        if not path.is_file() or path.stat().st_size == 0:
            raise SystemExit(f"Missing or empty UI asset: {path.name}")

    parser = InterfaceParser()
    parser.feed(HTML.read_text(encoding="utf-8"))

    duplicates = sorted({item for item in parser.ids if parser.ids.count(item) > 1})
    if duplicates:
        raise SystemExit(f"Duplicate HTML IDs: {duplicates}")

    missing_views = sorted(set(parser.nav_targets) - parser.view_ids)
    if missing_views:
        raise SystemExit(f"Navigation points to missing views: {missing_views}")

    for asset in parser.assets:
        if asset.startswith(("http://", "https://")):
            continue
        if not (ROOT / asset).is_file():
            raise SystemExit(f"Missing local asset referenced by index.html: {asset}")

    js = JS.read_text(encoding="utf-8")
    identity_js = IDENTITY_JS.read_text(encoding="utf-8")
    messenger_js = MESSENGER_JS.read_text(encoding="utf-8")
    required_hooks = ("post-form", "feed-post-form", "proposal-button", "participant-card", "identity-create-form", "identity-login-form", "identity-register-pending")
    for hook in required_hooks:
        if hook not in (js + identity_js) or hook not in HTML.read_text(encoding="utf-8"):
            raise SystemExit(f"Expected UI interaction hook is missing: {hook}")

    messenger_hooks = ("messenger-search-form", "messenger-search-one-id",
                       "messenger-search-results", "messenger-active-conversation",
                       "/v1/messaging/participants/search",
                       "/v1/messaging/conversations/open", "getActiveOneId",
                       "ocw:identity-session", "ocw:identity-logout")
    for hook in messenger_hooks:
        if hook not in (messenger_js + JS.read_text(encoding="utf-8")):
            raise SystemExit(f"ONE Messenger integration hook is missing: {hook}")
    if "messenger-message-input" not in HTML.read_text(encoding="utf-8"):
        raise SystemExit("ONE Messenger composer is missing")
    if "messenger.js" not in HTML.read_text(encoding="utf-8") or "messenger-crypto.bundle.js" not in HTML.read_text(encoding="utf-8"):
        raise SystemExit("ONE Messenger client script is not loaded")
    if "composerInput.disabled = true" not in messenger_js or "composerButton.disabled = true" not in messenger_js:
        raise SystemExit("ONE Messenger must fail closed until browser E2EE is ready")

    if ("PBKDF2-SHA-256" not in identity_js or "AES-256-GCM" not in identity_js
            or "REQUEST_DOMAIN" not in identity_js or "crypto.subtle.sign" not in identity_js):
        raise SystemExit("ONE ID browser key custody or request-signing contract is missing")
    if "localStorage" in identity_js or "sessionStorage" in identity_js:
        raise SystemExit("ONE ID bearer tokens or private key material must not use web storage")

    if re.search(r'on(?:click|load|error)\s*=', HTML.read_text(encoding="utf-8"), re.I):
        raise SystemExit("Inline event handlers are not allowed; use app.js")

    print("ONE COMMON WORLD web UI integrity checks passed.")


if __name__ == "__main__":
    main()
