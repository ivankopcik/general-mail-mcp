# general-mail-mcp

Vzdialený MCP server pre IMAP/SMTP e-mailové účty s OAuth prihlásením, pripájaný do Claude ako vlastný konektor (Streamable HTTP, endpoint `/mcp`).

## Čo vie

- `list_accounts`, `list_mailboxes`, `list_emails`, `search_emails`, `get_email`, `get_emails`
- `archive_emails`, `trash_emails`, `move_emails`, `mark_emails` – natrvalo nemaže nič
- `save_draft`, `send_email` (nový, odpoveď, odpoveď všetkým), `forward_email`, `send_draft`
- viac účtov naraz, odoslané maily sa ukladajú do Odoslaných
- prihlásenie heslom ku schránke (overí sa priamo na IMAP serveri), limit odoslaných mailov za hodinu

## Spustenie

```bash
npm ci
cp .env.example .env   # doplň hodnoty
node --env-file=.env src/server.js
```

Heslo ku schránke sa zadáva na `https://<PUBLIC_URL>/setup?token=<SETUP_TOKEN>`, nie v kóde ani v gite.

V Claude: Settings → Connectors → Add custom connector → `https://<PUBLIC_URL>/mcp`.

## Testy

```bash
npm test
```

Potrebuje Docker: testy spustia testovací poštový server [GreenMail](https://greenmail-mail-test.github.io/greenmail/) na `127.0.0.1:3143` (IMAP) a `:3025` (SMTP), lokálny server na portoch 3996, 3998 a 3999 a po skončení kontajner zmažú. Ku skutočnej schránke sa nepripájajú.

## Nasadenie

Produkčne beží ako Docker projekt (`node:22-alpine`) za Traefikom na Hostinger VPS. Kód sa do kontajnera nahráva ako `bundle.tgz` (`POST /__bundle` s hlavičkou `x-token`), overený cez `BUNDLE_SHA256`. Infra konfigurácia a tajné hodnoty v tomto repozitári nie sú.
