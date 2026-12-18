# general-mail-mcp

Vzdialený MCP server pre IMAP/SMTP e-mailové účty s OAuth prihlásením, pripájaný do Claude ako vlastný konektor (Streamable HTTP, endpoint `/mcp`).

## Čo vie

- `list_accounts`, `list_mailboxes`, `list_emails`, `search_emails` (text bez `since` len v mailoch z posledného roka), `get_email`, `get_emails`
- `get_attachment` – obsah prílohy: PDF, Word, Excel, PowerPoint, OpenDocument, text, CSV, HTML a priložený mail ako text (dlhý po častiach), obrázky zmenšené ako obrázok, naskenované PDF ako obrázky strán (po 3); staré .doc/.xls a zaheslované dokumenty nie
- `archive_emails`, `trash_emails`, `move_emails`, `mark_emails` – natrvalo nemaže nič
- `save_draft`, `send_email` (nový, odpoveď, odpoveď všetkým), `forward_email`, `send_draft`
- mail sa dá zadať cez `id` (platí v priečinku) alebo `message_id`, ktoré sa pri presune (napr. archivácii) nemení
- viac účtov naraz (aj desiatky; `id` účtu sa odvodí z adresy, ak nie je zadané), pri pripojení sa zaškrtnú schránky, ku ktorým bude mať prístup; odoslané maily sa ukladajú do Odoslaných
- prihlásenie heslom ku schránke (overí sa priamo na IMAP serveri), limit odoslaných mailov za hodinu

## Spustenie

```bash
npm ci
cp .env.example .env   # doplň hodnoty
node --env-file=.env src/server.js
```

Heslo ku schránke sa zadáva na `https://<PUBLIC_URL>/setup?token=<SETUP_TOKEN>`, nie v kóde ani v gite.

V Claude: Settings → Connectors → Add custom connector → `https://<PUBLIC_URL>/mcp`.

Gmail: `imap.gmail.com` (993) a `smtp.gmail.com` (465), heslo aplikácie (vyžaduje dvojstupňové overenie) a `"save_sent": false` (Gmail ukladá odoslané sám).

## Testy

```bash
npm test
```

Potrebuje Docker: testy spustia testovací poštový server [GreenMail](https://greenmail-mail-test.github.io/greenmail/) na `127.0.0.1:3143` (IMAP) a `:3025` (SMTP), lokálny server na portoch 3996, 3998 a 3999 a po skončení kontajner zmažú. Ku skutočnej schránke sa nepripájajú.

## Nasadenie

Produkčne beží ako Docker projekt (`node:22`) za Traefikom. Kód nie je v image: kontajner si pri štarte stiahne tento repozitár z gitu (`deploy/start.sh`: git pull vetvy `main`, `npm ci` pri zmene lockfile, štart servera). Nová verzia = `git push` do `main` a reštart kontajnera. Vzor konfigurácie je v `deploy/docker-compose.example.yml`; skutočná konfigurácia a tajné hodnoty v repozitári nie sú.
