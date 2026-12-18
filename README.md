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

## Schránka len na čítanie

Účet s `"access": "read"` sa len číta: priečinky sa otvárajú cez EXAMINE a presun, archív, kôš, príznaky, koncepty aj odosielanie skončia chybou `read_only` (kontroluje to trieda `Account`, nie len nástroj). Predvolene `"access": "full"`; iná hodnota ako `full` znamená len čítanie. `list_accounts` ukazuje `access`. Kontrola platí pre metódy triedy; `getClient()` a `withClient()` dávajú surové IMAP spojenie bez kontroly a mimo knižnice sa nemajú používať.

## Použitie ako knižnica

Iná služba (napr. ako git submodule v npm workspace) môže schránky čítať priamo, bez servera, OAuth a premenných prostredia:

```js
import { createAccounts, MailError } from 'fbc-mail-mcp/lib';

const accounts = createAccounts(rawAccounts, {     // rawAccounts: rovnaký tvar ako ACCOUNTS_JSON
  getPassword: (accountId, kind, email) => heslo,  // synchrónne, kind = imap | smtp; '' = heslo nie je
  maxConnections: 5,                               // najviac súčasne otvorených IMAP spojení (predvolene bez obmedzenia)
  idleCloseMs: 30_000,                             // nečinné spojenie sa zavrie (predvolene 90 s)
  log: (...a) => mojLog(...a),                     // predvolene console.log('[mail]', ...)
});
const acc = accounts.get('predajna-1');
const r = await acc.fetchNew({ mailbox: 'INBOX', uidValidity, afterUid, limit: 100 });
// uložiť r.uid_validity a r.highest_uid, pri r.has_more zavolať znova
await accounts.closeAll();                         // koniec práce: potom už MailError closed
```

Import knižnice nečíta premenné prostredia, nespúšťa server ani časovače a nevolá `process.exit`: chyba konfigurácie je výnimka `MailError` s kódom `invalid_config`. Ďalšie voľby: `sendLimitPerHour`, `maxAttachmentBytes`, `defaultAccount`, `setupHint`, `env` (pre `password_env`). `closeAll()` je koniec práce (napr. pri vypínaní): čakajúce požiadavky skončia chybou `closed`, spojenia sa zavrú a nové sa už neotvoria; na uvoľnenie spojení medzi behmi stačí `idleCloseMs`. `readAttachment(file, opts)` číta z kópie, buffer volajúceho ostane nezmenený. Export: `createAccounts`, `Accounts`, `Account`, `MailError`, `assignAccountIds`, `normalizeAccounts`, `mailUrl`, `readAttachment`, `detectKind`.

`fetchNew` vráti maily s UID väčším ako `afterUid` od najstaršieho (najviac `limit`, strop 200) a `{ uid_validity, uid_validity_changed, highest_uid, has_more }`. Pri zmenenej alebo nezadanej `uidValidity` vráti maily od začiatku priečinka (so `since` len doručené od toho dňa). Položka má navyše `references`, `flags` a `headers` (hlavičky na triedenie pošty: `list_id`, `list_unsubscribe`, `auto_submitted`, `precedence`, `delivered_to[]`, `x_original_to`, `x_forwarded_to`; sťahujú sa bez tela, rovnaké `headers` vracia aj `getEmails`/`get_email`), pri Gmaile (`X-GM-EXT-1`) aj `thread_id`, `gm_msgid` a `labels`. Pri Gmaile stačí sledovať `await acc.specialMailbox('all')` (prijaté aj odoslané), inak INBOX a `specialMailbox('sent')`.

## Testy

```bash
npm test
```

Potrebuje Docker: testy spustia testovací poštový server [GreenMail](https://greenmail-mail-test.github.io/greenmail/) na `127.0.0.1:3143` (IMAP) a `:3025` (SMTP), lokálny server na portoch 3996, 3998 a 3999 a po skončení kontajner zmažú. Ku skutočnej schránke sa nepripájajú.

## Nasadenie

Produkčne beží ako Docker projekt (`node:22`) za Traefikom. Kód nie je v image: kontajner si pri štarte stiahne tento repozitár z gitu (`deploy/start.sh`: git pull vetvy `main`, `npm ci` pri zmene lockfile, štart servera). Nová verzia = `git push` do `main` a reštart kontajnera. Vzor konfigurácie je v `deploy/docker-compose.example.yml`; skutočná konfigurácia a tajné hodnoty v repozitári nie sú.

Nasadenie na Cloudflare (Workers + Containers): `cloudflare/README.md`.
