# CLAUDE.md

Vzdialený MCP server (Node.js, ESM) pre IMAP/SMTP schránky, pripájaný do Claude ako vlastný konektor. Primárne pre schránku ivan@forbestclients.com (Websupport), aby bola dostupná z claude.ai, mobilu, desktopu aj Claude Code, nielen cez lokálny `email-fbc` MCP na Macu.

Komunikuj po slovensky (s diakritikou). Komentáre a texty v kóde sú po slovensky, drž sa toho.

## Príkazy

```bash
npm ci
node --env-file=.env src/server.js     # lokálne spustenie (.env podľa .env.example)
npm run revoke-all                     # zruší všetky OAuth tokeny aj zapamätané zariadenia
node --check src/*.js                  # rýchla kontrola syntaxe
npm test                               # celá sada testov (potrebuje Docker)
```

Testy (`test/`): `npm test` spustí GreenMail v Dockeri (127.0.0.1:3143 IMAP, :3025 SMTP), vytvorí priečinky, spustí testy konfigurácie, testy nad triedami (`unit.test.mjs`), HTTP testy proti lokálnemu serveru (`http.test.mjs`: OAuth, blokovanie, MCP nástroje, čítanie príloh zo súborov, ktoré testy samy vytvoria: `makePdf` aj s naskenovanými stranami, `makeZip` v `lib.mjs`) a testy zmeny hesla (`password-change.test.mjs`), potom kontajner zmaže (`KEEP_GREENMAIL=1` ho nechá). Nikdy netestuj proti ostrej schránke. Pri zmene správania pridaj alebo uprav test.

## Architektúra (`src/`)

- `server.js` – Express 5. Endpointy: OAuth router zo SDK (`/.well-known/*`, `/authorize`, `/token`, `/register`), `POST /oauth/login`, `POST /mcp` (Streamable HTTP, za bearer auth, stateless), `GET|POST /setup` (zadanie hesla ku schránke, chránené `SETUP_TOKEN`), `GET /healthz`. Prihlásenie do OAuth ide aj heslom ku schránke: známe heslo sa porovná lokálne, neznáme sa overí na IMAP. Keď sa heslo k schránke zmení (cez `/setup` alebo prihlásením novým heslom), odhlásia sa všetky zariadenia.
- `oauth.js` – OAuth 2.1 server pre jedného vlastníka (DCR, PKCE). Tokeny ukladá len ako SHA-256 hash do `DATA_DIR/oauth.json`. Registrácie klientov bez tokenu sa po 30 dňoch nečinnosti (`last_used_at`, inak čas registrácie) zmažú pri štarte a pri vydaní tokenu; pri strope 200 registrácií ustúpia len registrácie bez tokenu, nikdy fungujúce pripojenie. Pri prihlásení vlastník zaškrtne schránky, ku ktorým bude mať pripojenie prístup (napr. ChatGPT len `trnava`); výber sa uloží do tokenu (`accounts`, zachová sa pri obnove) a `/mcp` potom ukazuje len tieto účty (`Accounts.subset`). Tokeny spred zavedenia výberu nemajú `accounts` a vidia všetky účty. Povolené spätné adresy klientov: `ALLOWED_REDIRECT_HOSTS` (predvolene claude.ai, claude.com, chatgpt.com, localhost). Heslo sa pýta pri každom pripojení (aj zo zapamätaného zariadenia). Blokovanie chybných prihlásení: 5 na IP a 10 spolu za 15 minút. Zapamätané zariadenie (cookie `fbc_owner` po `/setup` alebo úspešnom prihlásení, najviac 50, pri prekročení ide preč najdlhšie nepoužité) má len vlastný limit 5: globálny ho neblokuje a jeho chybné pokusy sa do globálneho nepočítajú. Overenie neznámeho hesla na IMAP: najviac 2 neúspešné za hodinu pre cudzie pokusy a 2 pre zapamätané zariadenia spolu (ochrana pred fail2ban poskytovateľa).
- `config.js` – načítanie env premenných a účtov (`ACCOUNTS_JSON` alebo `ACCOUNTS_FILE`, prípadne jeden účet cez `IMAP_HOST`/`IMAP_USER`/…). Validácia, pri chybe `process.exit(1)`.
- `secrets.js` – heslá zadané cez `/setup`, uložené v `DATA_DIR/secrets.json` (práva 600).
- `mail.js` – trieda `Accounts` / účet: ImapFlow, mailparser, nodemailer. Čítanie cez EXAMINE + BODY.PEEK. `MailError` (chyba s kódom pre klienta) je v `errors.js`.
- `attachments.js` – čítanie príloh pre `get_attachment`. Zoznam príloh (aj `attachments` v `get_email`, s poradím `index`) sa berie z IMAP BODYSTRUCTURE (`attachmentParts` v `mail.js`) a z IMAP sa stiahne len vybraná časť (`download`, nie celý mail). Text z PDF (`unpdf`), docx/xlsx/pptx/odt/ods/odp (vlastná čítačka ZIP a XML, bez ďalších knižníc), HTML (`html-to-text`), priloženého mailu a textu (UTF-8, inak windows-1250) sa ťahá vo vlákne `attachments-worker.js` s limitom času (45 s) a pamäte; dlhý text po častiach (`offset`, `next_offset`). Obrázky zmenší `sharp` (max 1568 px, bez EXIF). Strany PDF bez textu (skeny; `pages_without_text`, parameter `page`) prevedie na JPEG samostatný proces `pdf-pages.js` (PDFium ako WebAssembly, JPEG cez `jpeg-js`, po 3 stranách, `next_page`): PDF.js by na sken A4 potreboval dvojnásobok pamäte a `sharp` v tom procese ďalších ~50 MB. Proces nedostane env servera, má `oom_score_adj` 1000, takže pri nedostatku pamäte kontajner ukončí jeho, nie server (chyba `too_large`). Prílohy sa spracúvajú po jednej. Limity (príloha do 23 MB, ZIP po rozbalení 25/60 MB, dlhé PDF po 300 stranách) sú nastavené pre kontajner s 384 MB pamäte; pri zmene over pamäť v `node:22` s `--memory 384m` (sken A4 v 400 DPI s 12 stranami prejde aj pri serveri s ~200 MB).
- Log (`docker compose logs app`): `[nástroj] <klient>(<6 znakov client_id>) <nástroj> schránka=<id> ok|CHYBA <kód> <ms>` pri každom volaní (pri `list_emails`/`search_emails` navyše `hľadanie=<názvy filtrov>` a `nájdené=<počet>`, nikdy hľadaný text, `since(rok)` = text hľadaný len v poslednom roku; pri `get_attachment` `formát=<pdf, docx, obrázok …>`, pri stranách PDF ako obrázkoch aj `obrázky=<počet>`, nikdy názov súboru), `[prihlásenie] …` (povolené so schránkami a IP, nesprávne heslo, zablokované, zamietnuté), `[oauth] …` (nový klient, zrušený token, obnovené prihlásenie, zamietnutá obnova alebo výmena kódu s dôvodom, odmietnutý `/mcp` s dôvodom: chýba token, neznámy token, komu a kedy expiroval), `[mail] …` (IMAP pripojenie, odoslaný mail). Expirované access tokeny (len hash) ostávajú v `oauth.json` ešte 7 dní, aby log vedel povedať, komu expirovali. Nikdy obsah mailov, adresy, predmety, heslá ani tokeny; text od klienta sa čistí od riadiacich znakov. `LOG_LEVEL=silent` log vypne (testy ho zapínajú len pre HTTP testy a kontrolujú jeho obsah).
- ID mailu (IMAP UID) platí len v jednom priečinku a pri presune sa mení (hodinová úloha archivuje). Preto `get_email`, `get_attachment`, `forward_email` (`message_id`) a `save_draft`, `send_email` (`reply_to_message_id`) vedia mail nájsť aj podľa Message-ID: hľadá sa v zadanom priečinku, potom INBOX, archív, odoslané, koncepty, kôš (`Account.locateByMessageId`, `resolveOne`).
- `tools.js` – registrácia MCP nástrojov (zod schémy): `list_accounts`, `list_mailboxes`, `list_emails`, `search_emails`, `get_email`, `get_attachment`, `get_emails`, `archive_emails`, `trash_emails`, `move_emails`, `mark_emails`, `save_draft`, `send_email`, `forward_email`, `send_draft`.

## Pravidlá, ktoré sa nesmú porušiť

- **Žiadne trvalé mazanie.** Len presun do koša. Jediná výnimka: koncept, ktorý sa práve odoslal cez `send_draft`.
- **Čítanie nikdy neoznačí mail ako prečítaný** (EXAMINE, BODY.PEEK).
- Odosielanie len na výslovný pokyn používateľa; limit `SEND_LIMIT_PER_HOUR` na účet. Odoslané sa ukladajú do Odoslaných (`save_sent`, pre Gmail `false`).
- **Repozitár je verejný.** Nikdy necommituj `.env`, heslá, tokeny, `accounts.json`, `data/` ani produkčný docker-compose (obsahuje infra a osobné údaje).

## Produkčné nasadenie

- URL konektora: `https://mail-mcp.demo.forbestclients.com/mcp` (v Claude: Settings → Connectors → Add custom connector).
- Beží na Hostinger VPS `general.server.forbestclients.com` (VM 1443764) ako Docker Compose projekt `fbc-mail-mcp` (`/docker/fbc-mail-mcp/docker-compose.yml`): `node:22` (obsahuje git), používateľ 1000, za Traefikom (externá sieť `carcaido_carcaido`), volume `fbc-mail-home` → `/home/node` (kód v `app/` ako git klon, dáta v `data/`). IMAP `imap.m1.websupport.sk:993`, SMTP `smtp.m1.websupport.sk:465`. V `ACCOUNTS_JSON` má účet `fbc` nastavené `mailboxes.sent: "INBOX.Sent Messages"` (to používa Apple Mail; `INBOX.Sent` so special-use `\Sent` je starý, nepoužívaný priečinok) a podpis bez úvodného pozdravu (pozdrav píše Claude do textu). Na serveri bežia aj iné projekty: meň len `fbc-mail-mcp`.
- Prístup: SSH na server (prihlasovacie údaje sú v lokálnej pamäti Claude, nie v repozitári) alebo Hostinger konektor (`vps_docker_get`, `vps_docker_create`, `vps_docker_logs`). Compose obsahuje tajomstvá (`LOGIN_PASSWORD`, `SETUP_TOKEN`, `ACCOUNTS_JSON`): nikam ich nekopíruj ani nevypisuj, pri čítaní ich maskuj.
- **Ako sa nasadzuje kód: git pull.** Kód nie je v image. Príkaz v compose pri prvom štarte naklonuje `GIT_REPO` (tento repozitár) do `/home/node/app` a pri každom štarte spustí `deploy/start.sh`: `git fetch` + checkout `origin/$GIT_BRANCH` (main), `npm ci --omit=dev` len pri zmene `package-lock.json`, `node src/server.js`. Ak git nie je dostupný, spustí naposledy stiahnutý kód. Vzor: `deploy/docker-compose.example.yml`.
- **Postup pri novej verzii** (zmena na produkcii vyžaduje súhlas Ivana):
  1. `npm test`, zlúčiť do `main`, `git push origin main`.
  2. Reštart kontajnera: na serveri `cd /docker/fbc-mail-mcp && docker compose restart app` (alebo reštart cez Hostinger konektor). Pri zmene `package-lock.json` štart spustí `npm ci` (potrebuje npm registry, trvá dlhšie); natívne balíky (`sharp`) over pred nasadením v `node:22` na Linuxe. Kontajner má limit pamäte 384 MB.
  3. V logu (`docker compose logs --tail 20 app`) over riadok `[deploy] kód: <commit>` a `/healthz` → `{"ok":true,"server":"FBC Mail"}`.
- **Návrat na staršiu verziu:** do `environment` v compose pridaj `GIT_COMMIT: <sha>` a `docker compose up -d`; po oprave ho odstráň.
- Pred zmenou premenných v compose over, že číselné hodnoty (`SEND_LIMIT_PER_HOUR`, `MAX_ATTACHMENT_MB`, `*_TTL_*`, `TRUST_PROXY_HOPS`, porty) prejdú validáciou v `config.js`, inak server nenaštartuje.

## Stav (december 2026)

- 2. 12. 2026 prepnuté na nasadenie cez git; beží `main` s opravami z code review. Záloha pôvodného nasadenia (bundle): `/docker/fbc-mail-mcp/docker-compose.yml.bak-bundle-20261202102615` a `/home/node/app.old-20261202102620` vo volume, po overení sa dajú zmazať.
- Heslá k schránkam sú zadané, Websupport (Dovecot) po prihlásení ohlasuje UIDPLUS aj MOVE. Hodinová naplánovaná úloha Claude (starý token bez výberu, vidí obe schránky) beží cez tento konektor okolo xx:03 a archivuje vo `fbc`.
- Druhý účet `trnava` (poslanecká schránka na mestskom serveri: Courier-IMAP bez MOVE a SPECIAL-USE, s UIDPLUS; Postfix 587 so STARTTLS). Priečinky nastavené ručne: sent `INBOX.Sent Messages`, archive `INBOX.Archive`. Pripája sa k nemu ChatGPT, len k tejto schránke. Hľadanie podľa textu (`query`) je na ňom pomalé (desiatky sekúnd), preto `query` bez `since` hľadá len v poslednom roku.
- Podpis pre `trnava` zatiaľ nie je nastavený (čaká sa na Ivana).
