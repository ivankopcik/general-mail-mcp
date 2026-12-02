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

Testy (`test/`): `npm test` spustí GreenMail v Dockeri (127.0.0.1:3143 IMAP, :3025 SMTP), vytvorí priečinky, spustí testy konfigurácie, testy nad triedami (`unit.test.mjs`), HTTP testy proti lokálnemu serveru (`http.test.mjs`: OAuth, blokovanie, MCP nástroje) a testy zmeny hesla (`password-change.test.mjs`), potom kontajner zmaže (`KEEP_GREENMAIL=1` ho nechá). Nikdy netestuj proti ostrej schránke. Pri zmene správania pridaj alebo uprav test.

## Architektúra (`src/`)

- `server.js` – Express 5. Endpointy: OAuth router zo SDK (`/.well-known/*`, `/authorize`, `/token`, `/register`), `POST /oauth/login`, `POST /mcp` (Streamable HTTP, za bearer auth, stateless), `GET|POST /setup` (zadanie hesla ku schránke, chránené `SETUP_TOKEN`), `GET /healthz`. Prihlásenie do OAuth ide aj heslom ku schránke: známe heslo sa porovná lokálne, neznáme sa overí na IMAP. Keď sa heslo k schránke zmení (cez `/setup` alebo prihlásením novým heslom), odhlásia sa všetky zariadenia.
- `oauth.js` – OAuth 2.1 server pre jedného vlastníka (DCR, PKCE). Tokeny ukladá len ako SHA-256 hash do `DATA_DIR/oauth.json`. Blokovanie chybných prihlásení: 5 na IP a 10 spolu za 15 minút, zapamätané zariadenie (cookie `fbc_owner`) sa neblokuje; overenie neznámeho hesla na IMAP najviac 3 neúspešné za hodinu.
- `config.js` – načítanie env premenných a účtov (`ACCOUNTS_JSON` alebo `ACCOUNTS_FILE`, prípadne jeden účet cez `IMAP_HOST`/`IMAP_USER`/…). Validácia, pri chybe `process.exit(1)`.
- `secrets.js` – heslá zadané cez `/setup`, uložené v `DATA_DIR/secrets.json` (práva 600).
- `mail.js` – trieda `Accounts` / účet: ImapFlow, mailparser, nodemailer. Čítanie cez EXAMINE + BODY.PEEK.
- `tools.js` – registrácia MCP nástrojov (zod schémy): `list_accounts`, `list_mailboxes`, `list_emails`, `search_emails`, `get_email`, `get_emails`, `archive_emails`, `trash_emails`, `move_emails`, `mark_emails`, `save_draft`, `send_email`, `forward_email`, `send_draft`.

## Pravidlá, ktoré sa nesmú porušiť

- **Žiadne trvalé mazanie.** Len presun do koša. Jediná výnimka: koncept, ktorý sa práve odoslal cez `send_draft`.
- **Čítanie nikdy neoznačí mail ako prečítaný** (EXAMINE, BODY.PEEK).
- Odosielanie len na výslovný pokyn používateľa; limit `SEND_LIMIT_PER_HOUR` na účet. Odoslané sa ukladajú do Odoslaných (`save_sent`, pre Gmail `false`).
- **Repozitár je verejný.** Nikdy necommituj `.env`, heslá, tokeny, `accounts.json`, `data/` ani produkčný docker-compose (obsahuje infra a osobné údaje).

## Produkčné nasadenie

- URL konektora: `https://mail-mcp.demo.forbestclients.com/mcp` (v Claude: Settings → Connectors → Add custom connector).
- Beží na Hostinger VPS `general.server.forbestclients.com` (VM 1443764) ako Docker Compose projekt `fbc-mail-mcp`: `node:22-alpine`, za Traefikom (externá sieť `carcaido_carcaido`), volume `fbc-mail-home` → `/home/node` (kód v `app/`, dáta v `data/`). IMAP `imap.m1.websupport.sk:993`, SMTP `smtp.m1.websupport.sk:465`.
- Spravuje sa cez **Hostinger konektor** (`vps_docker_get`, `vps_docker_create`, `vps_docker_logs`, `vps_docker_containers`). `vps_docker_get` vráti aktuálny compose aj `.env` (`LOGIN_PASSWORD`, `SETUP_TOKEN`) – tajomstvá nikam nekopíruj ani nevypisuj používateľovi.
- **Ako sa nasadzuje kód:** kód nie je v image. Kontajner pri štarte skontroluje `bundle.tgz` proti `BUNDLE_SHA256` v compose. Ak nesedí alebo chýba, spustí malý prijímač, ktorý čaká na `POST /__bundle` s hlavičkou `x-token: <SETUP_TOKEN>` a telom presne s daným sha256. Potom rozbalí, spustí `npm ci --omit=dev` (len pri zmene lockfile) a `node src/server.js`.
- **Postup pri novej verzii:**
  1. `tar czf bundle.tgz package.json package-lock.json src` (bez `node_modules`), spočítaj `sha256sum`.
  2. Načítaj compose cez `vps_docker_get`, zmeň len `BUNDLE_SHA256`, nasaď cez `vps_docker_create` s rovnakým `environment`.
  3. Počkaj, kým `/healthz` vráti `{"ok":true,"waiting_for_code":true}`, a nahraj `curl -H "x-token: …" --data-binary @bundle.tgz https://mail-mcp.demo.forbestclients.com/__bundle`.
  4. Over `/healthz` → `{"ok":true,"server":"FBC Mail"}`. Zmena na produkcii vyžaduje súhlas Ivana.
- Verzia v gite (commit `1fce3df`) zodpovedá nasadenému bundlu so sha256 `9e678ef92d8845475518ad329b15d9fa7663c991b1506f356eb8c68f5f53811c`.
- Opravy z code review (december 2026, vetva `fix/code-review`) ešte nie sú nasadené. Pred nasadením over, že číselné premenné v produkčnom compose (`SEND_LIMIT_PER_HOUR`, `MAX_ATTACHMENT_MB`, `*_TTL_*`, `TRUST_PROXY_HOPS`, porty) prejdú novou validáciou, inak server nenaštartuje.

## Stav (december 2026)

- Server beží. Ivan ešte musí zadať heslo ku schránke na `/setup` a pridať konektor v Claude; potom treba otestovať čítanie, archiváciu a koncepty na ostrej schránke.
- Následne prepnúť inbox dashboard (Claude artefakt) a hodinovú naplánovanú úlohu z Mac konektora `email-fbc` na tento konektor.
