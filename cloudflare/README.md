# Nasadenie na Cloudflare

Worker (`worker.js`) prepošle požiadavku Durable Objectu, ten spustí kontajner (verejný obraz `node:22-bookworm-slim`).
Kontajner si stiahne z tohto repozitára commit `CODE_COMMIT`, nainštaluje závislosti a spustí nezmenený server zo `src/`.
Disk kontajnera je dočasný, preto prihlásenia a heslá zo `/setup` drží úložisko Durable Objectu (`JURISDICTION`, EÚ).
Po 65 minútach nečinnosti kontajner zaspí. Prvá požiadavka potom čaká na štart (desiatky sekúnd), ďalšie idú hneď.

## Nastavenie

| Názov | Kde | Význam |
|---|---|---|
| `SETUP_TOKEN` | secret | otvára `/setup`; kým nie je zadaný, `/setup` je zatvorený. Po zadaní hesiel ho možno zmazať. |
| `LOGIN_PASSWORD` | secret, voliteľné | heslo na prihlásenie klientov; bez neho sa prihlasuje heslom k predvolenej schránke |
| `ACCOUNTS_JSON` | premenná v Cloudflare | schránky bez hesiel, tvar ako v `.env.example` |
| `PUBLIC_URL`, `CODE_REPO`, `CODE_COMMIT` | `wrangler.jsonc` | adresa a verzia kódu |

Heslá: `https://<PUBLIC_URL>/setup?token=<SETUP_TOKEN>`. Konektor v Claude: `https://<PUBLIC_URL>/mcp`.

## Nová verzia

Push do `main`, v `wrangler.jsonc` zmeniť `CODE_COMMIT` a `npx wrangler deploy` (alebo zmeniť premennú `CODE_COMMIT` v Cloudflare).
Zmena nastavenia reštartuje kontajner pri najbližšej požiadavke, prihlásenia ostanú.

## Rozdiely oproti VPS

- `npm run revoke-all` tu nefunguje. Všetky zariadenia odhlási zmena hesla k predvolenej schránke cez `/setup`.
- Odchádzajúca IP adresa nie je stála. Ak poštový server povoľuje len vybrané adresy, toto nasadenie naň nevyhovuje.

## Lokálne

`.dev.vars` s `ACCOUNTS_JSON`, `PUBLIC_URL=http://localhost:8787` a `JURISDICTION=`, potom `npx wrangler dev` (potrebuje Docker).
