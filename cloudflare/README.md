# Nasadenie na Cloudflare

Worker (`worker.js`) prepošle požiadavku Durable Objectu, ten spustí kontajner s nezmeneným serverom zo `src/`.
Disk kontajnera je dočasný, preto prihlásenia a heslá zo `/setup` drží úložisko Durable Objectu (`JURISDICTION`, predvolene EÚ).
Po 65 minútach nečinnosti kontajner zaspí a pri ďalšej požiadavke sa sám spustí.

## Prvé nasadenie

1. Cloudflare účet s plánom Workers Paid (Containers vo Free nie sú).
2. Vo `wrangler.jsonc` nastav `PUBLIC_URL` (bez `/mcp`).
3. Workers & Pages → Create application → Import a repository → tento repozitár. Deploy command: `npx wrangler deploy`.
4. Worker → Settings → Variables and Secrets, typ Secret:
   - `LOGIN_PASSWORD` (aspoň 12 znakov)
   - `SETUP_TOKEN` (dlhý náhodný reťazec)
   - `ACCOUNTS_JSON` (tvar ako v `.env.example`, bez hesiel)
5. `https://<PUBLIC_URL>/setup?token=<SETUP_TOKEN>`: heslá k schránkam.
6. Claude → Settings → Connectors → Add custom connector → `https://<PUBLIC_URL>/mcp`.

Ďalšie nasadenie = push do `main`. Nová verzia aj zmena nastavenia reštartujú kontajner pri najbližšej požiadavke.

## Rozdiely oproti VPS

- `npm run revoke-all` tu nefunguje. Všetky zariadenia odhlási zmena hesla k predvolenej schránke cez `/setup`.
- Odchádzajúca IP adresa nie je stála. Ak poštový server povoľuje len vybrané adresy, toto nasadenie naň nevyhovuje.

## Lokálne

`.dev.vars` so secrets, `PUBLIC_URL=http://localhost:8787` a `JURISDICTION=`, potom `npx wrangler dev` (potrebuje Docker).
