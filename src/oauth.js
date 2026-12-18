// Jednoduchý OAuth 2.1 autorizačný server pre jedného vlastníka.
// Claude (claude.ai, mobil, desktop, Claude Code) sa zaregistruje cez Dynamic Client Registration,
// presmeruje ťa na prihlasovaciu stránku tohto servera, zadáš LOGIN_PASSWORD a Claude dostane token.
// Tokeny sa ukladajú len ako SHA-256 hash do DATA_DIR/oauth.json.

import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { InvalidGrantError, InvalidRequestError, InvalidTokenError, InvalidClientMetadataError } from '@modelcontextprotocol/sdk/server/auth/errors.js';
import { config } from './config.js';

const CODE_TTL_MS = 5 * 60 * 1000;
const PENDING_TTL_MS = 15 * 60 * 1000;
const SCOPES = ['mail'];
const OWNER_COOKIE = 'fbc_owner';

// Ochrana proti hádaniu hesla. Okno 15 minút. IP berie Express z X-Forwarded-For podľa TRUST_PROXY_HOPS
// (za Traefikom 1 = adresa, ktorú doplnil Traefik, klient ju nepodvrhne). Globálny limit platí bez ohľadu na IP;
// vlastníka nezablokuje: zapamätané zariadenie (po /setup alebo úspešnom prihlásení) má len vlastné počítadlo.
const FAIL_WINDOW_MS = 15 * 60 * 1000;
const MAX_FAILURES_PER_SOURCE = 5; // jedna IP adresa alebo jedno zapamätané zariadenie
const MAX_FAILURES_GLOBAL = 10;    // spolu, proti hádaniu z mnohých adries
const MAX_OWNER_SESSIONS = 50;     // najviac zapamätaných zariadení naraz
// Neznáme heslo overujeme aj na IMAP serveri schránky. Neúspešné pokusy tam obmedzíme, aby poskytovateľ
// (fail2ban) nezablokoval IP adresu servera alebo samotnú schránku. Dva oddelené limity: cudzie pokusy
// a spoločný pre všetky zapamätané zariadenia (cudzí ho nevyčerpajú). Spolu teda najviac 4 za hodinu.
const IMAP_CHECK_WINDOW_MS = 60 * 60 * 1000;
const MAX_IMAP_CHECK_FAILURES = 2; // na jeden limit
// Expirovaný access token (len hash) ostane ešte 7 dní v oauth.json. Neplatí, ale log vďaka nemu vie povedať,
// ktorému klientovi expiroval (napr. Claude si zabudol obnoviť prihlásenie).
const KEEP_EXPIRED_ACCESS_S = 7 * 86400;
// Registrácie klientov (DCR) bez platného tokenu sa po 30 dňoch nečinnosti zmažú (nedokončené pripojenia,
// odobraté konektory). Registrovať sa môže ktokoľvek, preto je aj strop počtu; pri ňom ustúpia len
// registrácie bez tokenu, nikdy pripojenie, ktoré sa prihlásilo a funguje.
const UNUSED_CLIENT_S = 30 * 86400;
const MAX_CLIENTS = 200;

const safeEqual = (a, b) => crypto.timingSafeEqual(
  crypto.createHash('sha256').update(String(a)).digest(),
  crypto.createHash('sha256').update(String(b)).digest(),
);

// Záznam udalostí prihlasovania do logu (bez hesiel a tokenov). Text od klienta (názov) sa čistí od riadiacich
// znakov, aby sa do logu nedal podstrčiť falošný riadok.
const log = (...a) => { if (config.logLevel !== 'silent') console.log(...a); };
export const logSafe = (v, max = 60) => String(v ?? '').replace(/[\x00-\x1f\x7f]+/g, ' ').slice(0, max);

const sha = s => crypto.createHash('sha256').update(String(s)).digest('hex');
const rand = (n = 32) => crypto.randomBytes(n).toString('base64url');
const now = () => Math.floor(Date.now() / 1000);

export function escapeHtml(s) {
  return String(s ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
}

class Store {
  constructor(file) {
    this.file = file;
    this.mtime = 0;
    this.data = { clients: {}, access: {}, refresh: {}, owner: {} };
    try { fs.mkdirSync(path.dirname(file), { recursive: true }); } catch {}
    this.reload();
  }
  // Ak súbor zmenil iný proces (napr. --revoke-all), načíta ho znova.
  reload() {
    try {
      const st = fs.statSync(this.file);
      if (st.mtimeMs === this.mtime) return;
      this.data = { clients: {}, access: {}, refresh: {}, owner: {}, ...JSON.parse(fs.readFileSync(this.file, 'utf8')) };
      this.mtime = st.mtimeMs;
    } catch (err) {
      if (err.code !== 'ENOENT') console.error('[oauth] nepodarilo sa načítať', this.file, err.message);
    }
  }
  save() {
    const tmp = this.file + '.tmp';
    fs.writeFileSync(tmp, JSON.stringify(this.data, null, 1), { mode: 0o600 });
    fs.renameSync(tmp, this.file);
    try { this.mtime = fs.statSync(this.file).mtimeMs; } catch {}
  }
  prune() {
    const t = now();
    for (const k of ['access', 'refresh', 'owner']) {
      const keep = k === 'access' ? KEEP_EXPIRED_ACCESS_S : 0;
      for (const [h, v] of Object.entries(this.data[k] || {})) if (v.expiresAt && v.expiresAt + keep < t) delete this.data[k][h];
    }
    let removed = 0;
    for (const id of this.unusedClients()) {
      if (this.lastActive(id) + UNUSED_CLIENT_S < t) { delete this.data.clients[id]; removed++; }
    }
    return removed;
  }
  // Tokeny spred verzie 1.5 majú vo výbere schránok (accounts) id účtov. Id sa však môže neskôr zmeniť
  // (odvodzuje sa z adresy, config.js) a pripadnúť inej schránke, preto ich raz prevedieme na adresy podľa id,
  // ktoré platia pri štarte (pri prechode na 1.5 rovnaké ako predtým). Neznáme id sa vynechá. Vráti počet tokenov.
  migrateAccounts() {
    const emailById = new Map(config.accounts.map(a => [a.id, a.email]));
    let changed = 0;
    for (const k of ['access', 'refresh']) {
      for (const v of Object.values(this.data[k] || {})) {
        if (!Array.isArray(v.accounts) || v.accounts.every(x => String(x).includes('@'))) continue;
        v.accounts = [...new Set(v.accounts.map(x => (String(x).includes('@') ? String(x) : emailById.get(String(x)))).filter(Boolean))];
        changed++;
      }
    }
    return changed;
  }
  // Klienti bez tokenu (ani expirovaného access tokenu, ktorý sa ešte drží kvôli logu), najdlhšie nečinní prví.
  unusedClients() {
    const withTokens = new Set([...Object.values(this.data.access), ...Object.values(this.data.refresh)].map(v => v.clientId));
    return Object.keys(this.data.clients).filter(id => !withTokens.has(id)).sort((a, b) => this.lastActive(a) - this.lastActive(b));
  }
  // posledné použitie (prihlasovanie, vydanie alebo obnova tokenu), inak čas registrácie
  lastActive(id) {
    const c = this.data.clients[id] || {};
    return c.last_used_at || c.client_id_issued_at || 0;
  }
  touchClient(id) {
    const c = this.data.clients[id];
    if (c) c.last_used_at = now();
  }
}

export class OwnerOAuthProvider {
  constructor() {
    this.store = new Store(path.join(config.dataDir, 'oauth.json'));
    const removed = this.store.prune();
    const migrated = this.store.migrateAccounts();
    if (removed || migrated) this.store.save();
    if (removed) log(`[oauth] zmazané nepoužívané registrácie klientov (bez prihlásenia viac ako 30 dní): ${removed}`);
    if (migrated) log(`[oauth] výber schránok v tokenoch prevedený z id účtov na adresy schránok: ${migrated}`);
    this.codes = new Map();    // code -> {...}
    this.pending = new Map();  // reqId -> {clientId, params, expires}
    this.failures = [];             // časy neúspešných prihlásení (všetky adresy spolu)
    this.failuresByKey = new Map(); // 'ip:…' alebo 'owner:…' -> časy neúspešných prihlásení
    this.imapCheckFailures = { others: [], owner: [] }; // neúspešné overenia hesla na IMAP ({ at }), menia sa na mieste
    // nastaví server.js: { matchesKnown(pw) – lokálne porovnanie s uloženým heslom, verifyRemote(pw) – overenie na IMAP }
    this.mailboxPassword = null;
    const store = this.store;

    this.clientsStore = {
      getClient: id => { store.reload(); return store.data.clients[id]; },
      registerClient: client => {
        store.reload();
        for (const uri of client.redirect_uris || []) {
          let u;
          try { u = new URL(uri); } catch { throw new InvalidClientMetadataError('Neplatné redirect_uri'); }
          const host = u.hostname.toLowerCase();
          const ok = config.allowedRedirectHosts.some(h => host === h || host.endsWith('.' + h));
          const loopback = ['localhost', '127.0.0.1', '[::1]'].includes(host);
          if (!ok || (u.protocol !== 'https:' && !loopback)) {
            throw new InvalidClientMetadataError(`redirect_uri ${uri} nie je povolené`);
          }
        }
        const full = { ...client, client_id: client.client_id || rand(16), client_id_issued_at: client.client_id_issued_at || now() };
        // obmedzíme počet registrácií, aby súbor nerástol donekonečna; ustúpia len registrácie bez tokenu
        const over = Object.keys(store.data.clients).length + 1 - MAX_CLIENTS;
        if (over > 0) {
          const unused = store.unusedClients();
          if (unused.length < over) {
            log('[oauth] registrácia nového klienta odmietnutá: priveľa registrácií');
            throw new InvalidClientMetadataError('Priveľa registrovaných klientov, skús to neskôr.');
          }
          for (const id of unused.slice(0, over)) delete store.data.clients[id];
        }
        store.data.clients[full.client_id] = full;
        store.save();
        const hosts = [...new Set((full.redirect_uris || []).map(u => new URL(u).host))].join(', ');
        log(`[oauth] nový klient ${this.clientLabel(full.client_id)} (presmerovanie na ${logSafe(hosts, 120)})`);
        return full;
      },
    };
  }

  // Krok 1: Claude nás pošle na /authorize -> ukážeme prihlasovací formulár
  async authorize(client, params, res) {
    this.gc();
    // klient práve prihlasuje: jeho registrácia sa nesmie zmazať ako nepoužívaná skôr, než dostane token
    this.store.reload();
    this.store.touchClient(client.client_id);
    this.store.save();
    const reqId = rand(24);
    this.pending.set(reqId, { clientId: client.client_id, params, expires: Date.now() + PENDING_TTL_MS });
    res.status(200).type('html').send(loginPage({ reqId, clientName: client.client_name || 'Claude' }));
  }

  // ----- „zapamätané zariadenie“ vlastníka (cookie po /setup alebo úspešnom prihlásení) -----
  // Heslo nenahrádza: slúži len na to, aby cudzie chybné pokusy nezablokovali prihlásenie vlastníka.
  createOwnerSession(res) {
    this.store.reload();
    const tok = rand(32);
    const days = 365;
    const owner = this.store.data.owner = this.store.data.owner || {};
    owner[sha(tok)] = { expiresAt: now() + days * 86400, lastUsed: now() };
    // strop počtu zapamätaných zariadení (napr. prehliadače, ktoré cookies neuchovávajú):
    // preč idú tie, ktoré sa najdlhšie nepoužili (nie najstaršie, to býva hlavný prehliadač)
    const used = k => owner[k].lastUsed || owner[k].expiresAt - days * 86400;
    const keys = Object.keys(owner).sort((a, b) => used(a) - used(b));
    for (const k of keys.slice(0, Math.max(0, keys.length - MAX_OWNER_SESSIONS))) delete owner[k];
    this.store.save();
    res.append('Set-Cookie', `${OWNER_COOKIE}=${tok}; Max-Age=${days * 86400}; Path=/; HttpOnly; Secure; SameSite=Lax`);
  }

  // Po úspešnom overení hesla: platné zapamätané zariadenie si poznačí použitie, inak dostane nové.
  rememberDevice(req, res) {
    const key = this.ownerKey(req);
    if (!key) { this.createOwnerSession(res); return; }
    this.store.data.owner[key].lastUsed = now(); // ownerKey práve načítal aktuálny stav
    this.store.save();
  }

  // Hash platnej cookie zapamätaného zariadenia, inak null. Prejde všetky cookies s týmto menom
  // (prehliadač môže poslať aj cudziu s rovnakým menom, napr. z inej subdomény).
  ownerKey(req) {
    const re = new RegExp('(?:^|;\\s*)' + OWNER_COOKIE + '=([A-Za-z0-9_-]+)', 'g');
    const values = [...String(req?.headers?.cookie || '').matchAll(re)].map(m => m[1]);
    if (!values.length) return null;
    this.store.reload();
    for (const v of values) {
      const h = sha(v);
      const o = this.store.data.owner?.[h];
      if (o && o.expiresAt > now()) return h;
    }
    return null;
  }

  // owner: pokus zo zapamätaného zariadenia, overenie na IMAP čerpá limit zapamätaných zariadení
  // (cudzie pokusy ho nevyčerpajú), inak limit cudzích pokusov.
  async checkPassword(password, { owner = false } = {}) {
    if (typeof password !== 'string' || !password) return false;
    if (safeEqual(password, config.loginPassword)) return true;
    const mp = this.mailboxPassword;
    if (!mp) return false;
    try { if (mp.matchesKnown?.(password)) return true; } catch {}
    if (!mp.verifyRemote) return false;
    // Overenie na IMAP serveri len v obmedzenom počte. Pokus rezervujeme ešte pred await,
    // aby súbežné požiadavky nepreskočili limit; pri úspechu rezerváciu vrátime.
    // Zoznam sa mení len na mieste (nikdy sa nenahrádza kópiou), aby súbežné overenia vracali
    // rezerváciu do toho istého zoznamu.
    const list = this.imapCheckFailures[owner ? 'owner' : 'others'];
    const since = Date.now() - IMAP_CHECK_WINDOW_MS;
    for (let i = list.length - 1; i >= 0; i--) if (list[i].at <= since) list.splice(i, 1);
    if (list.length >= MAX_IMAP_CHECK_FAILURES) return false;
    const slot = { at: Date.now() };
    list.push(slot);
    let ok = false;
    try { ok = await mp.verifyRemote(password); } catch { ok = false; }
    if (ok) {
      const i = list.indexOf(slot);
      if (i >= 0) list.splice(i, 1);
    }
    return ok;
  }

  // Zablokované je prihlásenie, ak z tohto zdroja (IP adresa alebo zapamätané zariadenie) prišlo priveľa
  // chybných pokusov, prípadne (ak includeGlobal) priveľa chybných pokusov celkovo.
  loginBlocked(key, { includeGlobal = true } = {}) {
    const since = Date.now() - FAIL_WINDOW_MS;
    this.failures = this.failures.filter(t => t > since);
    const mine = (this.failuresByKey.get(key) || []).filter(t => t > since);
    if (mine.length) this.failuresByKey.set(key, mine); else this.failuresByKey.delete(key);
    return mine.length >= MAX_FAILURES_PER_SOURCE || (includeGlobal && this.failures.length >= MAX_FAILURES_GLOBAL);
  }

  // global: započítať aj do spoločného počítadla (preklepy vlastníka na zapamätanom zariadení nie,
  // inak by vlastník sám pomáhal zablokovať pripojenie svojich ďalších zariadení)
  recordFailure(key, { global = true } = {}) {
    const t = Date.now();
    if (global) this.failures.push(t);
    this.failuresByKey.set(key, [...(this.failuresByKey.get(key) || []), t]);
  }

  // Označenie klienta do logu: názov z registrácie a začiatok client_id (viac klientov môže mať rovnaký názov).
  clientLabel(clientId) {
    const c = this.store.data.clients[clientId];
    return `${logSafe(c?.client_name || 'neznámy', 40)}(${logSafe(clientId || '?', 6)})`;
  }

  // Krok 2: POST /oauth/login z formulára
  async handleLogin(req, res) {
    this.gc();
    const { req_id: reqId, password, action } = req.body || {};
    const pending = this.pending.get(reqId);
    if (!pending) {
      res.status(400).type('html').send(messagePage('Platnosť prihlásenia vypršala', 'Vráť sa do Claude a skús pripojenie znova.'));
      return;
    }
    const { params } = pending;
    const back = new URL(params.redirectUri);
    if (params.state) back.searchParams.set('state', params.state);

    const label = this.clientLabel(pending.clientId);
    const ipText = logSafe(req.ip || req.socket?.remoteAddress || '?', 45);
    if (action === 'deny') {
      log(`[prihlásenie] ${label}: zamietnuté vlastníkom (IP ${ipText})`);
      this.pending.delete(reqId);
      back.searchParams.set('error', 'access_denied');
      res.redirect(302, back.href);
      return;
    }

    // Heslo sa pýta vždy. Zapamätané zariadenie má len vlastné počítadlo chybných pokusov (bez globálneho),
    // takže ho cudzie pokusy z iných adries nezablokujú; samo je však obmedzené rovnako ako jedna IP.
    const ownerKey = this.ownerKey(req);
    const key = ownerKey ? 'owner:' + ownerKey : 'ip:' + (req.ip || req.socket?.remoteAddress || '?');
    if (this.loginBlocked(key, { includeGlobal: !ownerKey })) {
      log(`[prihlásenie] ${label}: zablokované, priveľa chybných pokusov (IP ${ipText}${ownerKey ? ', zapamätané zariadenie' : ''})`);
      res.status(429).type('html').send(messagePage('Príliš veľa pokusov', 'Prihlásenie je dočasne zablokované. Skús to o 15 minút.'));
      return;
    }

    const clientName = this.store.data.clients[pending.clientId]?.client_name || 'Claude';
    // Schránky, ku ktorým bude mať toto pripojenie prístup (zaškrtávanie na prihlasovacej stránke).
    // „Všetky schránky“ (all_accounts) platí aj bez JavaScriptu, ktorý inak len zaškrtne všetky políčka.
    const known = new Set(config.accounts.map(a => a.id));
    const raw = req.body?.all_accounts === '1' ? [...known] : req.body?.accounts;
    const selected = [...new Set((Array.isArray(raw) ? raw : raw ? [raw] : []).map(String))];
    const page = (status, error) => res.status(status).type('html').send(loginPage({ reqId, clientName, error, selected }));
    // prázdne heslo ani chýbajúci výber nie sú pokusy o uhádnutie, nepočítajú sa
    if (typeof password !== 'string' || !password) return page(401, 'Zadaj heslo.');
    if (!selected.length) return page(400, 'Vyber aspoň jednu schránku.');
    if (selected.some(id => !known.has(id))) return page(400, 'Neznáma schránka.');

    const ok = await this.checkPassword(password, { owner: !!ownerKey });
    if (!ok) {
      this.recordFailure(key, { global: !ownerKey });
      log(`[prihlásenie] ${label}: nesprávne heslo (IP ${ipText}${ownerKey ? ', zapamätané zariadenie' : ''})`);
      await new Promise(r => setTimeout(r, 800));
      return page(401, 'Nesprávne heslo.');
    }
    log(`[prihlásenie] ${label}: povolené, schránky: ${selected.join(', ')} (IP ${ipText}, ${ownerKey ? 'zapamätané zariadenie' : 'nové zariadenie'})`);
    // Cookie znova až po overení: prihlásenie novým heslom k schránke medzitým odhlási všetky zariadenia
    // (aj toto), vtedy treba vydať novú.
    this.rememberDevice(req, res);

    this.pending.delete(reqId);
    const code = rand(32);
    // Počítadlo odhlásení, ku ktorému kód patrí (kód vydaný pred odhlásením všetkých zariadení sa už nedá vymeniť).
    // Číta sa až po overení hesla: prihlásenie novým heslom samo odhlási všetky zariadenia a jeho kód musí platiť.
    this.store.reload();
    this.codes.set(code, {
      generation: this.generation(),
      clientId: pending.clientId,
      challenge: params.codeChallenge,
      redirectUri: params.redirectUri,
      resource: params.resource?.href,
      scopes: params.scopes?.length ? params.scopes : SCOPES,
      // adresy schránok, ku ktorým má pripojenie prístup: id účtu sa môže zmeniť (config.js), adresa nie
      accounts: selected.map(id => config.accounts.find(a => a.id === id).email),
      expires: Date.now() + CODE_TTL_MS,
    });
    back.searchParams.set('code', code);
    res.redirect(302, back.href);
  }

  // Počítadlo odhlásení všetkých zariadení (uložené v oauth.json, takže ho zvýši aj --revoke-all z iného procesu).
  generation() {
    return this.store.data.generation || 0;
  }

  validCode(client, c) {
    this.store.reload();
    return !!c && c.clientId === client.client_id && c.expires >= Date.now() && c.generation === this.generation();
  }

  rejectCode(client) {
    log(`[oauth] ${this.clientLabel(client.client_id)}: výmena kódu po prihlásení zamietnutá (kód neplatný, použitý alebo expirovaný)`);
    return new InvalidGrantError('Neplatný alebo expirovaný kód');
  }

  // SDK najprv overí PKCE cez challengeForAuthorizationCode, až potom volá exchangeAuthorizationCode
  async challengeForAuthorizationCode(client, code) {
    const c = this.codes.get(code);
    if (!this.validCode(client, c)) throw this.rejectCode(client);
    return c.challenge;
  }

  async exchangeAuthorizationCode(client, code, _verifier, redirectUri) {
    const c = this.codes.get(code);
    this.codes.delete(code);
    if (!this.validCode(client, c)) throw this.rejectCode(client);
    if (redirectUri && redirectUri !== c.redirectUri) throw new InvalidGrantError('redirect_uri nesedí');
    // validCode() práve načítal aktuálny stav, medzi tým a issue() nie je await
    return this.issue(client.client_id, c.scopes, c.resource, c.accounts);
  }

  async exchangeRefreshToken(client, refreshToken) {
    this.store.reload();
    const h = sha(refreshToken);
    const r = this.store.data.refresh[h];
    const label = this.clientLabel(client.client_id);
    const problem = !r ? 'neznámy alebo už použitý refresh token'
      : r.clientId !== client.client_id ? 'refresh token patrí inému klientovi'
        : r.expiresAt < now() ? 'refresh token expiroval' : null;
    if (problem) {
      log(`[oauth] ${label}: obnova prihlásenia zamietnutá (${problem})`);
      throw new InvalidGrantError('Neplatný refresh token');
    }
    delete this.store.data.refresh[h]; // rotácia: starý refresh token prestane platiť
    // issue() už znova nenačítava súbor, inak by mohol vrátiť práve zmazaný refresh token
    const tokens = this.issue(client.client_id, r.scopes, r.resource, r.accounts);
    log(`[oauth] ${label}: prihlásenie obnovené`);
    return tokens;
  }

  // Volajúci musí tesne predtým zavolať store.reload() (bez await medzi tým), aby sa neprepísali zmeny iného procesu.
  // accounts: adresy povolených schránok; chýba len pri tokenoch spred zavedenia výberu (tie majú prístup ku všetkým).
  issue(clientId, scopes, resource, accounts) {
    // najprv poznačiť použitie: pri obnove už starý refresh token nie je v súbore a prune by klienta zmazal
    this.store.touchClient(clientId);
    this.store.prune();
    const access = rand(32);
    const refresh = rand(32);
    const t = now();
    const acc = Array.isArray(accounts) ? { accounts } : {};
    this.store.data.access[sha(access)] = { clientId, scopes, resource, ...acc, expiresAt: t + config.accessTokenTtl };
    this.store.data.refresh[sha(refresh)] = { clientId, scopes, resource, ...acc, expiresAt: t + config.refreshTokenTtl };
    this.store.save();
    return {
      access_token: access,
      token_type: 'bearer',
      expires_in: config.accessTokenTtl,
      refresh_token: refresh,
      scope: scopes.join(' '),
    };
  }

  async verifyAccessToken(token) {
    this.store.reload();
    const a = this.store.data.access[sha(token)];
    if (!a || a.expiresAt < now()) throw new InvalidTokenError('Neplatný alebo expirovaný token');
    return {
      token, clientId: a.clientId, scopes: a.scopes, expiresAt: a.expiresAt,
      resource: a.resource ? new URL(a.resource) : undefined,
      extra: Array.isArray(a.accounts) ? { accounts: a.accounts } : undefined,
    };
  }

  // Prečo bol access token odmietnutý (do logu). Token sa nevypisuje, len klient, ktorému patril.
  rejectedTokenReason(token) {
    this.store.reload();
    const a = this.store.data.access[sha(token)];
    if (!a) return 'neznámy token – zrušený, alebo expiroval pred viac ako 7 dňami';
    const ago = now() - a.expiresAt;
    if (ago > 0) {
      const when = ago < 3600 ? `${Math.max(1, Math.round(ago / 60))} min` : ago < 2 * 86400 ? `${Math.round(ago / 3600)} h` : `${Math.round(ago / 86400)} d`;
      return `${this.clientLabel(a.clientId)}: token expiroval pred ${when}, klient si neobnovil prihlásenie`;
    }
    return `${this.clientLabel(a.clientId)}: token je platný, odmietnutý z iného dôvodu`;
  }

  // Zapíše do logu odmietnutú požiadavku na /mcp (volá server.js, keď bearer auth vráti 401).
  logRejectedMcp(req) {
    const h = req.headers.authorization;
    const m = /^Bearer\s+(\S+)\s*$/i.exec(h || '');
    const why = !h ? 'chýba token' : !m ? 'chybná hlavička Authorization' : this.rejectedTokenReason(m[1]);
    log(`[oauth] /mcp odmietnuté: ${why} (IP ${logSafe(req.ip || req.socket?.remoteAddress || '?', 45)})`);
  }

  async revokeToken(client, { token }) {
    // najprv načítaj aktuálny stav, inak by sme uložili starú kópiu a vrátili tokeny zrušené cez --revoke-all
    this.store.reload();
    const h = sha(token);
    let removed = 0;
    for (const k of ['access', 'refresh']) {
      if (this.store.data[k][h]?.clientId === client.client_id) { delete this.store.data[k][h]; removed++; }
    }
    this.store.save();
    if (removed) log(`[oauth] ${this.clientLabel(client.client_id)}: token zrušený klientom`);
  }

  // Odhlási všetky zariadenia (spúšťa sa z príkazového riadku: node src/server.js --revoke-all).
  // Zruší aj zapamätané zariadenia (inak by ostali vyňaté z globálneho limitu pokusov) a zneplatní
  // už vydané autorizačné kódy (zvýšením počítadla), aby sa nedali vymeniť za nové tokeny.
  revokeAll() {
    this.store.reload();
    this.store.data.access = {};
    this.store.data.refresh = {};
    this.store.data.owner = {};
    this.store.data.generation = this.generation() + 1;
    this.store.save();
    this.codes.clear();
  }

  gc() {
    const t = Date.now();
    for (const [k, v] of this.codes) if (v.expires < t) this.codes.delete(k);
    for (const [k, v] of this.pending) if (v.expires < t) this.pending.delete(k);
    const since = t - FAIL_WINDOW_MS;
    for (const [key, list] of this.failuresByKey) if (!list.some(x => x > since)) this.failuresByKey.delete(key);
  }
}

// ---------- HTML ----------

const css = `
:root{--bg:#f6f5f2;--card:#fff;--ink:#1d1d1b;--muted:#6b6a65;--line:#e4e2dc;--accent:#1f5f4a;--err:#a33a2b}
@media (prefers-color-scheme:dark){:root{--bg:#141413;--card:#1e1e1c;--ink:#ecebe6;--muted:#a3a29b;--line:#34332f;--accent:#6fbf9f;--err:#f08a7a}}
*{box-sizing:border-box}body{margin:0;min-height:100vh;display:grid;place-items:center;background:var(--bg);color:var(--ink);font:16px/1.5 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif;padding:16px}
.card{width:100%;max-width:400px;background:var(--card);border:1px solid var(--line);border-radius:14px;padding:28px}
h1{font-size:20px;margin:0 0 6px}p{margin:0 0 18px;color:var(--muted);font-size:15px}
label{display:block;font-size:14px;margin-bottom:6px}
input[type=password]{width:100%;padding:12px;border:1px solid var(--line);border-radius:9px;background:transparent;color:var(--ink);font-size:16px}
.row{display:flex;gap:10px;margin-top:18px}
button{flex:1;padding:12px;border-radius:9px;border:1px solid var(--line);background:transparent;color:var(--ink);font-size:15px;cursor:pointer}
button.primary{background:var(--accent);border-color:var(--accent);color:#fff}
.err{color:var(--err);font-size:14px;margin:10px 0 0}
.boxes{border:1px solid var(--line);border-radius:9px;padding:10px 12px;margin:0 0 16px}.boxes legend{font-size:14px;padding:0 4px}
.chk{display:flex;gap:8px;align-items:center;margin:6px 0;font-size:15px}
.chk.all{font-weight:600;padding-bottom:6px;border-bottom:1px solid var(--line)}
.list{max-height:45vh;overflow-y:auto}`;

function loginPage({ reqId, clientName, error, selected = [] }) {
  // heslo k schránke sa overuje pri predvolenom účte (server.js: accounts.get())
  const loginAccount = config.accounts.find(a => a.id === config.defaultAccount) || config.accounts[0];
  const many = config.accounts.length > 1;
  const allChecked = config.accounts.every(a => selected.includes(a.id));
  return `<!doctype html><html lang="sk"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>${escapeHtml(config.serverName)} – prihlásenie</title><style>${css}</style></head><body>
<form class="card" method="post" action="/oauth/login">
<h1>${escapeHtml(config.serverName)}</h1>
<p>${escapeHtml(clientName)} žiada prístup k e-mailu. V zaškrtnutých schránkach bude môcť čítať maily, presúvať ich do archívu alebo koša, ukladať koncepty a odosielať maily.</p>
<fieldset class="boxes"><legend>Prístup k schránkam</legend>
${many ? `<label class="chk all"><input type="checkbox" id="all-accounts" name="all_accounts" value="1"${allChecked ? ' checked' : ''}> Všetky schránky (${config.accounts.length})</label>` : ''}
<div class="list">
${config.accounts.map(a => `<label class="chk"><input type="checkbox" name="accounts" value="${escapeHtml(a.id)}"${selected.includes(a.id) ? ' checked' : ''}> ${escapeHtml(a.email)}</label>`).join('\n')}
</div>
</fieldset>${many ? `
<script>(() => {
  const all = document.getElementById('all-accounts');
  const boxes = [...document.querySelectorAll('input[name=accounts]')];
  all.addEventListener('change', () => boxes.forEach(b => { b.checked = all.checked; }));
  boxes.forEach(b => b.addEventListener('change', () => { all.checked = boxes.every(x => x.checked); }));
})();</script>` : ''}
<p>Povoľ len vtedy, ak si pripojenie práve spustil ty sám.</p>
<input type="hidden" name="req_id" value="${escapeHtml(reqId)}">
<label for="pw">Heslo k schránke ${escapeHtml(loginAccount.email)}</label>
<input id="pw" type="password" name="password" autocomplete="current-password" required autofocus>
${error ? `<div class="err">${escapeHtml(error)}</div>` : ''}
<div class="row" style="flex-direction:row-reverse"><button class="primary" type="submit" name="action" value="allow">Povoliť</button><button type="submit" name="action" value="deny" formnovalidate>Zamietnuť</button></div>
</form></body></html>`;
}

export function renderPage(title, innerHtml) {
  return `<!doctype html><html lang="sk"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="robots" content="noindex,nofollow"><title>${escapeHtml(title)}</title><style>${css}
.acc{border-top:1px solid var(--line);padding:14px 0}.acc:first-of-type{border-top:0}.st{font-size:14px;margin:4px 0 10px}.ok{color:var(--accent)}.bad{color:var(--err)}</style></head><body>${innerHtml}</body></html>`;
}

export function messagePage(title, text) {
  return `<!doctype html><html lang="sk"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>${escapeHtml(title)}</title><style>${css}</style></head><body><div class="card"><h1>${escapeHtml(title)}</h1><p>${escapeHtml(text)}</p></div></body></html>`;
}

export { InvalidRequestError };
