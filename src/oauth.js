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
    this.prune();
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
      for (const [h, v] of Object.entries(this.data[k] || {})) if (v.expiresAt && v.expiresAt < t) delete this.data[k][h];
    }
  }
}

export class OwnerOAuthProvider {
  constructor() {
    this.store = new Store(path.join(config.dataDir, 'oauth.json'));
    this.codes = new Map();    // code -> {...}
    this.pending = new Map();  // reqId -> {clientId, params, expires}
    this.failures = [];        // časy neúspešných prihlásení (globálna ochrana proti hádaniu hesla)
    this.verifyMailboxPassword = null; // nastaví server.js: overí heslo k schránke cez IMAP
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
        // obmedzíme počet registrácií, aby súbor nerástol donekonečna
        const ids = Object.keys(store.data.clients);
        if (ids.length > 200) {
          ids.sort((a, b) => (store.data.clients[a].client_id_issued_at || 0) - (store.data.clients[b].client_id_issued_at || 0));
          for (const id of ids.slice(0, ids.length - 200)) delete store.data.clients[id];
        }
        store.data.clients[full.client_id] = full;
        store.save();
        return full;
      },
    };
  }

  // Krok 1: Claude nás pošle na /authorize -> ukážeme prihlasovací formulár
  async authorize(client, params, res) {
    this.gc();
    const reqId = rand(24);
    this.pending.set(reqId, { clientId: client.client_id, params, expires: Date.now() + PENDING_TTL_MS });
    res.status(200).type('html').send(loginPage({ reqId, clientName: client.client_name || 'Claude', owner: this.isOwner(res.req) }));
  }

  // ----- „zapamätané zariadenie“ vlastníka (cookie po overení hesla k schránke) -----
  createOwnerSession(res) {
    this.store.reload();
    const tok = rand(32);
    const days = 365;
    this.store.data.owner = this.store.data.owner || {};
    this.store.data.owner[sha(tok)] = { expiresAt: now() + days * 86400 };
    this.store.save();
    res.append('Set-Cookie', `${OWNER_COOKIE}=${tok}; Max-Age=${days * 86400}; Path=/; HttpOnly; Secure; SameSite=Lax`);
  }

  isOwner(req) {
    const m = String(req?.headers?.cookie || '').match(new RegExp('(?:^|;\\s*)' + OWNER_COOKIE + '=([A-Za-z0-9_-]+)'));
    if (!m) return false;
    this.store.reload();
    const o = this.store.data.owner?.[sha(m[1])];
    return !!(o && o.expiresAt > now());
  }

  async checkPassword(password) {
    if (typeof password !== 'string' || !password) return false;
    if (crypto.timingSafeEqual(Buffer.from(sha(password), 'hex'), Buffer.from(sha(config.loginPassword), 'hex'))) return true;
    if (this.verifyMailboxPassword) {
      try { return await this.verifyMailboxPassword(password); } catch { return false; }
    }
    return false;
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

    if (action === 'deny') {
      this.pending.delete(reqId);
      back.searchParams.set('error', 'access_denied');
      res.redirect(302, back.href);
      return;
    }

    // ochrana proti hádaniu: max 10 chybných pokusov za 15 minút (globálne)
    const windowStart = Date.now() - 15 * 60 * 1000;
    this.failures = this.failures.filter(t => t > windowStart);
    if (this.failures.length >= 10) {
      res.status(429).type('html').send(messagePage('Príliš veľa pokusov', 'Prihlásenie je dočasne zablokované. Skús to o 15 minút.'));
      return;
    }

    const owner = this.isOwner(req);
    const ok = owner || await this.checkPassword(password);
    if (!ok) {
      this.failures.push(Date.now());
      await new Promise(r => setTimeout(r, 800));
      res.status(401).type('html').send(loginPage({ reqId, clientName: this.store.data.clients[pending.clientId]?.client_name || 'Claude', error: 'Nesprávne heslo.' }));
      return;
    }
    if (!owner) this.createOwnerSession(res);

    this.pending.delete(reqId);
    const code = rand(32);
    this.codes.set(code, {
      clientId: pending.clientId,
      challenge: params.codeChallenge,
      redirectUri: params.redirectUri,
      resource: params.resource?.href,
      scopes: params.scopes?.length ? params.scopes : SCOPES,
      expires: Date.now() + CODE_TTL_MS,
    });
    back.searchParams.set('code', code);
    res.redirect(302, back.href);
  }

  async challengeForAuthorizationCode(client, code) {
    const c = this.codes.get(code);
    if (!c || c.clientId !== client.client_id || c.expires < Date.now()) throw new InvalidGrantError('Neplatný alebo expirovaný kód');
    return c.challenge;
  }

  async exchangeAuthorizationCode(client, code, _verifier, redirectUri) {
    const c = this.codes.get(code);
    this.codes.delete(code);
    if (!c || c.clientId !== client.client_id || c.expires < Date.now()) throw new InvalidGrantError('Neplatný alebo expirovaný kód');
    if (redirectUri && redirectUri !== c.redirectUri) throw new InvalidGrantError('redirect_uri nesedí');
    return this.issue(client.client_id, c.scopes, c.resource);
  }

  async exchangeRefreshToken(client, refreshToken) {
    this.store.reload();
    const h = sha(refreshToken);
    const r = this.store.data.refresh[h];
    if (!r || r.clientId !== client.client_id || r.expiresAt < now()) throw new InvalidGrantError('Neplatný refresh token');
    delete this.store.data.refresh[h]; // rotácia
    return this.issue(client.client_id, r.scopes, r.resource);
  }

  issue(clientId, scopes, resource) {
    this.store.reload();
    this.store.prune();
    const access = rand(32);
    const refresh = rand(32);
    const t = now();
    this.store.data.access[sha(access)] = { clientId, scopes, resource, expiresAt: t + config.accessTokenTtl };
    this.store.data.refresh[sha(refresh)] = { clientId, scopes, resource, expiresAt: t + config.refreshTokenTtl };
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
    return { token, clientId: a.clientId, scopes: a.scopes, expiresAt: a.expiresAt, resource: a.resource ? new URL(a.resource) : undefined };
  }

  async revokeToken(client, { token }) {
    const h = sha(token);
    for (const k of ['access', 'refresh']) {
      if (this.store.data[k][h]?.clientId === client.client_id) delete this.store.data[k][h];
    }
    this.store.save();
  }

  // Odhlási všetky zariadenia (spúšťa sa z príkazového riadku: node src/server.js --revoke-all)
  revokeAll() {
    this.store.reload();
    this.store.data.access = {};
    this.store.data.refresh = {};
    this.store.save();
  }

  gc() {
    const t = Date.now();
    for (const [k, v] of this.codes) if (v.expires < t) this.codes.delete(k);
    for (const [k, v] of this.pending) if (v.expires < t) this.pending.delete(k);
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
.err{color:var(--err);font-size:14px;margin:10px 0 0}`;

function loginPage({ reqId, clientName, error, owner = false }) {
  return `<!doctype html><html lang="sk"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>${escapeHtml(config.serverName)} – prihlásenie</title><style>${css}</style></head><body>
<form class="card" method="post" action="/oauth/login">
<h1>${escapeHtml(config.serverName)}</h1>
<p>${escapeHtml(clientName)} žiada prístup k schránkam <strong>${escapeHtml(config.accounts.map(a => a.email).join(', '))}</strong>. Bude môcť čítať maily, presúvať ich do archívu alebo koša, ukladať koncepty a odosielať maily.</p>
<input type="hidden" name="req_id" value="${escapeHtml(reqId)}">
${owner ? '<p>Toto zariadenie je už overené, stačí potvrdiť.</p>' : `<label for="pw">Heslo k schránke ${escapeHtml(config.accounts[0].email)}</label>
<input id="pw" type="password" name="password" autocomplete="current-password" autofocus>`}
${error ? `<div class="err">${escapeHtml(error)}</div>` : ''}
<div class="row" style="flex-direction:row-reverse"><button class="primary" type="submit" name="action" value="allow">Povoliť</button><button type="submit" name="action" value="deny">Zamietnuť</button></div>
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
