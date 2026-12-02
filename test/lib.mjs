// Spoločné pomôcky pre testy. Testy bežia proti GreenMail v Dockeri, nikdy nie proti ostrej schránke.

import crypto from 'node:crypto';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

export const REPO = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');

// Testovací poštový server (GreenMail) a testovacie heslá. Nič z toho nie je skutočné.
export const GM = { host: '127.0.0.1', imapPort: 3143, smtpPort: 3025, user: 'ivan@test.local', pass: 'TestHeslo-12345' };
// druhá schránka (na výber schránok pre jedno pripojenie); heslo má priamo v konfigurácii
export const GM2 = { user: 'druhy@test.local', pass: 'DruheHeslo-12345' };
export const LOGIN_PASSWORD = 'LoginHeslo-123456';
export const SETUP_TOKEN = 'setup-token-test-123';
export const OLD_MAILBOX_PASSWORD = 'StareHeslo-98765';

// Prostredie servera pre testy: len vymenované premenné, nič z prostredia, kde testy bežia.
export function serverEnv({ port, dataDir, extra = {} }) {
  return {
    PATH: process.env.PATH,
    HOME: process.env.HOME,
    PUBLIC_URL: `http://localhost:${port}`,
    PORT: String(port),
    LOGIN_PASSWORD,
    SETUP_TOKEN,
    LOG_LEVEL: 'silent',
    MAX_ATTACHMENT_MB: '4',
    ACCOUNTS_FILE: '/nonexistent/accounts.json',
    DATA_DIR: dataDir,
    ACCOUNTS_JSON: JSON.stringify([{
      id: 'ivan', email: GM.user, name: 'Ivan Test',
      // GreenMail neponúka STARTTLS, preto v testoch výslovne require_tls: false
      imap: { host: GM.host, port: GM.imapPort, secure: false, require_tls: false },
      smtp: { host: GM.host, port: GM.smtpPort, secure: false, require_tls: false },
      mailboxes: { archive: 'Archive', trash: 'Trash', drafts: 'Drafts', sent: 'Sent' },
    }, {
      id: 'druhy', email: GM2.user, name: 'Druhý Test',
      imap: { host: GM.host, port: GM.imapPort, secure: false, require_tls: false, password: GM2.pass },
      smtp: { host: GM.host, port: GM.smtpPort, secure: false, require_tls: false },
      mailboxes: { archive: 'Archive', trash: 'Trash', drafts: 'Drafts', sent: 'Sent' },
    }]),
    ...extra,
  };
}

// ---------- kontroly ----------

let pass = 0;
let failed = 0;

export function check(name, cond, extra = '') {
  if (cond) { pass++; console.log('  OK  ', name); }
  else { failed++; console.log('  FAIL', name, extra); }
}

// Sekcia testov: výnimka v jednej sekcii sa zaráta ako chyba a ďalšie sekcie bežia ďalej.
export async function section(title, fn) {
  console.log('\n' + title);
  try { await fn(); } catch (err) { check('sekcia prebehla bez výnimky', false, err?.stack || String(err)); }
}

export function finish() {
  console.log(`\nVýsledok: ${pass} OK, ${failed} FAIL`);
  process.exit(failed ? 1 : 0);
}

// ---------- OAuth a MCP klient ----------

export function client(base) {
  const REDIRECT = 'http://localhost/cb';
  let rpcId = 1;

  async function register() {
    const r = await fetch(base + '/register', {
      method: 'POST', headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ redirect_uris: [REDIRECT], client_name: 'test', token_endpoint_auth_method: 'none' }),
    });
    return (await r.json()).client_id;
  }

  function pkce() {
    const verifier = crypto.randomBytes(32).toString('base64url');
    return { verifier, challenge: crypto.createHash('sha256').update(verifier).digest('base64url') };
  }

  async function authorize(clientId, p, cookie) {
    const u = new URL(base + '/authorize');
    const q = { response_type: 'code', client_id: clientId, redirect_uri: REDIRECT, code_challenge: p.challenge,
      code_challenge_method: 'S256', state: 'st', resource: base + '/mcp' };
    for (const [k, v] of Object.entries(q)) u.searchParams.set(k, v);
    const r = await fetch(u, { redirect: 'manual', headers: cookie ? { cookie } : {} });
    const html = await r.text();
    return { reqId: html.match(/name="req_id" value="([^"]+)"/)?.[1], html };
  }

  // ip ide do X-Forwarded-For (server dôveruje 1 proxy), aby sa dali skúšať rôzne adresy
  // accounts: zaškrtnuté schránky (predvolene všetky)
  async function login(reqId, password, { ip = '10.0.0.1', cookie, accounts = ['ivan', 'druhy'] } = {}) {
    const body = new URLSearchParams({ req_id: reqId ?? '', password: password ?? '', action: 'allow' });
    for (const a of accounts) body.append('accounts', a);
    const r = await fetch(base + '/oauth/login', {
      method: 'POST', redirect: 'manual',
      headers: { 'content-type': 'application/x-www-form-urlencoded', 'x-forwarded-for': ip, ...(cookie ? { cookie } : {}) },
      body,
    });
    const loc = r.headers.get('location');
    const setCookie = r.headers.get('set-cookie');
    return { status: r.status, code: loc ? new URL(loc).searchParams.get('code') : null, cookie: setCookie ? setCookie.split(';')[0] : null };
  }

  async function token(body) {
    const r = await fetch(base + '/token', {
      method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded' }, body: new URLSearchParams(body),
    });
    return { status: r.status, json: await r.json() };
  }

  // prihlásenie až po autorizačný kód (bez výmeny za tokeny)
  async function codeFor(password, opts = {}) {
    const clientId = await register();
    const p = pkce();
    const { reqId } = await authorize(clientId, p, opts.cookie);
    const l = await login(reqId, password, opts);
    return { clientId, verifier: p.verifier, code: l.code, login: l };
  }

  function exchange({ clientId, verifier, code }) {
    return token({ grant_type: 'authorization_code', code, code_verifier: verifier, client_id: clientId, redirect_uri: REDIRECT });
  }

  // celé prihlásenie: registrácia, /authorize, heslo, výmena kódu za tokeny
  async function fullLogin(password, opts = {}) {
    const c = await codeFor(password, opts);
    if (!c.code) return { clientId: c.clientId, login: c.login };
    const t = await exchange(c);
    return { clientId: c.clientId, login: c.login, tokens: t.json };
  }

  async function tool(accessToken, name, args = {}) {
    const r = await fetch(base + '/mcp', {
      method: 'POST',
      headers: { authorization: 'Bearer ' + accessToken, 'content-type': 'application/json', accept: 'application/json, text/event-stream' },
      body: JSON.stringify({ jsonrpc: '2.0', id: rpcId++, method: 'tools/call', params: { name, arguments: args } }),
    });
    if (r.status !== 200) return { httpStatus: r.status, text: await r.text() };
    const j = await r.json();
    const res = j.result;
    return { httpStatus: 200, isError: !!res?.isError, data: res ? JSON.parse(res.content[0].text) : j };
  }

  async function setup(fields) {
    const r = await fetch(base + '/setup', {
      method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({ token: SETUP_TOKEN, ...fields }),
    });
    return { status: r.status, html: await r.text(), cookie: (r.headers.get('set-cookie') || '').split(';')[0] || null };
  }

  return { register, pkce, authorize, login, token, codeFor, exchange, fullLogin, tool, setup };
}
