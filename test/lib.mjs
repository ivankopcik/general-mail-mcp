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
  // accounts: zaškrtnuté schránky (predvolene všetky), all: zaškrtnuté „Všetky schránky“
  async function login(reqId, password, { ip = '10.0.0.1', cookie, accounts = ['ivan', 'druhy'], all = false } = {}) {
    const body = new URLSearchParams({ req_id: reqId ?? '', password: password ?? '', action: 'allow' });
    for (const a of accounts) body.append('accounts', a);
    if (all) body.append('all_accounts', '1');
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
    return { httpStatus: 200, isError: !!res?.isError, data: res ? JSON.parse(res.content[0].text) : j, content: res?.content };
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

// ---------- testovacie súbory (prílohy) ----------

// Jednoduchý ZIP (deflate) z { 'cesta': obsah }, na testovacie docx, xlsx, odt …
export async function makeZip(files) {
  const zlib = await import('node:zlib');
  const locals = [];
  const central = [];
  let offset = 0;
  for (const [name, content] of Object.entries(files)) {
    const data = Buffer.isBuffer(content) ? content : Buffer.from(content, 'utf8');
    const comp = zlib.deflateRawSync(data);
    const n = Buffer.from(name, 'utf8');
    const crc = zlib.crc32(data);
    const local = Buffer.alloc(30);
    local.writeUInt32LE(0x04034b50, 0); local.writeUInt16LE(20, 4); local.writeUInt16LE(0x800, 6); local.writeUInt16LE(8, 8);
    local.writeUInt32LE(crc, 14); local.writeUInt32LE(comp.length, 18); local.writeUInt32LE(data.length, 22); local.writeUInt16LE(n.length, 26);
    const cen = Buffer.alloc(46);
    cen.writeUInt32LE(0x02014b50, 0); cen.writeUInt16LE(20, 4); cen.writeUInt16LE(20, 6); cen.writeUInt16LE(0x800, 8); cen.writeUInt16LE(8, 10);
    cen.writeUInt32LE(crc, 16); cen.writeUInt32LE(comp.length, 20); cen.writeUInt32LE(data.length, 24); cen.writeUInt16LE(n.length, 28);
    cen.writeUInt32LE(offset, 42);
    locals.push(local, n, comp);
    central.push(cen, n);
    offset += 30 + n.length + comp.length;
  }
  const cd = Buffer.concat(central);
  const end = Buffer.alloc(22);
  end.writeUInt32LE(0x06054b50, 0); end.writeUInt16LE(Object.keys(files).length, 8); end.writeUInt16LE(Object.keys(files).length, 10);
  end.writeUInt32LE(cd.length, 12); end.writeUInt32LE(offset, 16);
  return Buffer.concat([...locals, cd, end]);
}

// Minimálne PDF: každá položka poľa je jedna strana: text (len ASCII) alebo naskenovaná strana (obrázok)
export function makePdf(pages) {
  // strana: text (riadky oddelené \n, '' = strana bez textu) alebo sken { jpeg, width, height, rotate },
  // teda obrázok JPEG cez celú stranu A4 (rotate: /Rotate strany, napr. 90)
  const objs = [null, '<< /Type /Catalog /Pages 2 0 R >>', null, '<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>'];
  const kids = [];
  for (const p of pages) {
    const pg = objs.length;
    kids.push(`${pg} 0 R`);
    if (typeof p === 'string') {
      const lines = p ? p.split('\n') : [];
      const stream = lines.length
        ? `BT /F1 12 Tf 72 720 Td 14 TL ${lines.map(l => `(${l.replace(/([\\()])/g, '\\$1')}) Tj T*`).join(' ')} ET`
        : '';
      objs.push(`<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents ${pg + 1} 0 R /Resources << /Font << /F1 3 0 R >> >> >>`);
      objs.push(`<< /Length ${stream.length} >>\nstream\n${stream}\nendstream`);
    } else {
      const stream = 'q 595 0 0 842 0 0 cm /Im1 Do Q';
      objs.push(`<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842]${p.rotate ? ` /Rotate ${p.rotate}` : ''} /Contents ${pg + 1} 0 R /Resources << /XObject << /Im1 ${pg + 2} 0 R >> >> >>`);
      objs.push(`<< /Length ${stream.length} >>\nstream\n${stream}\nendstream`);
      objs.push(`<< /Type /XObject /Subtype /Image /Width ${p.width} /Height ${p.height} /ColorSpace /DeviceRGB /BitsPerComponent 8 /Filter /DCTDecode /Length ${p.jpeg.length} >>\nstream\n${p.jpeg.toString('latin1')}\nendstream`);
    }
  }
  objs[2] = `<< /Type /Pages /Kids [${kids.join(' ')}] /Count ${pages.length} >>`;
  let out = '%PDF-1.4\n';
  const offsets = [];
  for (let k = 1; k < objs.length; k++) {
    offsets[k] = out.length;
    out += `${k} 0 obj\n${objs[k]}\nendobj\n`;
  }
  const xref = out.length;
  out += `xref\n0 ${objs.length}\n0000000000 65535 f \n`;
  for (let k = 1; k < objs.length; k++) out += `${String(offsets[k]).padStart(10, '0')} 00000 n \n`;
  out += `trailer\n<< /Size ${objs.length} /Root 1 0 R >>\nstartxref\n${xref}\n%%EOF\n`;
  return Buffer.from(out, 'latin1');
}
