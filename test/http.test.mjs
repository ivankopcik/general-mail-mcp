// HTTP testy proti bežiacemu serveru (spúšťa run.mjs): OAuth, blokovanie pokusov, MCP nástroje.

import crypto from 'node:crypto';
import { execFileSync } from 'node:child_process';
import { ImapFlow } from 'imapflow';
import nodemailer from 'nodemailer';
import { REPO, GM, LOGIN_PASSWORD, check, section, finish, client } from './lib.mjs';

const BASE = process.env.BASE;
const { register, pkce, authorize, login, token, codeFor, exchange, fullLogin, tool } = client(BASE);

// počet chybných prihlásení, ktoré server započítal (pokus s odpoveďou 429 sa nepočíta)
let failedLogins = 0;
async function countedLogin(...args) {
  const r = await login(...args);
  if (r.status === 401) failedLogins++;
  return r;
}

async function imap(fn) {
  const c = new ImapFlow({ host: GM.host, port: GM.imapPort, secure: false, auth: { user: GM.user, pass: GM.pass }, logger: false });
  await c.connect();
  try { return await fn(c); } finally { await c.logout(); }
}

let AT = null;
let ownerCookie = null;

await section('[1] healthz', async () => {
  const j = await (await fetch(BASE + '/healthz')).json();
  check('healthz ok', j.ok === true && !!j.server, JSON.stringify(j));
});

await section('[2] prvé prihlásenie heslom k schránke (overí sa na IMAP a uloží)', async () => {
  const first = await fullLogin(GM.pass, { ip: '10.0.0.9' });
  check('prihlásenie heslom k schránke dá token', !!first.tokens?.access_token, JSON.stringify(first.login));
  check('nastaví cookie zapamätaného zariadenia', /^fbc_owner=/.test(first.login.cookie || ''));
  ownerCookie = first.login.cookie;
  AT = first.tokens?.access_token;
  const r = await tool(AT, 'list_accounts');
  check('list_accounts funguje a heslo je uložené', r.data?.accounts?.[0]?.configured === true, JSON.stringify(r));
});
if (!AT) AT = (await fullLogin(LOGIN_PASSWORD, { ip: '10.0.0.8' })).tokens?.access_token; // aby bežali ďalšie sekcie

await section('[3] blokovanie chybných pokusov podľa IP; heslo sa pýta vždy, aj zapamätanému zariadeniu', async () => {
  const clientId = await register();
  const statuses = [];
  for (let i = 0; i < 6; i++) {
    const { reqId } = await authorize(clientId, pkce());
    statuses.push((await countedLogin(reqId, 'zle-heslo-' + i, { ip: '10.0.0.66' })).status);
  }
  check('z jednej IP 5× 401, potom 429', statuses.join(',') === '401,401,401,401,401,429', statuses.join(','));
  const { reqId } = await authorize(clientId, pkce());
  check('iná IP nie je zablokovaná (401, nie 429)', (await countedLogin(reqId, 'zle', { ip: '10.0.0.77' })).status === 401);
  const a = await authorize(clientId, pkce(), ownerCookie);
  check('aj zapamätané zariadenie musí zadať heslo', /type="password"/.test(a.html) && !/už overené/.test(a.html));
  const noPw = await login(a.reqId, '', { ip: '10.0.0.66', cookie: ownerCookie }); // prázdne heslo sa nepočíta
  check('zapamätané zariadenie bez hesla neprejde (401)', noPw.status === 401, JSON.stringify(noPw));
  const a2 = await authorize(clientId, pkce(), ownerCookie);
  const l = await login(a2.reqId, GM.pass, { ip: '10.0.0.66', cookie: ownerCookie });
  check('zapamätané zariadenie s heslom prejde aj z blokovanej IP (302 s kódom)', l.status === 302 && !!l.code, JSON.stringify(l));
  check('  platná cookie ostáva, nová sa nevydá', l.cookie === null, JSON.stringify(l));
  const { reqId: r2 } = await authorize(clientId, pkce());
  const known = await login(r2, GM.pass, { ip: '10.0.0.78' });
  check('známe heslo k schránke prejde aj po vyčerpaní limitu IMAP (porovná sa lokálne)', known.status === 302 && !!known.code, JSON.stringify(known));
  const { reqId: r3 } = await authorize(clientId, pkce());
  const lp = await login(r3, LOGIN_PASSWORD, { ip: '10.0.0.79' });
  check('LOGIN_PASSWORD prejde', lp.status === 302 && !!lp.code);
  const { reqId: r4 } = await authorize(clientId, pkce());
  const deny = await fetch(BASE + '/oauth/login', { method: 'POST', redirect: 'manual',
    headers: { 'content-type': 'application/x-www-form-urlencoded' }, body: new URLSearchParams({ req_id: r4, action: 'deny' }) });
  check('Zamietnuť vráti access_denied', deny.status === 302 && /error=access_denied/.test(deny.headers.get('location') || ''));
});

await section('[4] rotácia refresh tokenu', async () => {
  const s = await fullLogin(LOGIN_PASSWORD, { ip: '10.0.1.1' });
  const r1 = await token({ grant_type: 'refresh_token', refresh_token: s.tokens.refresh_token, client_id: s.clientId });
  check('refresh token sa vymení za nový', r1.status === 200 && !!r1.json.access_token, JSON.stringify(r1));
  const r2 = await token({ grant_type: 'refresh_token', refresh_token: s.tokens.refresh_token, client_id: s.clientId });
  check('starý refresh token už neplatí', r2.status === 400 && r2.json.error === 'invalid_grant', JSON.stringify(r2));
  const r3 = await tool(r1.json.access_token, 'list_accounts');
  check('nový access token funguje', r3.httpStatus === 200 && !r3.isError);
  const bad = await tool('neplatny-token', 'list_accounts');
  check('neplatný access token -> 401', bad.httpStatus === 401);
});

await section('[5] prílohy: 3 MB prejdú, nad MAX_ATTACHMENT_MB čitateľná chyba (nie 413)', async () => {
  const big = crypto.randomBytes(3 * 1024 * 1024).toString('base64');
  const r = await tool(AT, 'send_email', { to: ['prijemca@test.local'], subject: 'Velka priloha', body: 'Ahoj', attachments: [{ filename: 'a.bin', content_base64: big }] });
  check('send_email s 3 MB prílohou', r.httpStatus === 200 && !r.isError && r.data.sent === true, JSON.stringify(r).slice(0, 300));
  check('kópia uložená do Odoslaných', r.data?.saved_to_sent === 'Sent', JSON.stringify(r.data?.saved_to_sent));
  const tooBig = crypto.randomBytes(5 * 1024 * 1024).toString('base64');
  const r2 = await tool(AT, 'send_email', { to: ['prijemca@test.local'], subject: 'Privelka', body: 'x', attachments: [{ filename: 'b.bin', content_base64: tooBig }] });
  check('nad MAX_ATTACHMENT_MB (4) vráti chybu nástroja', r2.httpStatus === 200 && r2.isError && /príliš veľké/.test(r2.data?.message), JSON.stringify(r2).slice(0, 300));
});

await section('[6] mená odosielateľov so špeciálnymi znakmi (odpoveď, koncept, send_draft)', async () => {
  const t = nodemailer.createTransport({ host: GM.host, port: GM.smtpPort, secure: false, ignoreTLS: true });
  const senders = [
    { name: 'Novák, Ján', address: 'jan@test.local' },
    { name: 'Zlý <utocnik@test.local> človek', address: 'pravy@test.local' }, // meno s adresou nesmie odkloniť odpoveď
    { name: 'Joe "Q" Ann (práca)', address: 'joe@test.local' },
  ];
  for (const s of senders) await t.sendMail({ from: s, to: GM.user, subject: 'Test ' + s.address, text: 'telo' });
  t.close();
  await new Promise(r => setTimeout(r, 500));
  const list = await tool(AT, 'list_emails', { limit: 50 });
  for (const s of senders) {
    const m = list.data.emails.find(e => e.subject === 'Test ' + s.address);
    const d = await tool(AT, 'save_draft', { reply_to_id: m.id, body: 'odpoveď' });
    check(`save_draft "${s.name}" -> jeden príjemca`, !d.isError && d.data.to.length === 1, JSON.stringify(d.data));
    const draft = await tool(AT, 'get_email', { id: d.data.id, mailbox: 'Drafts' });
    const to = draft.data.to;
    check(`  koncept má To presne ${s.address} aj s menom`, to.length === 1 && to[0].email === s.address && to[0].name === s.name, JSON.stringify(to));
    // ďalší mail v Konceptoch označený \Deleted: send_draft ho nesmie natrvalo zmazať
    const otherUid = await imap(async c => (await c.append('Drafts', `From: a@test.local\r\nTo: b@test.local\r\nSubject: Iny ${s.address}\r\n\r\nx`, ['\\Deleted'])).uid);
    const sd = await tool(AT, 'send_draft', { id: d.data.id });
    check('  send_draft odoslal len skutočnému adresátovi', !sd.isError && JSON.stringify(sd.data.accepted) === JSON.stringify([s.address]), JSON.stringify(sd.data));
    check('  odoslaný koncept je odstránený', sd.data.draft_removed === true, JSON.stringify(sd.data));
    const still = await imap(async c => { await c.mailboxOpen('Drafts'); return (await c.search({ uid: String(otherUid) }, { uid: true })) || []; });
    check('  iný mail označený \\Deleted v Konceptoch ostal', still.length === 1);
  }
});

await section('[7] id mailu: len čisté číslice', async () => {
  const r = await tool(AT, 'get_email', { id: '1e1' });
  check('id "1e1" sa odmietne', r.isError && r.data.error === 'invalid_argument', JSON.stringify(r.data));
  const r2 = await tool(AT, 'send_draft', { id: '0x10' });
  check('send_draft s id "0x10" sa odmietne (nič sa neodošle)', r2.isError && r2.data.error === 'invalid_argument', JSON.stringify(r2.data));
});

await section('[8] čítanie neoznačí mail ako prečítaný, archív a kôš len presúvajú', async () => {
  const list = await tool(AT, 'list_emails', { unread_only: true, limit: 5 });
  const id = list.data.emails[0]?.id;
  await tool(AT, 'get_email', { id });
  await tool(AT, 'get_emails', { ids: [id] });
  const after = await tool(AT, 'list_emails', { unread_only: true, limit: 50 });
  check('mail ostal neprečítaný', !!id && after.data.emails.some(e => e.id === id));
  const tr = await tool(AT, 'trash_emails', { ids: [id] });
  check('trash_emails presunie do koša', !tr.isError && tr.data.succeeded === 1 && tr.data.destination === 'Trash', JSON.stringify(tr.data));
  const back = await tool(AT, 'move_emails', { ids: [tr.data.moved[0].new_id], mailbox: 'Trash', destination: 'INBOX' });
  check('move_emails vráti mail z koša', !back.isError && back.data.succeeded === 1, JSON.stringify(back.data));
  const ar = await tool(AT, 'archive_emails', { ids: [back.data.moved[0].new_id] });
  check('archive_emails presunie do archívu', !ar.isError && ar.data.destination === 'Archive' && ar.data.succeeded === 1, JSON.stringify(ar.data));
});

await section('[9] revoke-all zruší tokeny aj zapamätané zariadenia; /revoke nevráti zrušené tokeny', async () => {
  const s = await fullLogin(LOGIN_PASSWORD, { ip: '10.0.2.1' });
  const pendingCode = await codeFor(LOGIN_PASSWORD, { ip: '10.0.2.3' }); // kód vydaný, ale ešte nevymenený
  check('autorizačný kód pred revoke-all vydaný', !!pendingCode.code);
  execFileSync(process.execPath, ['src/server.js', '--revoke-all'], { cwd: REPO, env: process.env, stdio: 'pipe' });
  const ex = await exchange(pendingCode);
  check('kód vydaný pred revoke-all (iný proces) sa už nedá vymeniť za tokeny', ex.status === 400 && ex.json.error === 'invalid_grant', JSON.stringify(ex));
  const rv = await fetch(BASE + '/revoke', { method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({ token: 'neexistuje', client_id: s.clientId }) });
  check('/revoke odpovie 200', rv.status === 200, String(rv.status));
  check('access token po revoke-all neplatí (401)', (await tool(s.tokens.access_token, 'list_accounts')).httpStatus === 401);
  const rt = await token({ grant_type: 'refresh_token', refresh_token: s.tokens.refresh_token, client_id: s.clientId });
  check('refresh token po revoke-all neplatí', rt.status === 400, JSON.stringify(rt));
  // zrušená cookie už neplatí: po správnom hesle server vydá novú (platnú by len ponechal, pozri [3])
  const a = await authorize(await register(), pkce(), ownerCookie);
  const l = await login(a.reqId, GM.pass, { ip: '10.0.2.3', cookie: ownerCookie });
  check('zrušená cookie zapamätaného zariadenia už neplatí (server vydá novú)', l.status === 302 && /^fbc_owner=/.test(l.cookie || '') && l.cookie !== ownerCookie, JSON.stringify(l));
});

await section('[11] výber schránok: pripojenie vidí len zaškrtnuté schránky', async () => {
  // klient so zákerným názvom (nový riadok): v logu nesmie vzniknúť falošný záznam (overuje run.mjs)
  await fetch(BASE + '/register', { method: 'POST', headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ redirect_uris: ['http://localhost/cb'], client_name: 'zlý\n[prihlásenie] FALOŠNÝ: povolené', token_endpoint_auth_method: 'none' }) });
  const clientId = await register();
  const page = await authorize(clientId, pkce());
  check('prihlasovacia stránka ponúka obe schránky na výber', page.html.includes('value="ivan"') && page.html.includes('value="druhy"') && !/checked/.test(page.html));

  const none = await login(page.reqId, LOGIN_PASSWORD, { ip: '10.0.3.1', accounts: [] });
  check('bez vybranej schránky sa neprihlási (400, nepočíta sa ako pokus)', none.status === 400 && !none.code, JSON.stringify(none));
  const { reqId: rUnknown } = await authorize(clientId, pkce());
  const unknown = await login(rUnknown, LOGIN_PASSWORD, { ip: '10.0.3.1', accounts: ['neexistuje'] });
  check('neznáma schránka sa odmietne (400)', unknown.status === 400 && !unknown.code);

  const only = await fullLogin(LOGIN_PASSWORD, { ip: '10.0.3.2', accounts: ['druhy'] });
  const AT2 = only.tokens.access_token;
  const la = await tool(AT2, 'list_accounts');
  check('list_accounts ukáže len vybranú schránku, a tá je predvolená',
    la.data.accounts.length === 1 && la.data.accounts[0].id === 'druhy' && la.data.accounts[0].default === true, JSON.stringify(la.data));
  const le = await tool(AT2, 'list_emails', { limit: 1 });
  check('nástroj bez parametra account pracuje s vybranou schránkou', !le.isError && le.data.account === 'druhy', JSON.stringify(le.data).slice(0, 200));
  for (const a of ['ivan', GM.user]) {
    const r = await tool(AT2, 'list_emails', { account: a, limit: 1 });
    check(`k nevybranej schránke (${a}) prístup nie je`, r.isError && r.data.error === 'unknown_account', JSON.stringify(r.data));
  }
  const send = await tool(AT2, 'save_draft', { account: 'ivan', body: 'x' });
  check('ani koncept do nevybranej schránky', send.isError && send.data.error === 'unknown_account');

  const rt = await token({ grant_type: 'refresh_token', refresh_token: only.tokens.refresh_token, client_id: only.clientId });
  const la2 = await tool(rt.json.access_token, 'list_accounts');
  check('obmedzenie platí aj po obnove tokenu', la2.data.accounts.map(a => a.id).join(',') === 'druhy', JSON.stringify(la2.data));

  const both = await fullLogin(LOGIN_PASSWORD, { ip: '10.0.3.3' });
  const lb = await tool(both.tokens.access_token, 'list_accounts');
  check('s oboma zaškrtnutými vidí obe, predvolená je prvá z konfigurácie',
    lb.data.accounts.map(a => a.id + (a.default ? '*' : '')).join(',') === 'ivan*,druhy', JSON.stringify(lb.data));
});

await section('[10] globálny limit 10 chybných pokusov; zapamätané zariadenie má vlastný limit', async () => {
  // zapamätané zariadenie získa každé úspešné prihlásenie (ešte pred vyčerpaním globálneho limitu)
  const fresh = await codeFor(LOGIN_PASSWORD, { ip: '10.0.8.1' });
  check('úspešné prihlásenie nastaví cookie zapamätaného zariadenia', /^fbc_owner=/.test(fresh.login.cookie || ''));
  const cookie = fresh.login.cookie;

  const clientId = await register();
  let blockedAt = null;
  for (let i = 1; i <= 12 && blockedAt === null; i++) {
    const { reqId } = await authorize(clientId, pkce());
    const r = await countedLogin(reqId, 'zle', { ip: `10.0.9.${i}` });
    if (r.status === 429) blockedAt = failedLogins;
  }
  check('z novej IP príde 429 presne po 10 chybných pokusoch', blockedAt === 10, `blokované pri ${blockedAt}`);

  const a = await authorize(clientId, pkce(), cookie);
  const ok = await login(a.reqId, LOGIN_PASSWORD, { ip: '10.0.9.50', cookie });
  check('zapamätané zariadenie so správnym heslom globálny limit neblokuje', ok.status === 302 && !!ok.code, JSON.stringify(ok));
  const st = [];
  for (let i = 0; i < 6; i++) {
    const { reqId } = await authorize(clientId, pkce(), cookie);
    st.push((await login(reqId, 'zle', { ip: '10.0.9.51', cookie })).status);
  }
  check('zapamätané zariadenie má vlastný limit: 5× 401, potom 429', st.join(',') === '401,401,401,401,401,429', st.join(','));
});

finish();
