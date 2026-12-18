// Zmena hesla k schránke: server má uložené staré heslo (OLD_MAILBOX_PASSWORD), na IMAP platí nové (GM.pass).
// MODE=setup: nové heslo sa zadá cez /setup. MODE=login: prihlásenie novým heslom (overí sa na IMAP).
// V oboch prípadoch sa musia odhlásiť všetky zariadenia a staré heslo už nesmie otvoriť prístup.
// Druhá schránka (druhy) má tiež uložené staré heslo: jeho zmena nikoho neodhlási (tým heslom sa neprihlasuje).

import { GM, GM2, LOGIN_PASSWORD, OLD_MAILBOX_PASSWORD, check, section, finish, client } from './lib.mjs';

const { BASE, MODE } = process.env;
const { register, pkce, authorize, login, token, codeFor, exchange, fullLogin, tool, setup } = client(BASE);

await section(`[P1] zmena hesla cez ${MODE === 'setup' ? '/setup' : 'prihlásenie novým heslom'} odhlási všetky zariadenia`, async () => {
  const before = await fullLogin(LOGIN_PASSWORD, { ip: '10.1.0.1' });
  check('token pred zmenou hesla funguje', (await tool(before.tokens.access_token, 'list_accounts')).httpStatus === 200);
  const oldPw = await fullLogin(OLD_MAILBOX_PASSWORD, { ip: '10.1.0.2' });
  check('staré uložené heslo pred zmenou ešte prejde (porovná sa lokálne)', !!oldPw.tokens?.access_token, JSON.stringify(oldPw.login));
  // zablokovaná IP: rozlíši platnú cookie zapamätaného zariadenia (prejde) od neplatnej (429)
  const BLOCKED = '10.1.9.9';
  for (let i = 0; i < 5; i++) {
    const { reqId } = await authorize(await register(), pkce());
    await login(reqId, 'zle-' + i, { ip: BLOCKED });
  }
  const { reqId: rb } = await authorize(await register(), pkce());
  check('pomocná IP je zablokovaná', (await login(rb, LOGIN_PASSWORD, { ip: BLOCKED })).status === 429);
  // útočník so starým heslom si vypýta kód tesne pred zmenou hesla a vymení ho až po nej
  const pendingCode = await codeFor(OLD_MAILBOX_PASSWORD, { ip: '10.1.0.6' });
  check('kód získaný starým heslom pred zmenou vydaný', !!pendingCode.code);

  if (MODE === 'setup') {
    const r = await setup({ pw_ivan: GM.pass });
    check('/setup overí a uloží nové heslo', r.status === 200 && /Uložené/.test(r.html), r.html.slice(0, 300));
    check('/setup oznámi odhlásenie zariadení', /odhlásil všetky zariadenia/.test(r.html));
    check('/setup zapamätá tento prehliadač (nová cookie)', /^fbc_owner=/.test(r.cookie || ''));
    const a = await authorize(await register(), pkce(), r.cookie);
    const l = await login(a.reqId, GM.pass, { ip: BLOCKED, cookie: r.cookie });
    check('  nová cookie z /setup platí (so správnym heslom prejde aj zo zablokovanej IP)', l.status === 302 && !!l.code, JSON.stringify(l));
  } else {
    // prihlásenie novým heslom zo zapamätaného prehliadača (cookie spred zmeny)
    const n = await fullLogin(GM.pass, { ip: '10.1.0.3', cookie: oldPw.login.cookie });
    check('prihlásenie novým heslom dá token', !!n.tokens?.access_token, JSON.stringify(n.login));
    check('  nový token funguje a heslo je uložené', (await tool(n.tokens.access_token, 'list_accounts')).data?.accounts?.[0]?.configured === true);
    check('  prehliadač dostal novú cookie (stará sa zmenou hesla zrušila)', /^fbc_owner=/.test(n.login.cookie || '') && n.login.cookie !== oldPw.login.cookie, JSON.stringify(n.login));
    const a = await authorize(await register(), pkce(), n.login.cookie);
    const l = await login(a.reqId, GM.pass, { ip: BLOCKED, cookie: n.login.cookie });
    check('  nová cookie platí (so správnym heslom prejde aj zo zablokovanej IP)', l.status === 302 && !!l.code, JSON.stringify(l));
  }

  const ex = await exchange(pendingCode);
  check('kód vydaný pred zmenou hesla sa už nedá vymeniť za tokeny', ex.status === 400 && ex.json.error === 'invalid_grant', JSON.stringify(ex));
  check('starý access token neplatí', (await tool(before.tokens.access_token, 'list_accounts')).httpStatus === 401);
  check('token získaný starým heslom neplatí', (await tool(oldPw.tokens.access_token, 'list_accounts')).httpStatus === 401);
  const rt = await token({ grant_type: 'refresh_token', refresh_token: before.tokens.refresh_token, client_id: before.clientId });
  check('starý refresh token neplatí', rt.status === 400, JSON.stringify(rt));
  const a = await authorize(await register(), pkce(), oldPw.login.cookie);
  const l = await login(a.reqId, GM.pass, { ip: BLOCKED, cookie: oldPw.login.cookie });
  check('cookie spred zmeny hesla už neplatí (zo zablokovanej IP aj so správnym heslom 429)', l.status === 429, JSON.stringify(l));
  const again = await fullLogin(OLD_MAILBOX_PASSWORD, { ip: '10.1.0.4' });
  check('staré heslo už neprejde (401)', !again.tokens && again.login.status === 401, JSON.stringify(again.login));
});

await section('[P2] opätovné zadanie rovnakého hesla nikoho neodhlási', async () => {
  const s = await fullLogin(LOGIN_PASSWORD, { ip: '10.1.0.5' });
  const r = await setup({ pw_ivan: GM.pass });
  check('/setup s rovnakým heslom uloží bez odhlásenia', r.status === 200 && /Uložené/.test(r.html) && !/odhlásil/.test(r.html));
  check('existujúci token ďalej funguje', (await tool(s.tokens.access_token, 'list_accounts')).httpStatus === 200);
  const wrong = await setup({ pw_ivan: 'uplne-zle-heslo' });
  check('/setup so zlým heslom nič neuloží ani neodhlási', /Nič som neuložil/.test(wrong.html) && (await tool(s.tokens.access_token, 'list_accounts')).httpStatus === 200);
  const bad = await fetch(BASE + '/setup', { method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({ token: 'zly-token', pw_ivan: GM.pass }) });
  check('/setup so zlým SETUP_TOKEN -> 404', bad.status === 404);
});

if (MODE === 'setup') {
  await section('[P3] zmena hesla k inej ako predvolenej schránke nikoho neodhlási', async () => {
    const s = await fullLogin(LOGIN_PASSWORD, { ip: '10.1.0.7' });
    const before = await tool(s.tokens.access_token, 'list_emails', { account: 'druhy', limit: 1 });
    check('so starým heslom druhá schránka nefunguje', before.isError && before.data.error === 'imap_auth', JSON.stringify(before.data));
    const r = await setup({ pw_druhy: GM2.pass });
    check('/setup uloží nové heslo k druhej schránke bez odhlásenia', r.status === 200 && /Uložené/.test(r.html) && !/odhlásil/.test(r.html), r.html.slice(0, 300));
    check('existujúci token ďalej funguje', (await tool(s.tokens.access_token, 'list_accounts')).httpStatus === 200);
    const after = await tool(s.tokens.access_token, 'list_emails', { account: 'druhy', limit: 1 });
    check('druhá schránka funguje s novým heslom', !after.isError, JSON.stringify(after.data).slice(0, 200));
  });
}

finish();
