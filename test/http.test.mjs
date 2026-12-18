// HTTP testy proti bežiacemu serveru (spúšťa run.mjs): OAuth, blokovanie pokusov, MCP nástroje.

import crypto from 'node:crypto';
import { execFileSync } from 'node:child_process';
import { ImapFlow } from 'imapflow';
import nodemailer from 'nodemailer';
import { REPO, GM, LOGIN_PASSWORD, check, section, finish, client, makeZip, makePdf } from './lib.mjs';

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
  const noToken = await fetch(BASE + '/mcp', { method: 'POST', headers: { 'content-type': 'application/json', accept: 'application/json, text/event-stream' }, body: '{}' });
  check('požiadavka bez tokenu -> 401', noToken.status === 401);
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

await section('[12] message_id: mail sa nájde aj po presune; odpoveď a preposlanie podľa message_id', async () => {
  const t = nodemailer.createTransport({ host: GM.host, port: GM.smtpPort, secure: false, ignoreTLS: true });
  await t.sendMail({ from: { name: 'Odosielateľ Archív', address: 'archiv@test.local' }, to: GM.user, subject: 'Na archiváciu', text: 'telo' });
  t.close();
  await new Promise(r => setTimeout(r, 500));
  const found = await tool(AT, 'search_emails', { subject: 'Na archiváciu' });
  const m = found.data?.emails?.[0];
  check('mail nájdený v INBOX aj s message_id', !!m?.message_id && m.mailbox === 'INBOX', JSON.stringify(found.data).slice(0, 300));
  const ar = await tool(AT, 'archive_emails', { ids: [m.id] });
  check('mail archivovaný (id sa zmenilo)', ar.data?.succeeded === 1, JSON.stringify(ar.data));

  const stale = await tool(AT, 'get_email', { id: m.id });
  check('staré id v INBOX -> not_found s radou použiť message_id', stale.isError && stale.data.error === 'not_found' && /message_id/.test(stale.data.message), JSON.stringify(stale.data));
  const byMid = await tool(AT, 'get_email', { message_id: m.message_id });
  check('get_email podľa message_id nájde mail v archíve', !byMid.isError && byMid.data.mailbox === 'Archive' && byMid.data.subject === 'Na archiváciu', JSON.stringify(byMid.data).slice(0, 300));
  const bare = await tool(AT, 'get_email', { message_id: m.message_id.replace(/^<|>$/g, '') });
  check('  aj bez lomených zátvoriek', !bare.isError && bare.data.id === byMid.data.id, JSON.stringify(bare.data).slice(0, 200));
  const fallback = await tool(AT, 'get_email', { id: m.id, message_id: m.message_id });
  check('  id aj message_id: keď id v priečinku už nie je, nájde mail podľa message_id', !fallback.isError && fallback.data.mailbox === 'Archive');

  const d = await tool(AT, 'save_draft', { reply_to_message_id: m.message_id, body: 'odpoveď na archivovaný mail' });
  check('save_draft s reply_to_message_id: príjemca, predmet a vlákno', !d.isError && d.data.to.length === 1 && /archiv@test\.local/.test(d.data.to[0])
    && d.data.subject === 'Re: Na archiváciu' && d.data.in_reply_to === m.message_id, JSON.stringify(d.data));
  const s = await tool(AT, 'send_email', { reply_to_message_id: m.message_id, body: 'odoslaná odpoveď' });
  check('send_email s reply_to_message_id odošle odpoveď', !s.isError && s.data.sent === true && s.data.replied_to?.mailbox === 'Archive'
    && s.data.replied_to?.id === byMid.data.id, JSON.stringify(s.data).slice(0, 400));
  const answered = await imap(async c => {
    await c.mailboxOpen('Archive', { readOnly: true });
    return (await c.fetchOne(String(byMid.data.id), { flags: true }, { uid: true }))?.flags?.has('\\Answered');
  });
  check('  pôvodný mail v archíve je označený ako zodpovedaný', answered === true);
  const fw = await tool(AT, 'forward_email', { message_id: m.message_id, to: ['preposlat@test.local'] });
  check('forward_email podľa message_id', !fw.isError && fw.data.sent === true && fw.data.forwarded?.mailbox === 'Archive', JSON.stringify(fw.data).slice(0, 300));

  const none = await tool(AT, 'get_email', { message_id: '<neexistuje-123@test.local>' });
  check('neexistujúce message_id -> not_found', none.isError && none.data.error === 'not_found', JSON.stringify(none.data));
  const empty = await tool(AT, 'get_email', {});
  check('bez id aj message_id -> invalid_argument', empty.isError && empty.data.error === 'invalid_argument', JSON.stringify(empty.data));
  const badMid = await tool(AT, 'get_email', { message_id: 'a b' });
  check('neplatné message_id -> invalid_argument', badMid.isError && badMid.data.error === 'invalid_argument', JSON.stringify(badMid.data));
  const noFwd = await tool(AT, 'forward_email', { to: ['x@test.local'] });
  check('forward_email bez id aj message_id nič neodošle', noFwd.isError && noFwd.data.error === 'invalid_argument', JSON.stringify(noFwd.data));

  // hľadanie podľa textu: do logu ide len názov filtra a počet, nie hľadaný text (overuje run.mjs)
  const q = await tool(AT, 'search_emails', { query: 'TajnyHladanyText', since: '2020-01-01' });
  check('search_emails podľa textu', !q.isError && q.data.total === 0 && !('searched_since' in q.data), JSON.stringify(q.data).slice(0, 200));

  // text bez since hľadá len v mailoch z posledného roka (pomalé hľadanie vo veľkej schránke)
  const oldDate = new Date(Date.now() - 2 * 365 * 86400 * 1000);
  await imap(c => c.append('INBOX', 'From: stary@test.local\r\nTo: ivan@test.local\r\nSubject: Stary mail\r\nMessage-ID: <stary-mail@test.local>\r\n\r\nSlovoZMinulosti v tele', [], oldDate));
  await imap(c => c.append('INBOX', 'From: novy@test.local\r\nTo: ivan@test.local\r\nSubject: Novy mail\r\nMessage-ID: <novy-mail@test.local>\r\n\r\nSlovoZMinulosti aj teraz', []));
  const yearAgo = new Date(Date.now() - 365 * 86400 * 1000).toISOString().slice(0, 10);
  const recent = await tool(AT, 'search_emails', { query: 'SlovoZMinulosti' });
  check('query bez since: len posledný rok, výsledok to uvedie', !recent.isError && recent.data.total === 1 && recent.data.emails[0].subject === 'Novy mail'
    && recent.data.searched_since === yearAgo && /since/.test(recent.data.note), JSON.stringify(recent.data).slice(0, 300));
  const all = await tool(AT, 'search_emails', { query: 'SlovoZMinulosti', since: '2000-01-01' });
  check('  so since nájde aj starší mail', !all.isError && all.data.total === 2 && !('searched_since' in all.data), JSON.stringify(all.data).slice(0, 200));
  const byFrom = await tool(AT, 'search_emails', { from: 'stary@test.local' });
  check('  from/subject bez since hľadajú v celej schránke', !byFrom.isError && byFrom.data.total === 1 && !('searched_since' in byFrom.data), JSON.stringify(byFrom.data).slice(0, 200));
  const before = await tool(AT, 'search_emails', { query: 'SlovoZMinulosti', before: yearAgo });
  check('  s before nehľadá len posledný rok', !before.isError && before.data.total === 1 && before.data.emails[0].subject === 'Stary mail', JSON.stringify(before.data).slice(0, 200));
});

await section('[13] prílohy: get_attachment číta PDF, Word, Excel, text, obrázky; mail ostane neprečítaný', async () => {
  const sharp = (await import('sharp')).default;
  const rels = target => '<?xml version="1.0"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
    + `<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="${target}"/></Relationships>`;
  const docx = await makeZip({
    '_rels/.rels': rels('word/document.xml'),
    'word/document.xml': '<?xml version="1.0"?><w:document xmlns:w="w" xmlns:mc="mc"><w:body>'
      + '<w:p><w:pPr><w:tabs><w:tab w:val="left" w:pos="720"/></w:tabs></w:pPr><w:r><w:t>Zápisnica zo zasadnutia č. 7</w:t></w:r></w:p>'
      + '<w:p><w:r><w:t xml:space="preserve">Hlasovanie: </w:t><w:tab/><w:t>za 12 &amp; proti 3</w:t></w:r></w:p>'
      + '<w:tbl><w:tr><w:tc><w:tcPr/><w:p><w:r><w:t>Bod</w:t></w:r></w:p></w:tc><w:tc><w:p><w:r><w:t>Výsledok</w:t></w:r></w:p></w:tc></w:tr>'
      + '<w:tr><w:tc><w:p><w:r><w:t>Rozpočet</w:t></w:r></w:p></w:tc><w:tc><w:p><w:r><w:t>schválený</w:t></w:r></w:p></w:tc></w:tr></w:tbl>'
      + '<w:p><w:r><mc:AlternateContent><mc:Choice><w:t>TextovePole</w:t></mc:Choice><mc:Fallback><w:t>TextovePole</w:t></mc:Fallback></mc:AlternateContent></w:r></w:p>'
      + '<w:p><w:r><w:delText>VymazanyText</w:delText><w:t>Koniec zápisnice</w:t></w:r></w:p></w:body></w:document>',
  });
  const xlsx = await makeZip({
    '_rels/.rels': rels('xl/workbook.xml'),
    'xl/workbook.xml': '<?xml version="1.0"?><workbook xmlns:r="r"><sheets><sheet name="Rozpočet" sheetId="1" r:id="rId1"/>'
      + '<sheet name="Poznámky" sheetId="2" state="hidden" r:id="rId2"/></sheets></workbook>',
    'xl/_rels/workbook.xml.rels': '<?xml version="1.0"?><Relationships>'
      + '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/>'
      + '<Relationship Id="rId2" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="/xl/worksheets/sheet2.xml"/>'
      + '<Relationship Id="rId3" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/sharedStrings" Target="sharedStrings.xml"/>'
      + '<Relationship Id="rId4" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles" Target="styles.xml"/></Relationships>',
    'xl/sharedStrings.xml': '<?xml version="1.0"?><sst><si><t>Položka</t></si><si><t>Suma</t></si><si><r><t>Oprava </t></r><r><t>cesty</t></r></si><si><t>Dátum</t></si></sst>',
    'xl/styles.xml': '<?xml version="1.0"?><styleSheet><numFmts><numFmt numFmtId="164" formatCode="d\\.m\\.yyyy"/></numFmts>'
      + '<cellXfs count="3"><xf numFmtId="0"/><xf numFmtId="14"/><xf numFmtId="164"/></cellXfs></styleSheet>',
    'xl/worksheets/sheet1.xml': '<?xml version="1.0"?><worksheet><sheetData>'
      + '<row r="1"><c r="A1" t="s"><v>0</v></c><c r="B1" t="s"><v>1</v></c><c r="C1" t="s"><v>3</v></c></row>'
      + '<row r="2"><c r="A2" t="s"><v>2</v></c><c r="B2"><v>1500.5</v></c><c r="C2" s="1"><v>46096</v></c></row>'
      + '<row r="3"><c r="A3" t="inlineStr"><is><t>Spolu</t></is></c><c r="B3"><f>SUM(B2)</f><v>1500.5</v></c><c r="D3" s="2"><v>46097</v></c></row>'
      + '<row r="4"/><row r="5"><c r="A5" t="b"><v>1</v></c><c r="C5" t="str"><v>vzorec &amp; text</v></c></row>'
      + '</sheetData></worksheet>',
    'xl/worksheets/sheet2.xml': '<?xml version="1.0"?><worksheet><sheetData><row r="1"><c r="A1" t="inlineStr"><is><t>Skrytá poznámka</t></is></c></row></sheetData></worksheet>',
  });
  const pptx = await makeZip({
    '_rels/.rels': rels('ppt/presentation.xml'),
    'ppt/presentation.xml': '<?xml version="1.0"?><p:presentation xmlns:p="p" xmlns:r="r"><p:sldIdLst><p:sldId id="256" r:id="rId2"/><p:sldId id="257" r:id="rId1"/></p:sldIdLst></p:presentation>',
    'ppt/_rels/presentation.xml.rels': '<?xml version="1.0"?><Relationships><Relationship Id="rId1" Type="x/slide" Target="slides/slide2.xml"/><Relationship Id="rId2" Type="x/slide" Target="slides/slide1.xml"/></Relationships>',
    'ppt/slides/slide1.xml': '<p:sld><a:p><a:r><a:t>Prvá snímka</a:t></a:r></a:p></p:sld>',
    'ppt/slides/slide2.xml': '<p:sld><a:p><a:r><a:t>Druhá snímka</a:t></a:r></a:p></p:sld>',
  });
  const odf = (mime, body) => makeZip({ mimetype: mime, 'content.xml': `<?xml version="1.0"?><office:document-content><office:body>${body}</office:body></office:document-content>` });
  const odt = await odf('application/vnd.oasis.opendocument.text',
    '<office:text><text:h>Uznesenie</text:h><text:p>Mesto<text:s text:c="2"/>Trnava<text:tab/>schvaľuje</text:p>'
    + '<office:annotation><text:p>KomentarSkryty</text:p></office:annotation>'
    + '<table:table table:name="T1"><table:table-row><table:table-cell><text:p>a1</text:p></table:table-cell><table:table-cell><text:p>b1</text:p></table:table-cell></table:table-row></table:table></office:text>');
  const ods = await odf('application/vnd.oasis.opendocument.spreadsheet',
    '<office:spreadsheet><table:table table:name="Hárok1"><table:table-row><table:table-cell><text:p>Meno</text:p></table:table-cell><table:table-cell/>'
    + '<table:table-cell><text:p>Ulica</text:p></table:table-cell><table:table-cell table:number-columns-repeated="1000"/></table:table-row></table:table></office:spreadsheet>');
  // 60 MB medzier sa zbalí na pár desiatok kB: rozbalenie sa musí zastaviť na limite
  const bomb = await makeZip({ '_rels/.rels': rels('word/document.xml'), 'word/document.xml': Buffer.alloc(60 * 1024 * 1024, 0x20) });
  // CSV v kódovaní windows-1250 bez uvedenej znakovej sady: "Žiadosť o opravu cesty; ľavý pruh"
  const cp1250 = Buffer.from([0x8e, ...Buffer.from('iados'), 0x9d, ...Buffer.from(' o opravu cesty; '), 0xbe, ...Buffer.from('av'), 0xfd, ...Buffer.from(' pruh\n')]);
  const longText = Array.from({ length: 1000 }, (_, i) => `Riadok ${String(i).padStart(4, '0')} ${'x'.repeat(38)}`).join('\n');
  const photo = await sharp({ create: { width: 3000, height: 2000, channels: 3, background: { r: 200, g: 120, b: 40 } } }).jpeg().toBuffer();
  // naskenované strany: obrázok A4 v 150 DPI, nepárne modré, párne červené (podľa farby sa overí poradie strán)
  const scanPage = async (i, extra = {}) => ({ width: 1240, height: 1754, ...extra,
    jpeg: await sharp({ create: { width: 1240, height: 1754, channels: 3, background: i % 2 ? { r: 20, g: 40, b: 160 } : { r: 180, g: 30, b: 30 } } }).jpeg().toBuffer() });
  const scan = makePdf(await Promise.all([1, 2, 3, 4, 5].map(i => scanPage(i))));
  const mixed = makePdf(['Sprievodny list k zmluve o dielo c. 2026/15', await scanPage(2, { rotate: 90 })]);
  const png = await sharp({ create: { width: 200, height: 100, channels: 4, background: { r: 0, g: 0, b: 255, alpha: 0.5 } } }).png().toBuffer();
  const stream = nodemailer.createTransport({ streamTransport: true, buffer: true });
  const inner = (await stream.sendMail({ from: 'vnoreny@test.local', to: GM.user, subject: 'Vnorený mail', text: 'Text vnoreného mailu' })).message;

  const attachments = [
    { filename: 'sprava.pdf', content: makePdf(['Uznesenie mestskeho zastupitelstva c. 123/2026', 'Druha strana: rozpocet 45000 EUR']), contentType: 'application/octet-stream' },
    { filename: 'zapisnica.docx', content: docx },
    { filename: 'rozpocet.xlsx', content: xlsx },
    { filename: 'poznamky.csv', content: cp1250, contentType: 'text/csv' },
    { filename: 'foto.jpg', content: photo },
    { filename: 'schema.png', content: png },
    { filename: 'stary.doc', content: Buffer.concat([Buffer.from('d0cf11e0a1b11ae1', 'hex'), crypto.randomBytes(500)]) },
    { filename: 'archiv.zip', content: await makeZip({ 'a.txt': 'x' }) },
    { filename: 'dlhy.txt', content: Buffer.from(longText) },
    { filename: 'sken.pdf', content: scan },
    { filename: 'zmiesane.pdf', content: mixed },
    // ako príloha (pri inline ho mailparser vloží do textu mailu, ten už get_email vráti)
    { filename: 'priloha.eml', content: inner, contentType: 'message/rfc822', contentDisposition: 'attachment' },
    { filename: 'stranka.html', content: '<html><head><style>p{color:red}</style></head><body><h1>Nadpis stránky</h1><p>Odsek <b>tučne</b></p><script>alert(1)</script></body></html>', contentType: 'text/html' },
    { filename: 'bomba.docx', content: bomb },
    { filename: 'prezentacia.pptx', content: pptx },
    { filename: 'dokument.odt', content: odt },
    { filename: 'tabulka.ods', content: ods },
    { filename: 'poskodene.pdf', content: Buffer.from('%PDF-1.4\nnic tu nie je') },
    { filename: 'logo.svg', content: '<svg xmlns="http://www.w3.org/2000/svg"><image href="file:///etc/passwd"/><text>Logo mesta</text></svg>', contentType: 'image/svg+xml' },
    { filename: 'Uznesenie č. 5 – návrh mestského zastupiteľstva k rozpočtu na rok 2027.txt', content: 'Text uznesenia' },
  ];
  const raw = (await stream.sendMail({ from: 'mesto@test.local', to: GM.user, subject: 'Prílohy na čítanie', text: 'V prílohe dokumenty.', attachments })).message;
  const single = (await stream.sendMail({ from: 'mesto@test.local', to: GM.user, subject: 'Jedna príloha', text: 'x',
    attachments: [{ filename: 'jedina.txt', content: 'Jediná príloha v maile' }] })).message;
  await imap(async c => { await c.append('INBOX', raw); await c.append('INBOX', single); });

  const found = await tool(AT, 'search_emails', { subject: 'Prílohy na čítanie' });
  const m = found.data?.emails?.[0];
  const mail = await tool(AT, 'get_email', { id: m?.id });
  const list = mail.data?.attachments || [];
  check('get_email vypíše prílohy s poradím index', list.length === attachments.length && list.every((a, i) => a.index === i + 1 && a.filename === attachments[i].filename),
    JSON.stringify(list).slice(0, 300));
  const att = (filename, extra = {}) => tool(AT, 'get_attachment', { id: m.id, index: list.findIndex(a => a.filename === filename) + 1, ...extra });

  const pdf = await att('sprava.pdf');
  check('PDF (aj ako application/octet-stream): text oboch strán', !pdf.isError && pdf.data.format === 'pdf' && pdf.data.pages === 2
    && /Uznesenie mestskeho zastupitelstva c\. 123\/2026/.test(pdf.data.text) && /strana 2 —\nDruha strana: rozpocet 45000 EUR/.test(pdf.data.text)
    && pdf.data.next_offset === null, JSON.stringify(pdf.data).slice(0, 400));
  check('  odpoveď obsahuje prílohu aj mail', pdf.data?.attachment?.filename === 'sprava.pdf' && pdf.data?.id === m.id && pdf.data?.message_id === m.message_id);

  const w = await att('zapisnica.docx');
  const wt = w.data?.text || '';
  check('Word: odseky, tabulátor, tabuľka', !w.isError && w.data.format === 'docx' && wt.startsWith('Zápisnica zo zasadnutia č. 7\nHlasovanie: \tza 12 & proti 3\n')
    && wt.includes('Bod | Výsledok\nRozpočet | schválený'), JSON.stringify(w.data).slice(0, 500));
  check('  textové pole raz, vymazaný text nie', wt.split('TextovePole').length === 2 && !wt.includes('VymazanyText') && wt.endsWith('Koniec zápisnice'), wt);

  const x = await att('rozpocet.xlsx');
  const xt = x.data?.text || '';
  check('Excel: hárky, zdieľaný text, čísla, dátumy, prázdne stĺpce', !x.isError && x.data.format === 'xlsx'
    && xt.includes('# Hárok: Rozpočet\nPoložka\tSuma\tDátum\nOprava cesty\t1500.5\t2026-03-15\nSpolu\t1500.5\t\t2026-03-16\nTRUE\t\tvzorec & text')
    && xt.includes('# Hárok: Poznámky (skrytý)\nSkrytá poznámka'), xt);

  const csv = await att('poznamky.csv');
  check('CSV v kódovaní windows-1250 sa prečíta so slovenskými znakmi', !csv.isError && csv.data.format === 'text' && csv.data.text === 'Žiadosť o opravu cesty; ľavý pruh', JSON.stringify(csv.data));

  const jpg = await att('foto.jpg');
  const img = jpg.content?.find(c => c.type === 'image');
  const imgMeta = img ? await sharp(Buffer.from(img.data, 'base64')).metadata() : {};
  check('veľká fotka príde ako zmenšený JPEG obrázok', !jpg.isError && img?.mimeType === 'image/jpeg' && imgMeta.width === 1568 && imgMeta.height === 1045
    && jpg.data.format === 'obrázok' && jpg.data.original?.width === 3000 && !('image' in jpg.data), JSON.stringify(jpg.data));
  const pngR = await att('schema.png');
  const pngImg = pngR.content?.find(c => c.type === 'image');
  check('malé PNG ostane PNG v pôvodnej veľkosti', !pngR.isError && pngImg?.mimeType === 'image/png' && pngR.data.width === 200, JSON.stringify(pngR.data));

  const doc = await att('stary.doc');
  check('starý .doc -> unsupported s vysvetlením', doc.isError && doc.data.error === 'unsupported' && /\.doc/.test(doc.data.message), JSON.stringify(doc.data));
  const zip = await att('archiv.zip');
  check('ZIP archív -> unsupported', zip.isError && zip.data.error === 'unsupported', JSON.stringify(zip.data));

  let joined = '';
  let next = 0;
  let calls = 0;
  while (next !== null && calls < 10) {
    const part = await att('dlhy.txt', { offset: next, max_chars: 20000 });
    if (part.isError) break;
    joined += part.data.text;
    next = part.data.next_offset;
    calls++;
  }
  check('dlhý text po častiach (offset, next_offset) dá celý text', joined === longText && calls === 3, `${calls} ${joined.length}/${longText.length}`);
  const past = await att('dlhy.txt', { offset: 999999 });
  check('  offset za koncom -> invalid_argument', past.isError && past.data.error === 'invalid_argument', JSON.stringify(past.data));

  // naskenované PDF: strany ako obrázky, po 3
  const color = async c => { const st = await sharp(Buffer.from(c.data, 'base64')).stats(); return st.channels[0].mean > st.channels[2].mean ? 'červená' : 'modrá'; };
  const imgs = r => (r.content || []).filter(c => c.type === 'image');
  const scanR = await att('sken.pdf');
  const scanImgs = imgs(scanR);
  const scanMeta = await Promise.all(scanImgs.map(c => sharp(Buffer.from(c.data, 'base64')).metadata()));
  check('naskenované PDF -> strany 1–3 ako obrázky JPEG a next_page', !scanR.isError && scanR.data.format === 'pdf' && scanR.data.pages === 5
    && JSON.stringify(scanR.data.page_images) === '[1,2,3]' && scanR.data.next_page === 4 && /sken/.test(scanR.data.note) && /page: 4/.test(scanR.data.note)
    && scanImgs.length === 3 && scanImgs.every(c => c.mimeType === 'image/jpeg') && scanMeta.every(mt => mt.width === 1108 && mt.height === 1568),
    JSON.stringify(scanR.data).slice(0, 400));
  check('  každý obrázok má pred sebou číslo strany, poradie sedí', scanR.content.filter(c => c.type === 'text').slice(1).map(c => c.text).join(',') === 'Strana 1,Strana 2,Strana 3'
    && (await Promise.all(scanImgs.map(color))).join(',') === 'modrá,červená,modrá');
  const scanR2 = await att('sken.pdf', { page: 4 });
  check('  page: 4 -> strany 4 a 5, koniec', !scanR2.isError && JSON.stringify(scanR2.data.page_images) === '[4,5]' && scanR2.data.next_page === null
    && imgs(scanR2).length === 2 && (await Promise.all(imgs(scanR2).map(color))).join(',') === 'červená,modrá', JSON.stringify(scanR2.data).slice(0, 300));
  const scanBad = await att('sken.pdf', { page: 9 });
  check('  strana za koncom -> invalid_argument', scanBad.isError && scanBad.data.error === 'invalid_argument' && /5 strán/.test(scanBad.data.message), JSON.stringify(scanBad.data));
  const mixR = await att('zmiesane.pdf');
  check('PDF s textom aj skenom: text a upozornenie na stranu bez textu', !mixR.isError && /Sprievodny list/.test(mixR.data.text) && mixR.data.pages_without_text === '2'
    && /page: 2/.test(mixR.data.note) && imgs(mixR).length === 0, JSON.stringify(mixR.data).slice(0, 300));
  const mixP = await att('zmiesane.pdf', { page: 2 });
  const mixMeta = imgs(mixP)[0] ? await sharp(Buffer.from(imgs(mixP)[0].data, 'base64')).metadata() : {};
  check('  otočená naskenovaná strana príde na šírku', !mixP.isError && imgs(mixP).length === 1 && mixMeta.width === 1568 && mixMeta.height === 1108, JSON.stringify(mixP.data));
  const textPage = await att('sprava.pdf', { page: 2 });
  const tpStats = imgs(textPage)[0] ? await sharp(Buffer.from(imgs(textPage)[0].data, 'base64')).stats() : null;
  check('  textovú stranu vykreslí aj s písmom (nie prázdna)', !textPage.isError && imgs(textPage).length === 1 && tpStats?.channels[0].min < 100, JSON.stringify(textPage.data));
  const notPdf = await att('zapisnica.docx', { page: 1 });
  check('  page pri inom formáte ako PDF -> invalid_argument', notPdf.isError && notPdf.data.error === 'invalid_argument', JSON.stringify(notPdf.data));
  const eml = await att('priloha.eml');
  check('priložený mail: hlavička aj text', !eml.isError && eml.data.format === 'mail' && /Predmet: Vnorený mail/.test(eml.data.text)
    && /Od: vnoreny@test\.local/.test(eml.data.text) && eml.data.text.includes('Text vnoreného mailu'), JSON.stringify(eml.data).slice(0, 300));
  const html = await att('stranka.html');
  check('HTML: text bez značiek, skriptov a štýlov', !html.isError && html.data.format === 'html' && html.data.text.includes('Nadpis stránky')
    && html.data.text.includes('Odsek tučne') && !/alert|color:red|</.test(html.data.text), JSON.stringify(html.data));
  const bombR = await att('bomba.docx');
  check('"zip bomba" -> too_large, server beží ďalej', bombR.isError && bombR.data.error === 'too_large', JSON.stringify(bombR.data));
  const ppt = await att('prezentacia.pptx');
  check('PowerPoint: snímky v poradí prezentácie', !ppt.isError && ppt.data.text === '# Snímka 1\nPrvá snímka\n\n# Snímka 2\nDruhá snímka', JSON.stringify(ppt.data));
  const odtR = await att('dokument.odt');
  check('OpenDocument text: odseky, medzery, tabuľka, bez komentárov', !odtR.isError && odtR.data.format === 'odt'
    && odtR.data.text === 'Uznesenie\nMesto  Trnava\tschvaľuje\na1 | b1', JSON.stringify(odtR.data));
  const odsR = await att('tabulka.ods');
  check('OpenDocument tabuľka: hárok a bunky', !odsR.isError && odsR.data.format === 'ods' && odsR.data.text === '# Hárok: Hárok1\nMeno\t\tUlica', JSON.stringify(odsR.data));
  const svg = await att('logo.svg');
  check('SVG sa číta ako text (nejde do knižnice na obrázky)', !svg.isError && svg.data.format === 'text' && svg.data.text.includes('Logo mesta')
    && !svg.content?.some(c => c.type === 'image'), JSON.stringify(svg.data).slice(0, 200));
  const bad = await att('poskodene.pdf');
  check('poškodené PDF -> invalid_file', bad.isError && bad.data.error === 'invalid_file', JSON.stringify(bad.data));

  const parallel = await Promise.all(['sprava.pdf', 'zapisnica.docx', 'rozpocet.xlsx', 'foto.jpg'].map(f => att(f)));
  check('štyri prílohy naraz (paralelné volania sa spracujú postupne)', parallel.every(r => !r.isError)
    && parallel.map(r => r.data.format).join(',') === 'pdf,docx,xlsx,obrázok', JSON.stringify(parallel.map(r => r.data?.format || r.data)));

  const byName = await tool(AT, 'get_attachment', { id: m.id, filename: 'ZAPISNICA.DOCX' });
  check('výber podľa názvu (bez ohľadu na veľké písmená)', !byName.isError && byName.data.attachment.index === 2, JSON.stringify(byName.data).slice(0, 200));
  const noName = await tool(AT, 'get_attachment', { id: m.id, filename: 'neexistuje.pdf' });
  check('  neexistujúci názov -> not_found so zoznamom príloh', noName.isError && noName.data.error === 'not_found' && /sprava\.pdf/.test(noName.data.message), JSON.stringify(noName.data).slice(0, 200));
  const badIndex = await tool(AT, 'get_attachment', { id: m.id, index: 99 });
  check('  index mimo rozsahu -> not_found', badIndex.isError && badIndex.data.error === 'not_found', JSON.stringify(badIndex.data).slice(0, 200));
  const noIndex = await tool(AT, 'get_attachment', { id: m.id });
  check('  viac príloh bez index -> invalid_argument', noIndex.isError && noIndex.data.error === 'invalid_argument', JSON.stringify(noIndex.data).slice(0, 200));
  const sk = await tool(AT, 'get_attachment', { id: m.id, filename: 'uznesenie č. 5 – návrh mestského zastupiteľstva k rozpočtu na rok 2027.txt' });
  check('dlhý slovenský názov prílohy (RFC 2231) sa vypíše aj vyhľadá', !sk.isError && sk.data.text === 'Text uznesenia'
    && list.at(-1)?.filename === attachments.at(-1).filename, JSON.stringify(sk.data).slice(0, 300));
  const byMid = await tool(AT, 'get_attachment', { message_id: m.message_id, index: 1 });
  check('mail podľa message_id', !byMid.isError && byMid.data.format === 'pdf', JSON.stringify(byMid.data).slice(0, 200));

  const one = (await tool(AT, 'search_emails', { subject: 'Jedna príloha' })).data?.emails?.[0];
  const oneR = await tool(AT, 'get_attachment', { id: one?.id });
  check('jediná príloha netreba index', !oneR.isError && oneR.data.text === 'Jediná príloha v maile', JSON.stringify(oneR.data));
  const plain = (await tool(AT, 'search_emails', { subject: 'Na archiváciu' })).data?.emails?.[0]
    || (await tool(AT, 'list_emails', { limit: 50 })).data.emails.find(e => !e.has_attachments);
  const none = await tool(AT, 'get_attachment', { message_id: plain?.message_id });
  check('mail bez príloh -> not_found', none.isError && none.data.error === 'not_found', JSON.stringify(none.data));

  // príloha nad limit sa ani nestiahne
  const huge = (await stream.sendMail({ from: 'mesto@test.local', to: GM.user, subject: 'Obrovska priloha', text: 'x',
    attachments: [{ filename: 'velke.pdf', content: crypto.randomBytes(24 * 1024 * 1024) }] })).message;
  await imap(c => c.append('INBOX', huge));
  const hm = (await tool(AT, 'search_emails', { subject: 'Obrovska priloha' })).data?.emails?.[0];
  const hr = await tool(AT, 'get_attachment', { id: hm?.id });
  check('príloha nad 23 MB -> too_large', hr.isError && hr.data.error === 'too_large', JSON.stringify(hr.data));

  const seen = await imap(async c => {
    await c.mailboxOpen('INBOX', { readOnly: true });
    return (await c.fetchOne(String(m.id), { flags: true }, { uid: true }))?.flags?.has('\\Seen');
  });
  check('mail po čítaní príloh ostal neprečítaný', seen === false);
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
  check('prihlasovacia stránka ponúka obe schránky na výber, nič nie je zaškrtnuté',
    page.html.includes('value="ivan"') && page.html.includes('value="druhy"') && !/ checked>/.test(page.html));
  check('  a ponúka aj „Všetky schránky“', page.html.includes('name="all_accounts"') && page.html.includes('Všetky schránky (2)'));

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

  const all = await fullLogin(LOGIN_PASSWORD, { ip: '10.0.3.4', accounts: [], all: true });
  const lall = await tool(all.tokens?.access_token, 'list_accounts');
  check('„Všetky schránky“ bez jednotlivých políčok (bez JavaScriptu) dá prístup ku všetkým',
    lall.data?.accounts?.map(a => a.id).join(',') === 'ivan,druhy', JSON.stringify(lall.data ?? all.login));

  // token sa viaže na adresu schránky, nie na id (id sa môže zmeniť, napr. keď pribudne schránka s rovnakým začiatkom adresy)
  const { readFileSync } = await import('node:fs');
  const store = JSON.parse(readFileSync(process.env.DATA_DIR + '/oauth.json', 'utf8'));
  const sha = t => crypto.createHash('sha256').update(t).digest('hex');
  check('token nesie adresy vybraných schránok, nie id', JSON.stringify(store.access[sha(AT2)]?.accounts) === '["druhy@test.local"]'
    && JSON.stringify(store.access[sha(all.tokens.access_token)]?.accounts) === '["ivan@test.local","druhy@test.local"]',
  JSON.stringify(store.access[sha(AT2)]?.accounts));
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
