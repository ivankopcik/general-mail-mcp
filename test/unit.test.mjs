// Testy priamo nad triedami Account a OwnerOAuthProvider proti GreenMail.
// Prostredie (ACCOUNTS_JSON, DATA_DIR, …) nastavuje run.mjs ešte pred importom config.js.

import crypto from 'node:crypto';
import { GM, check, section, finish } from './lib.mjs';

const { config } = await import('../src/config.js');
const { Accounts, Account } = await import('../src/mail.js');
const { OwnerOAuthProvider } = await import('../src/oauth.js');
const { setPasswords } = await import('../src/secrets.js');

setPasswords('ivan', { imap: GM.pass });
const accounts = new Accounts(config.accounts);
const acc = accounts.get();

// Dočasne „odoberie“ klientovi schopnosti servera (GreenMail má UIDPLUS aj MOVE) a potom ich vráti.
async function withoutCapabilities(caps, fn) {
  const c = await acc.getClient();
  const saved = new Map(c.capabilities);
  for (const cap of caps) c.capabilities.delete(cap);
  try { return await fn(); } finally { for (const [k, v] of saved) c.capabilities.set(k, v); }
}

await section('[U1] spojenie sa nezavrie počas bežiacej operácie', async () => {
  let during = 'unset';
  await acc.withMailbox('INBOX', { readOnly: true }, async () => { during = acc.idleTimer; await new Promise(r => setTimeout(r, 50)); });
  check('počas operácie nebeží časovač nečinnosti', during === null, String(during));
  check('po operácii sa časovač spustí', acc.idleTimer !== null && acc.busy === 0);
  let inner = 'unset';
  await acc.withClient(async c => { inner = acc.idleTimer; await c.noop(); });
  check('withClient tiež drží spojenie', inner === null && acc.busy === 0);
  await acc.withMailbox('INBOX', { readOnly: true }, async () => { await acc.listMailboxes({ withCounts: false }); inner = acc.idleTimer; });
  check('vnorená operácia nespustí časovač predčasne', inner === null);
  await acc.withMailbox('Neexistuje', {}, async () => {}).catch(() => {});
  check('aj po chybe sa busy vráti na 0', acc.busy === 0);
});

await section('[U2] hodinový limit odosielania pri súbežných odoslaniach', async () => {
  const orig = config.sendLimitPerHour;
  try {
    config.sendLimitPerHour = 2;
    acc.sendLog = [];
    const results = await Promise.allSettled(Array.from({ length: 5 }, (_, i) =>
      acc.deliver({ to: ['limit@test.local'], subject: 'limit ' + i, text: 'x' })));
    const sent = results.filter(r => r.status === 'fulfilled').length;
    const limited = results.filter(r => r.status === 'rejected' && r.reason.code === 'rate_limited').length;
    check('z 5 súbežných prešli presne 2, 3 odmietol limit', sent === 2 && limited === 3, `${sent} odoslané, ${limited} odmietnuté`);

    acc.sendLog = [];
    const realTransport = acc._transport;
    acc._transport = { sendMail: async () => { throw new Error('SMTP padol'); }, close() {} };
    const err = await acc.deliver({ to: ['x@test.local'], subject: 's', text: 'x' }).catch(e => e);
    acc._transport = realTransport;
    check('pri chybe SMTP sa rezervácia v limite uvoľní', err.code === 'send_failed' && acc.sendLog.length === 0, `${err.code} ${acc.sendLog.length}`);
  } finally {
    config.sendLimitPerHour = orig;
    acc.sendLog = [];
  }
});

await section('[U3] adresy: neplatné sa odmietnu, obálka sedí s hlavičkami', async () => {
  const err = await acc.deliver({ to: ['nie je adresa'], subject: 's', text: 'x' }).catch(e => e);
  check('neplatná adresa -> invalid_argument', err.code === 'invalid_argument', err.message);
  const r = await acc.deliver({ to: ['"Doe, John" <john@test.local>', 'Bob <BOB@test.local>'], cc: ['c@test.local'], subject: 's', text: 'x' });
  check('obálka obsahuje presne adresy z hlavičiek', JSON.stringify([...r.accepted].sort()) === JSON.stringify(['bob@test.local', 'c@test.local', 'john@test.local']), JSON.stringify(r.accepted));
});

await section('[U4] server bez UIDPLUS: send_draft nespustí obyčajný EXPUNGE', async () => {
  const d = await acc.saveDraft({ to: ['koncept@test.local'], subject: 'Bez UIDPLUS', body: 'text' });
  const other = await acc.withClient(c => c.append('Drafts', 'From: a@test.local\r\nSubject: deleted\r\n\r\nx', ['\\Deleted']));
  const r = await withoutCapabilities(['UIDPLUS'], () => acc.sendDraft({ id: d.id }));
  check('mail sa odoslal', r.sent === true);
  check('koncept ostal (draft_removed=false, s dôvodom)', r.draft_removed === false && /UIDPLUS/.test(r.draft_remove_error || ''), JSON.stringify(r));
  const left = await acc.withMailbox('Drafts', {}, async c => (await c.search({ uid: `${d.id},${other.uid}` }, { uid: true })) || []);
  check('koncept aj iný \\Deleted mail sú stále v Konceptoch', left.length === 2, JSON.stringify(left));
});

await section('[U5] server bez MOVE a UIDPLUS: presun sa odmietne, nič sa nezmaže', async () => {
  const m = await acc.withClient(c => c.append('INBOX', 'From: a@test.local\r\nSubject: na presun\r\n\r\nx', []));
  const err = await withoutCapabilities(['UIDPLUS', 'MOVE'], () => acc.moveEmails({ ids: [m.uid], destination: 'Trash' })).catch(e => e);
  check('presun odmietnutý (unsupported)', err?.code === 'unsupported', err?.message);
  const r = await acc.moveEmails({ ids: [m.uid], destination: 'Trash' });
  check('so schopnosťou MOVE presun funguje', r.succeeded === 1, JSON.stringify(r));
});

await section('[U5b] server bez MOVE, ale s UIDPLUS (napr. Courier): presun cez kópiu, iné maily ostanú', async () => {
  const m = await acc.withClient(c => c.append('INBOX', 'From: a@test.local\r\nSubject: presun bez MOVE\r\n\r\nx', []));
  const other = await acc.withClient(c => c.append('INBOX', 'From: a@test.local\r\nSubject: iny deleted\r\n\r\nx', ['\\Deleted']));
  const r = await withoutCapabilities(['MOVE'], () => acc.moveEmails({ ids: [m.uid], destination: 'Trash' }));
  check('presun prebehol', r.succeeded === 1 && r.still_in_source.length === 0, JSON.stringify(r));
  const left = await acc.withMailbox('INBOX', {}, async c => (await c.search({ uid: String(other.uid) }, { uid: true })) || []);
  check('iný mail označený \\Deleted v zdroji ostal (UID EXPUNGE)', left.length === 1);
});

await section('[U8] povinné STARTTLS: bez šifrovania sa heslo nepošle', async () => {
  // GreenMail neponúka STARTTLS -> s require_tls sa spojenie musí odmietnuť (inak by heslo išlo nešifrovane)
  const strict = new Account({ ...acc.acc, imap: { ...acc.acc.imap, requireTls: true }, smtp: { ...acc.acc.smtp, requireTls: true } });
  const e1 = await strict.getClient().catch(e => e);
  check('IMAP bez STARTTLS sa odmietne', e1 instanceof Error && !strict.client, e1?.message);
  const t = await strict.testCredentials(GM.pass);
  check('overenie hesla (/setup) bez STARTTLS zlyhá', t.imap === 'error', JSON.stringify(t));
  const e2 = await strict.deliver({ to: ['x@test.local'], subject: 's', text: 'x' }).catch(e => e);
  check('SMTP bez STARTTLS sa odmietne (nič sa neodošle)', e2?.code === 'send_failed', e2?.message);
  await strict.close();
});

await section('[U6] OAuth: overenie hesla na IMAP je obmedzené, známe heslo sa overí lokálne', async () => {
  const p = new OwnerOAuthProvider();
  let remoteCalls = 0;
  p.mailboxPassword = {
    matchesKnown: pw => pw === 'zname-heslo',
    verifyRemote: async () => { remoteCalls++; await new Promise(r => setTimeout(r, 20)); return false; },
  };
  const res = await Promise.all(Array.from({ length: 10 }, (_, i) => p.checkPassword('zle' + i)));
  check('10 súbežných chybných hesiel -> najviac 2 pokusy na IMAP', remoteCalls === 2 && res.every(x => x === false), `remote=${remoteCalls}`);
  check('známe heslo prejde bez IMAP', (await p.checkPassword('zname-heslo')) === true && remoteCalls === 2);
  check('LOGIN_PASSWORD prejde', (await p.checkPassword(config.loginPassword)) === true);
  check('prázdne heslo a iný typ ako reťazec neprejdú', (await p.checkPassword('')) === false && (await p.checkPassword(['zname-heslo'])) === false);

  const p2 = new OwnerOAuthProvider();
  let n = 0;
  p2.mailboxPassword = { matchesKnown: () => false, verifyRemote: async pw => { n++; return pw === 'dobre'; } };
  for (let i = 0; i < 5; i++) await p2.checkPassword('dobre');
  const used = p2.imapCheckFailures.others.length;
  check('úspešné overenia na IMAP limit nevyčerpajú', n === 5 && used === 0, `n=${n} f=${used}`);

  // cudzie pokusy vyčerpajú svoj limit, zapamätané zariadenia majú vlastný (spoločný pre všetky)
  const p4 = new OwnerOAuthProvider();
  let calls = 0;
  p4.mailboxPassword = { matchesKnown: () => false, verifyRemote: async pw => { calls++; return pw === 'nove-heslo'; } };
  for (let i = 0; i < 2; i++) await p4.checkPassword('zle' + i);
  check('po 2 cudzích pokusoch sa nové heslo na IMAP už neoverí', (await p4.checkPassword('nove-heslo')) === false && calls === 2);
  check('zapamätané zariadenie má vlastný limit a nové heslo overí', (await p4.checkPassword('nove-heslo', { owner: true })) === true && calls === 3);
  for (let i = 0; i < 5; i++) await p4.checkPassword('preklep' + i, { owner: true });
  check('spolu najviac 4 neúspešné overenia na IMAP za hodinu (2 cudzie + 2 zo zapamätaných)', calls === 5, `volaní IMAP: ${calls}`);

  // súbežné overenia: úspešné vráti rezerváciu, aj keď medzitým zlyhalo iné
  const p5 = new OwnerOAuthProvider();
  p5.mailboxPassword = { matchesKnown: () => false, verifyRemote: async pw => {
    await new Promise(r => setTimeout(r, pw === 'dobre' ? 60 : 10)); return pw === 'dobre'; } };
  const [okSlow, badFast] = await Promise.all([p5.checkPassword('dobre'), p5.checkPassword('zle')]);
  check('súbežne: úspešné overenie sa nezaráta ako chybné', okSlow === true && badFast === false && p5.imapCheckFailures.others.length === 1,
    `ok=${okSlow} bad=${badFast} zaratané=${p5.imapCheckFailures.others.length}`);

  const p3 = new OwnerOAuthProvider();
  p3.mailboxPassword = { matchesKnown: () => { throw new Error('x'); }, verifyRemote: async () => { throw new Error('y'); } };
  check('výnimka pri overovaní neznamená úspech', (await p3.checkPassword('cokolvek')) === false);
});

await section('[U7] zapamätané zariadenia: strop, vyhadzovanie podľa použitia, viac cookies', async () => {
  const p = new OwnerOAuthProvider();
  p.store.data.owner = {};
  const newCookie = () => { let h = ''; p.createOwnerSession({ append: (_, v) => { h = v; } }); return h.split(';')[0]; };
  const req = cookie => ({ headers: { cookie } });
  const first = newCookie();
  for (let i = 0; i < 49; i++) newCookie();
  check('50 zapamätaných zariadení', Object.keys(p.store.data.owner).length === 50);
  // prvé (najstaršie) zariadenie sa práve použilo -> pri prekročení stropu musí ostať
  const firstKey = p.ownerKey(req(first));
  p.store.data.owner[firstKey].lastUsed = Math.floor(Date.now() / 1000) + 10;
  const second = Object.keys(p.store.data.owner).sort((a, b) => p.store.data.owner[a].lastUsed - p.store.data.owner[b].lastUsed)[0];
  newCookie();
  check('po prekročení stropu ich je stále 50', Object.keys(p.store.data.owner).length === 50);
  check('ostalo práve použité zariadenie, preč išlo najdlhšie nepoužité', !!p.ownerKey(req(first)) && !p.store.data.owner[second]);
  check('platná cookie sa nájde aj za cudzou s rovnakým menom', p.ownerKey(req(`fbc_owner=cudzia; ${first}`)) === firstKey);
  check('len neplatné cookies -> nie je zapamätané zariadenie', p.ownerKey(req('fbc_owner=a; fbc_owner=b')) === null);
});

await section('[U9] výber schránok pre pripojenie: pohľad na účty a token', async () => {
  const view = accounts.subset(['druhy']);
  check('pohľad obsahuje len vybraný účet a ten je predvolený', view.all().map(a => a.id).join(',') === 'druhy' && view.defaultId === 'druhy' && view.get().id === 'druhy');
  check('vybraný účet sa nájde aj podľa e-mailu', view.get('druhy@test.local').id === 'druhy');
  const e = (() => { try { view.get('ivan'); } catch (err) { return err; } })();
  check('nevybraný účet -> unknown_account', e?.code === 'unknown_account', e?.message);
  check('predvolený z konfigurácie ostáva predvoleným, ak je vybraný', accounts.subset(['druhy', 'ivan']).defaultId === 'ivan');

  const p = new OwnerOAuthProvider();
  const t1 = p.issue('klient', ['mail'], undefined, ['druhy']);
  check('token nesie vybrané schránky', JSON.stringify((await p.verifyAccessToken(t1.access_token)).extra) === '{"accounts":["druhy"]}');
  const t2 = p.issue('klient', ['mail'], undefined);
  check('starší token bez výberu nemá obmedzenie (prístup ku všetkým)', (await p.verifyAccessToken(t2.access_token)).extra === undefined);
});

await section('[U10] expirovaný token: odmietne sa, ale log vie povedať, komu patril', async () => {
  const sha = s => crypto.createHash('sha256').update(s).digest('hex');
  const nowS = () => Math.floor(Date.now() / 1000);
  const p = new OwnerOAuthProvider();
  const t = p.issue('klient-exp', ['mail'], undefined, ['ivan']);
  const rec = p.store.data.access[sha(t.access_token)];
  rec.expiresAt = nowS() - 2 * 3600;
  const err = await p.verifyAccessToken(t.access_token).catch(e => e);
  check('expirovaný token sa odmietne', err instanceof Error, String(err));
  const why = p.rejectedTokenReason(t.access_token);
  check('dôvod: komu a pred akým časom expiroval', /^neznámy\(klient\): token expiroval pred 2 h/.test(why), why);
  p.store.prune();
  check('expirovaný token (len hash) ostane 7 dní', !!p.store.data.access[sha(t.access_token)]);
  rec.expiresAt = nowS() - 8 * 86400;
  p.store.prune();
  check('po 7 dňoch sa zmaže', !p.store.data.access[sha(t.access_token)]);
  check('neznámy token', /^neznámy token/.test(p.rejectedTokenReason('nic')));
  const ref = p.store.data.refresh[sha(t.refresh_token)];
  ref.expiresAt = nowS() - 1;
  p.store.prune();
  check('expirovaný refresh token sa maže hneď ako doteraz', !p.store.data.refresh[sha(t.refresh_token)]);
});

await section('[U11] message_id: nájde mail v inom priečinku, presná zhoda', async () => {
  const mid = `<u11-${Date.now()}@test.local>`;
  await acc.withClient(c => c.append('Archive', `From: a@test.local\r\nTo: ivan@test.local\r\nSubject: u11\r\nMessage-ID: ${mid}\r\n\r\nx`, []));
  await acc.withClient(c => c.append('INBOX', `From: a@test.local\r\nTo: ivan@test.local\r\nSubject: u11 iny\r\nMessage-ID: <x${mid.slice(1)}\r\n\r\nx`, []));
  const loc = await acc.locateByMessageId(mid, 'INBOX');
  check('nájde v archíve, nie mail s podobným Message-ID v INBOX', loc.mailbox === 'Archive', JSON.stringify(loc));
  const m = await acc.resolveOne({ message_id: mid.slice(1, -1) });
  check('resolveOne bez zátvoriek vráti správny mail', m.subject === 'u11' && m.mailbox === 'Archive', JSON.stringify({ s: m.subject, b: m.mailbox }));
});

await accounts.closeAll();
finish();
