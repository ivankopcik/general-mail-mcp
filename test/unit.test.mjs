// Testy priamo nad triedami Account a OwnerOAuthProvider proti GreenMail.
// Prostredie (ACCOUNTS_JSON, DATA_DIR, …) nastavuje run.mjs ešte pred importom config.js.

import crypto from 'node:crypto';
import { GM, check, section, finish } from './lib.mjs';

const { config } = await import('../src/config.js');
const { Accounts, Account } = await import('../src/mail.js');
const { serverAccounts } = await import('../src/server-accounts.js');
const { OwnerOAuthProvider } = await import('../src/oauth.js');
const { setPasswords } = await import('../src/secrets.js');

setPasswords('ivan', { imap: GM.pass });
const accounts = serverAccounts();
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
  const orig = acc.ctx.sendLimitPerHour;
  try {
    acc.ctx.sendLimitPerHour = 2;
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
    acc.ctx.sendLimitPerHour = orig;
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
  const strict = new Account({ ...acc.acc, imap: { ...acc.acc.imap, requireTls: true }, smtp: { ...acc.acc.smtp, requireTls: true } }, acc.ctx);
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
  const view = accounts.subset(['druhy@test.local']);
  check('pohľad obsahuje len vybraný účet a ten je predvolený', view.all().map(a => a.id).join(',') === 'druhy' && view.defaultId === 'druhy' && view.get().id === 'druhy');
  check('vybraný účet sa nájde aj podľa e-mailu', view.get('druhy@test.local').id === 'druhy');
  const e = (() => { try { view.get('ivan'); } catch (err) { return err; } })();
  check('nevybraný účet -> unknown_account', e?.code === 'unknown_account', e?.message);
  check('predvolený z konfigurácie ostáva predvoleným, ak je vybraný', accounts.subset(['druhy@test.local', 'ivan@test.local']).defaultId === 'ivan');

  const p = new OwnerOAuthProvider();
  const t1 = p.issue('klient', ['mail'], undefined, ['druhy@test.local']);
  check('token nesie vybrané schránky', JSON.stringify((await p.verifyAccessToken(t1.access_token)).extra) === '{"accounts":["druhy@test.local"]}');
  const t2 = p.issue('klient', ['mail'], undefined);
  check('starší token bez výberu nemá obmedzenie (prístup ku všetkým)', (await p.verifyAccessToken(t2.access_token)).extra === undefined);
});

await section('[U13] id účtov z adries: bodky, rovnaký začiatok adresy, poradie', async () => {
  const { assignAccountIds } = await import('../src/config.js');
  const ids = list => assignAccountIds(list.map(x => (typeof x === 'string' ? { id: '', email: x } : x)));
  const err = list => { try { ids(list); return null; } catch (e) { return e.message; } };
  check('bodka a diakritika: jan.novak -> jan-novak, žofia.čierna -> zofia-cierna',
    ids(['jan.novak@firma.sk', 'žofia.čierna@firma.sk']).join(',') === 'jan-novak,zofia-cierna');
  check('rovnaký začiatok adresy: druhá schránka dostane doménu (server naštartuje)',
    ids(['info@firma1.sk', 'info@firma2.sk']).join(',') === 'info,info-firma2-sk');
  check('a ďalšia zhoda číslo', ids(['jan.novak@x.sk', 'jan-novak@x.sk', 'jan+novak@x.sk']).join(',') === 'jan-novak,jan-novak-x-sk,jan-novak-x-sk-2');
  check('zadané id má prednosť, aj keď je v zozname neskôr', ids(['info@firma1.sk', { id: 'info', email: 'x@firma3.sk' }]).join(',') === 'info-firma1-sk,info');
  const before = ['a.b@x.sk', 'info@x.sk', 'info@y.sk'];
  check('schránka pridaná na koniec nezmení id existujúcich', ids([...before, 'info@z.sk', 'a.b@y.sk']).slice(0, 3).join() === ids(before).join());
  const long = ids(['a'.repeat(80) + '@x.sk', 'a'.repeat(80) + '@y.sk']);
  check('dlhá adresa: id najviac 64 znakov a jedinečné', long.every(i => /^[a-z0-9][a-z0-9_-]{0,63}$/.test(i)) && long[0] !== long[1], long.join());
  check('adresa bez písmen a číslic pred @', ids(['..@x.sk'])[0] === 'ucet');
  check('neplatné zadané id sa odmietne', /id "jan\.novak"/.test(err([{ id: 'jan.novak', email: 'a@x.sk' }]) || ''));
  check('dve rovnaké zadané id sa odmietnu', /Duplicitné id účtu: x/.test(err([{ id: 'x', email: 'a@x.sk' }, { id: 'x', email: 'b@x.sk' }]) || ''));
});

await section('[U14] heslo a prístup pripojenia sa viažu na adresu schránky, nie na id; staré tokeny sa prevedú', async () => {
  const { getPassword } = await import('../src/secrets.js');
  setPasswords('u14', { imap: 'heslo-a' }, 'a@u14.sk');
  check('heslo sa nájde podľa id a adresy', getPassword('u14', 'imap', 'a@u14.sk') === 'heslo-a');
  check('to isté id s inou adresou heslo nedostane', getPassword('u14', 'imap', 'b@u14.sk') === '');
  check('schránka so zmeneným id nájde heslo podľa adresy', getPassword('u14-nove', 'imap', 'a@u14.sk') === 'heslo-a');
  setPasswords('u14-nove', { imap: 'heslo-a2' }, 'a@u14.sk');
  check('uloženie pod novým id zmaže záznam pod starým', getPassword('u14', 'imap') === '' && getPassword('u14-nove', 'imap', 'a@u14.sk') === 'heslo-a2');
  check('heslo uložené pred zavedením adresy platí ďalej pre svoje id', getPassword('ivan', 'imap', 'ivan@test.local') === GM.pass);

  check('pripojenie s adresou schránky vidí len ju', accounts.subset(['druhy@test.local']).all().map(a => a.id).join() === 'druhy');
  check('id účtu namiesto adresy nič nesprístupní (id sa môže zmeniť)', accounts.subset(['druhy', 'ivan']).all().length === 0);

  // tokeny spred 1.5 s id účtov: pri štarte sa raz prevedú na adresy (podľa id, ktoré platia pri prechode)
  const day = 86400;
  const nowS = () => Math.floor(Date.now() / 1000);
  const p0 = new OwnerOAuthProvider();
  p0.store.data.access.u14a = { clientId: 'u14', scopes: ['mail'], accounts: ['druhy', 'zmazany'], expiresAt: nowS() + day };
  p0.store.data.refresh.u14r = { clientId: 'u14', scopes: ['mail'], accounts: ['ivan@test.local', 'druhy'], expiresAt: nowS() + day };
  p0.store.data.access.u14all = { clientId: 'u14', scopes: ['mail'], expiresAt: nowS() + day };
  p0.store.save();
  const p1 = new OwnerOAuthProvider();
  const d = p1.store.data;
  check('starý token s id: pri štarte prevedený na adresy, neznáme id vynechané', JSON.stringify(d.access.u14a.accounts) === '["druhy@test.local"]', JSON.stringify(d.access.u14a));
  check('  aj refresh token, adresy ostanú', JSON.stringify(d.refresh.u14r.accounts) === '["ivan@test.local","druhy@test.local"]', JSON.stringify(d.refresh.u14r));
  check('  token bez výberu ostane bez výberu (prístup ku všetkým)', d.access.u14all.accounts === undefined);
  for (const k of ['u14a', 'u14all']) delete d.access[k];
  delete d.refresh.u14r;
  p1.store.save();
  check('neznáma adresa nič nesprístupní', accounts.subset(['cudzi@test.local']).all().length === 0);
});

await section('[U15] popisy nástrojov: pri veľa schránkach zoznam len v list_accounts', async () => {
  const { buildServer } = await import('../src/tools.js');
  const { Client } = await import('@modelcontextprotocol/sdk/client/index.js');
  const { InMemoryTransport } = await import('@modelcontextprotocol/sdk/inMemory.js');
  async function describe(accs) {
    const [ct, st] = InMemoryTransport.createLinkedPair();
    await buildServer(accs).connect(st);
    const c = new Client({ name: 'test', version: '1' });
    await c.connect(ct);
    const tools = (await c.listTools()).tools;
    const instructions = c.getInstructions() || '';
    await c.close();
    return { descs: tools.map(t => t.inputSchema?.properties?.account?.description).filter(Boolean), instructions };
  }
  const two = await describe(accounts);
  check('dve schránky: zoznam ostáva v popise parametra aj v inštrukciách',
    two.descs.length > 5 && two.descs.every(d => d.includes('druhy')) && two.instructions.includes('druhy (druhy@test.local)'));

  const team = n => new Accounts([config.accounts[0], ...Array.from({ length: n - 1 }, (_, i) => ({ ...config.accounts[1], id: 'kolega' + i, email: `kolega${i}@firma.sk` }))]);
  const size = d => d.descs.join('').length + d.instructions.length;
  const many = await describe(team(56));
  const six = await describe(team(6));
  check('56 schránok: parameter account bez zoznamu, odkáže na list_accounts',
    many.descs.length > 5 && many.descs.every(d => !d.includes('kolega') && d.includes('list_accounts') && d.includes('Predvolený: ivan')), many.descs[0]);
  check('  inštrukcie uvedú počet a predvolenú schránku, nie zoznam', many.instructions.includes('E-mailových účtov je 56')
    && many.instructions.includes('ivan (ivan@test.local)') && !many.instructions.includes('kolega'));
  check('  dĺžka popisov nerastie s počtom schránok (6 aj 56 rovnako)', Math.abs(size(many) - size(six)) <= 2, `${size(six)} / ${size(many)}`);
});

await section('[U16] server: schránka len na čítanie (access: read) cez MCP nástroje', async () => {
  const { buildServer } = await import('../src/tools.js');
  const { Client } = await import('@modelcontextprotocol/sdk/client/index.js');
  const { InMemoryTransport } = await import('@modelcontextprotocol/sdk/inMemory.js');
  // druhá schránka ešte raz, len na čítanie (rovnaké prihlásenie do GreenMail)
  const withReader = serverAccounts([...config.accounts, { ...config.accounts[1], id: 'citac', email: 'citac@test.local', access: 'read', canSend: false }]);
  const [ct, st] = InMemoryTransport.createLinkedPair();
  await buildServer(withReader).connect(st);
  const c = new Client({ name: 'test', version: '1' });
  await c.connect(ct);
  const call = async (name, args) => {
    const r = await c.callTool({ name, arguments: args });
    return { isError: !!r.isError, data: JSON.parse(r.content[0].text) };
  };
  const list = (await call('list_accounts', {})).data.accounts;
  const reader = list.find(a => a.id === 'citac');
  check('list_accounts: access read, can_send false; ostatné full', reader?.access === 'read' && reader.can_send === false
    && list.filter(a => a.id !== 'citac').every(a => a.access === 'full'), JSON.stringify(list));
  const m = await withReader.get('druhy').withClient(cl => cl.append('INBOX', 'From: a@test.local\r\nSubject: u16\r\n\r\nx', []));
  const read = await call('list_emails', { account: 'citac', limit: 5 });
  check('čítanie funguje', !read.isError && read.data.emails.some(e => e.id === m.uid), JSON.stringify(read.data).slice(0, 300));
  for (const [tool, args] of [
    ['archive_emails', { ids: [m.uid] }], ['trash_emails', { ids: [m.uid] }], ['move_emails', { ids: [m.uid], destination: 'Archive' }],
    ['mark_emails', { ids: [m.uid], read: true }], ['save_draft', { body: 'x', to: ['a@test.local'] }],
    ['send_email', { body: 'x', to: ['a@test.local'], subject: 's' }], ['forward_email', { id: m.uid, to: ['a@test.local'] }],
    ['send_draft', { id: 1 }],
  ]) {
    const r = await call(tool, { account: 'citac', ...args });
    check(`${tool} -> read_only`, r.isError && r.data.error === 'read_only', JSON.stringify(r.data));
  }
  const still = await withReader.get('druhy').withMailbox('INBOX', {}, async cl => (await cl.search({ uid: String(m.uid) }, { uid: true })) || []);
  check('mail ostal v INBOX', still.length === 1);
  await c.close();
  await withReader.closeAll();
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

await section('[U12] OAuth: nepoužívané registrácie klientov sa mažú, používané nikdy', async () => {
  const sha = s => crypto.createHash('sha256').update(s).digest('hex');
  const nowS = () => Math.floor(Date.now() / 1000);
  const day = 86400;
  const p = new OwnerOAuthProvider();
  const reg = async (name, issuedAgo) => {
    const c = await p.clientsStore.registerClient({ client_name: name, redirect_uris: ['http://localhost/cb'] });
    p.store.data.clients[c.client_id].client_id_issued_at = nowS() - issuedAgo;
    return c.client_id;
  };
  const stale = await reg('stary-nepouzity', 40 * day);
  const fresh = await reg('novy-nepouzity', 2 * day);
  const withRefresh = await reg('stary-s-tokenom', 40 * day);
  const recentlyUsed = await reg('stary-nedavno-pouzity', 40 * day);
  p.store.data.refresh.x1 = { clientId: withRefresh, expiresAt: nowS() + 100 * day };
  p.store.data.clients[recentlyUsed].last_used_at = nowS() - 3 * day;
  const removed = p.store.prune();
  const has = id => !!p.store.data.clients[id];
  check('zmaže sa len registrácia bez tokenu nečinná viac ako 30 dní', removed === 1 && !has(stale) && has(fresh) && has(withRefresh) && has(recentlyUsed),
    JSON.stringify({ removed, stale: has(stale), fresh: has(fresh), withRefresh: has(withRefresh), recentlyUsed: has(recentlyUsed) }));

  // obnova prihlásenia po dlhej nečinnosti: starý refresh token sa zmaže ešte pred vydaním nových,
  // klient pritom nesmie vyzerať ako nepoužívaný
  const sleeper = await reg('obnova-po-40-dnoch', 60 * day);
  p.store.data.clients[sleeper].last_used_at = nowS() - 40 * day;
  p.store.data.refresh[sha('rt-sleeper')] = { clientId: sleeper, scopes: ['mail'], expiresAt: nowS() + 100 * day };
  p.store.save();
  const t = await p.exchangeRefreshToken({ client_id: sleeper }, 'rt-sleeper');
  check('obnova po dlhej nečinnosti klienta nezmaže', !!t.access_token && has(sleeper));

  // pri štarte servera sa nepoužívané registrácie zmažú aj zo súboru
  const stale2 = await reg('stary-pri-starte', 45 * day);
  p.store.save();
  const p2 = new OwnerOAuthProvider();
  check('pri štarte sa zmaže zo súboru', !p2.store.data.clients[stale2] && !!p2.store.data.clients[sleeper]);

  // strop počtu registrácií: ustúpi len registrácia bez tokenu, pripojenie s tokenom nikdy
  const saved = p2.store.data.clients;
  const fake = {};
  for (let i = 0; i < 199; i++) {
    fake['f' + i] = { client_id: 'f' + i, client_id_issued_at: nowS() - 10 * day };
    p2.store.data.refresh['rf' + i] = { clientId: 'f' + i, expiresAt: nowS() + day };
  }
  fake.lonely = { client_id: 'lonely', client_id_issued_at: nowS() };
  p2.store.data.clients = fake;
  p2.store.save();
  const added = await p2.clientsStore.registerClient({ client_name: 'novy-pri-strope', redirect_uris: ['http://localhost/cb'] });
  const c2 = p2.store.data.clients;
  check('pri strope ustúpi registrácia bez tokenu', Object.keys(c2).length === 200 && !c2.lonely && !!c2[added.client_id] && !!c2.f0);
  p2.store.data.refresh.rnew = { clientId: added.client_id, expiresAt: nowS() + day };
  let err = null;
  try { await p2.clientsStore.registerClient({ client_name: 'navyse', redirect_uris: ['http://localhost/cb'] }); } catch (e) { err = e; }
  check('ak majú všetky token, nová registrácia sa odmietne', !!err && Object.keys(p2.store.data.clients).length === 200 && !!p2.store.data.clients.f0, String(err));
  // upratanie, aby ďalšie testy nemali 200 klientov
  p2.store.data.clients = saved;
  for (const k of Object.keys(p2.store.data.refresh)) if (/^r(f\d+|new)$/.test(k)) delete p2.store.data.refresh[k];
  p2.store.save();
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
