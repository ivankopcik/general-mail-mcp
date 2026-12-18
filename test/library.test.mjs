// Testy knižnice (src/lib.js) proti GreenMail: použitie bez servera, režim len na čítanie, nové maily (fetchNew),
// obmedzenie počtu spojení. run.mjs ho spúšťa bez premenných servera (PUBLIC_URL, LOGIN_PASSWORD …): knižnica ich
// nesmie potrebovať.

import { spawnSync } from 'node:child_process';
import path from 'node:path';
import { ImapFlow } from 'imapflow';
import { REPO, GM, GM2, check, section, finish } from './lib.mjs';

const lib = await import('../src/lib.js');
const { createAccounts, MailError } = lib;

const PASSWORDS = { [GM.user]: GM.pass, [GM2.user]: GM2.pass };
const raw = (email, extra = {}) => ({
  email,
  // GreenMail neponúka STARTTLS, preto v testoch výslovne require_tls: false
  imap: { host: GM.host, port: GM.imapPort, secure: false, require_tls: false, ...(extra.imap || {}) },
  smtp: { host: GM.host, port: GM.smtpPort, secure: false, require_tls: false },
  mailboxes: { archive: 'Archive', trash: 'Trash', drafts: 'Drafts', sent: 'Sent' },
  ...Object.fromEntries(Object.entries(extra).filter(([k]) => k !== 'imap')),
});
// heslo podľa prihlasovacieho mena do IMAP (účet môže mať inú adresu ako prihlásenie, napr. druhý pohľad na schránku)
const byLogin = list => {
  const users = new Map(list.map(a => [a.id || a.email, a.imap?.user || a.email]));
  return (id, kind, email) => PASSWORDS[users.get(id) || email] || '';
};
const errOf = fn => { try { fn(); return null; } catch (e) { return e; } };
const sleep = ms => new Promise(r => setTimeout(r, ms));

// samostatné spojenie testu (mimo knižnice) na prípravu a kontrolu schránok
async function imap(user, fn) {
  const c = new ImapFlow({ host: GM.host, port: GM.imapPort, secure: false, auth: { user, pass: PASSWORDS[user] }, logger: false });
  c.on('error', () => {});
  await c.connect();
  try { return await fn(c); } finally { await c.logout().catch(() => {}); }
}

const mail = ({ subject, mid, refs, inReplyTo, attachment = false, from = 'odosielatel@test.local' }) => [
  `From: ${from}`, 'To: druhy@test.local', `Subject: ${subject}`, `Message-ID: ${mid}`,
  ...(inReplyTo ? [`In-Reply-To: ${inReplyTo}`] : []),
  ...(refs ? [`References: ${refs}`] : []),
  'MIME-Version: 1.0',
  ...(attachment
    ? ['Content-Type: multipart/mixed; boundary="b1"', '', '--b1', 'Content-Type: text/plain; charset=utf-8', '', 'telo', '--b1',
      'Content-Type: text/plain; name="poznamka.txt"', 'Content-Disposition: attachment; filename="poznamka.txt"', '', 'Obsah prílohy', '--b1--', '']
    : ['Content-Type: text/plain; charset=utf-8', '', 'telo', '']),
].join('\r\n');

await section('[L1] import knižnice: bez premenných prostredia, bez servera a časovačov', async () => {
  // samostatný proces s prázdnym prostredím: config.js by bez PUBLIC_URL skončil process.exit(1),
  // a keby import spustil server alebo časovač, proces by po importe neskončil sám
  const script = `
    const seen = new Set();
    process.env = new Proxy(process.env, { get(t, k) { if (typeof k === 'string') seen.add(k); return t[k]; } });
    const m = await import(${JSON.stringify(path.join(REPO, 'src/lib.js'))});
    const ours = ['PUBLIC_URL', 'LOGIN_PASSWORD', 'ACCOUNTS_JSON', 'ACCOUNTS_FILE', 'DATA_DIR', 'SETUP_TOKEN', 'LOG_LEVEL', 'IMAP_HOST', 'PORT'];
    console.log(JSON.stringify({ exports: Object.keys(m), env: ours.filter(k => seen.has(k)) }));`;
  const r = spawnSync(process.execPath, ['--input-type=module', '-e', script], { env: { PATH: process.env.PATH }, encoding: 'utf8', timeout: 20000 });
  let out = null;
  try { out = JSON.parse(r.stdout.trim().split('\n').pop()); } catch {}
  check('import prejde a proces sám skončí (exit 0)', r.status === 0 && !!out, `status=${r.status} ${r.signal || ''} ${r.stderr.slice(0, 300)}`);
  check('nečíta premenné servera', out?.env?.length === 0, JSON.stringify(out?.env));
  const want = ['createAccounts', 'Accounts', 'Account', 'MailError', 'assignAccountIds', 'mailUrl', 'readAttachment', 'normalizeAccounts'];
  check('exportuje createAccounts, Accounts, MailError, assignAccountIds, mailUrl, readAttachment …', want.every(k => out?.exports?.includes(k)), JSON.stringify(out?.exports));
  const pkg = spawnSync(process.execPath, ['--input-type=module', '-e', `const m = await import('fbc-mail-mcp/lib'); console.log(typeof m.createAccounts)`],
    { cwd: REPO, env: { PATH: process.env.PATH }, encoding: 'utf8', timeout: 20000 });
  check('import cez názov balíka: fbc-mail-mcp/lib', pkg.stdout.trim() === 'function', pkg.stderr.slice(0, 300));
});

await section('[L2] createAccounts: chyba konfigurácie je výnimka invalid_config, nie process.exit', async () => {
  const bad = (name, fn, pattern) => {
    const e = errOf(fn);
    check(name, e instanceof MailError && e.code === 'invalid_config' && (!pattern || pattern.test(e.message)), e ? `${e.code}: ${e.message}` : 'bez chyby');
  };
  bad('prázdny zoznam', () => createAccounts([]));
  bad('chýba imap.host', () => createAccounts([{ email: 'a@x.sk', imap: {} }]), /imap\.host/);
  bad('neplatný port', () => createAccounts([raw('a@x.sk', { imap: { port: 99999 } })]), /neplatný port/);
  bad('neplatný access', () => createAccounts([raw('a@x.sk', { access: 'write' })]), /access/);
  bad('duplicitné id', () => createAccounts([raw('a@x.sk', { id: 'x' }), raw('b@x.sk', { id: 'x' })]), /Duplicitné id účtu: x/);
  bad('neznámy defaultAccount', () => createAccounts([raw('a@x.sk')], { defaultAccount: 'z@x.sk' }), /z@x\.sk/);
  bad('maxConnections 0', () => createAccounts([raw('a@x.sk')], { maxConnections: 0 }), /maxConnections/);
  bad('getPassword nie je funkcia', () => createAccounts([raw('a@x.sk')], { getPassword: 'heslo' }), /getPassword/);
  bad('idleCloseMs nad 2^31-1 (setTimeout by ho zmenil na 1 ms)', () => createAccounts([raw('a@x.sk')], { idleCloseMs: 2 ** 31 }), /idleCloseMs/);
  bad('password_env bez premennej', () => createAccounts([raw('a@x.sk', { imap: { password_env: 'HESLO_A' } })], { env: {} }), /HESLO_A/);

  const accs = createAccounts({ accounts: [raw('jan.novak@x.sk'), raw('info@x.sk', { access: 'read' }), raw('B@y.sk', { imap: { password_env: 'HESLO_B' } })] },
    { defaultAccount: 'info@x.sk', env: { HESLO_B: 'tajne' } });
  check('tvar { accounts: [...] }, id z adresy, predvolený podľa adresy', accs.all().map(a => a.id).join() === 'jan-novak,info,b' && accs.defaultId === 'info');
  check('access: predvolene full, zadané read', accs.get('jan-novak').access === 'full' && accs.get('info').access === 'read');
  check('read: can_send false aj so smtp', accs.get('info').info().can_send === false && accs.get('jan-novak').info().can_send === true, JSON.stringify(accs.get('info').info()));
  check('heslo z password_env cez options.env', accs.get('b').imapPass() === 'tajne');

  // účet zadaný priamo do new Accounts (bez normalizeAccount): neznámy access znamená len čítanie, nie plný prístup
  const [n] = lib.normalizeAccounts([raw('x@test.local')]);
  const odd = new lib.Accounts([{ ...n, access: 'READ' }]).get();
  const oddErr = await odd.markEmails({ ids: [1], read: true }).catch(x => x);
  check('access iné ako "full" (napr. "READ") pri priamom new Accounts: len čítanie', odd.access === 'read' && oddErr?.code === 'read_only', oddErr?.message);
  check('účet bez access (starší tvar): full', new lib.Accounts([{ ...n, access: undefined }]).get().access === 'full');

  const calls = [];
  const logs = [];
  const accs2 = createAccounts([raw(GM.user, { id: 'ivan' }), raw('bez-hesla@test.local')], {
    getPassword: (id, kind, email) => { calls.push([id, kind, email]); return id === 'ivan' ? GM.pass : ''; },
    log: (...a) => logs.push(a.join(' ')),
    setupHint: 'Heslo doplň v nastaveniach služby.',
  });
  await accs2.get('ivan').listMailboxes({ withCounts: false });
  check('getPassword dostane id, druh a adresu', calls.some(c => c.join() === `ivan,imap,${GM.user}`), JSON.stringify(calls));
  check('vlastný log dostane správy o spojení', logs.some(l => /\[ivan\] pripojené k 127\.0\.0\.1/.test(l)), JSON.stringify(logs));
  const e = await accs2.get('bez-hesla').listEmails().catch(x => x);
  check('bez hesla: not_configured s vlastným textom (setupHint)', e?.code === 'not_configured' && e.message.endsWith('Heslo doplň v nastaveniach služby.'), e?.message);
  await accs2.closeAll();
});

// stav schránky na porovnanie: počty, UIDNEXT, UID a príznaky každého mailu v každom priečinku
async function snapshot(user) {
  return imap(user, async c => {
    const out = {};
    for (const box of ['INBOX', 'Drafts', 'Sent', 'Trash', 'Archive']) {
      const st = await c.status(box, { messages: true, uidNext: true, uidValidity: true });
      const lock = await c.getMailboxLock(box, { readOnly: true });
      const msgs = [];
      try {
        if (c.mailbox.exists) for await (const m of c.fetch('1:*', { uid: true, flags: true })) msgs.push(`${m.uid}:${[...m.flags].sort().join(' ')}`);
      } finally { lock.release(); }
      out[box] = { messages: st.messages, uidNext: st.uidNext, uidValidity: String(st.uidValidity), msgs: msgs.sort() };
    }
    return out;
  });
}

await section('[L3] access read: nič sa nezapíše, schránka sa po čítaní nezmení', async () => {
  // druhá schránka: do INBOX mail s prílohou (neprečítaný), do Konceptov koncept
  const { inboxUid, draftUid, mid } = await imap(GM2.user, async c => {
    const midL3 = `<l3-${Date.now()}@test.local>`;
    const a = await c.append('INBOX', mail({ subject: 'L3 s prilohou', mid: midL3, attachment: true }), []);
    const d = await c.append('Drafts', mail({ subject: 'L3 koncept', mid: `<l3d-${Date.now()}@test.local>` }), ['\\Draft']);
    return { inboxUid: a.uid, draftUid: d.uid, mid: midL3 };
  });
  const list = [raw(GM2.user, { id: 'citac', access: 'read' })];
  const accs = createAccounts(list, { getPassword: byLogin(list), log: () => {} });
  const r = accs.get('citac');
  const before = await snapshot(GM2.user);

  // každé otvorenie priečinka zaznamenáme: účet len na čítanie smie len EXAMINE (readOnly)
  const cl = await r.getClient();
  const opens = [];
  const origOpen = cl.mailboxOpen.bind(cl);
  cl.mailboxOpen = (p, o) => { opens.push(!!o?.readOnly); return origOpen(p, o); };

  const writes = [
    ['moveEmails', () => r.moveEmails({ ids: [inboxUid], destination: 'Archive' })],
    ['archív', async () => r.moveEmails({ ids: [inboxUid], destination: await r.specialMailbox('archive') })],
    ['kôš', async () => r.moveEmails({ ids: [inboxUid], destination: await r.specialMailbox('trash') })],
    ['markEmails', () => r.markEmails({ ids: [inboxUid], read: true })],
    ['saveDraft', () => r.saveDraft({ to: [GM2.user], subject: 's', body: 'x' })],
    ['sendEmail', () => r.sendEmail({ to: [GM2.user], subject: 's', body: 'x' })],
    ['sendEmail (odpoveď)', () => r.sendEmail({ reply_to_id: inboxUid, body: 'x' })],
    ['forwardEmail', () => r.forwardEmail({ id: inboxUid, to: [GM2.user] })],
    ['sendDraft', () => r.sendDraft({ id: draftUid })],
    ['deliver', () => r.deliver({ to: [GM2.user], subject: 's', text: 'x' })],
    ['withMailbox na zápis', () => r.withMailbox('INBOX', { readOnly: false }, async () => 'zapisal')],
  ];
  for (const [name, fn] of writes) {
    const e = await Promise.resolve().then(fn).then(() => null, x => x);
    check(`${name} -> read_only`, e instanceof MailError && e.code === 'read_only', e ? `${e.code}: ${e.message}` : 'prešlo');
  }

  const boxes = await r.listMailboxes();
  const listed = await r.listEmails({ limit: 10 });
  const [full] = await r.getEmails({ ids: [inboxUid] });
  const byMid = await r.resolveOne({ message_id: mid });
  const att = await r.getAttachment({ id: inboxUid, index: 1 });
  const fresh = await r.fetchNew({ mailbox: 'INBOX' });
  check('čítanie funguje (priečinky, zoznam, mail, message_id, príloha, fetchNew)', boxes.length >= 5 && listed.emails.some(m => m.id === inboxUid)
    && full.subject === 'L3 s prilohou' && byMid.id === inboxUid && /Obsah prílohy/.test(att.text || '') && fresh.emails.some(m => m.id === inboxUid),
    JSON.stringify({ boxes: boxes.length, att: att.text?.slice(0, 50), fresh: fresh.emails.length }));
  check('priečinky otvorené len cez EXAMINE', opens.length > 0 && opens.every(Boolean), JSON.stringify(opens));
  await accs.closeAll();

  const after = await snapshot(GM2.user);
  check('schránka sa nezmenila (počty, UIDNEXT, UID a príznaky v INBOX, Konceptoch, Odoslaných, Koši, Archíve)',
    JSON.stringify(after) === JSON.stringify(before), `\npred: ${JSON.stringify(before)}\npo:   ${JSON.stringify(after)}`);
  check('mail ostal neprečítaný', !before.INBOX.msgs.find(x => x.startsWith(inboxUid + ':')).includes('\\Seen'));
});

await section('[L4] fetchNew: nové maily od posledného behu', async () => {
  const BOX = 'Sync';
  const t = Date.now();
  const ids = await imap(GM.user, async c => {
    await c.mailboxCreate(BOX).catch(() => {});
    const add = (m, date) => c.append(BOX, mail(m), [], date).then(r => r.uid);
    return [
      await add({ subject: 'S1 stary', mid: `<s1-${t}@test.local>` }, new Date('2020-03-01T10:00:00Z')),
      await add({ subject: 'S2 stary', mid: `<s2-${t}@test.local>` }, new Date('2020-03-02T10:00:00Z')),
      await add({ subject: 'S3', mid: `<s3-${t}@test.local>`, inReplyTo: `<s2-${t}@test.local>`,
        refs: `<s1-${t}@test.local>\r\n <s2-${t}@test.local>` }),
      await add({ subject: 'S4 s prilohou', mid: `<s4-${t}@test.local>`, attachment: true }),
      await add({ subject: 'S5', mid: `<s5-${t}@test.local>` }),
    ];
  });
  const list = [raw(GM.user, { id: 'ivan' })];
  const accs = createAccounts(list, { getPassword: byLogin(list), log: () => {} });
  const a = accs.get('ivan');

  const first = await a.fetchNew({ mailbox: BOX });
  check('bez uidValidity: uid_validity_changed a všetky maily od najstaršieho', first.uid_validity_changed === true && Number.isInteger(first.uid_validity)
    && first.emails.map(m => m.id).join() === ids.join() && first.has_more === false && first.highest_uid === ids[4], JSON.stringify({ ...first, emails: first.emails.map(m => m.id) }));
  const s3 = first.emails[2];
  check('položka: message_id, in_reply_to, references (aj zalomená hlavička), from, to, dátum, veľkosť, príznaky',
    s3.message_id === `<s3-${t}@test.local>` && s3.in_reply_to === `<s2-${t}@test.local>`
    && JSON.stringify(s3.references) === JSON.stringify([`<s1-${t}@test.local>`, `<s2-${t}@test.local>`])
    && s3.from?.email === 'odosielatel@test.local' && s3.to?.[0]?.email === 'druhy@test.local' && !!s3.date && typeof s3.size === 'number'
    && Array.isArray(s3.flags) && s3.seen === false && s3.mailbox === BOX && s3.account === 'ivan', JSON.stringify(s3));
  check('has_attachments a mail bez references má prázdne pole', first.emails[3].has_attachments === true && first.emails[4].has_attachments === false
    && JSON.stringify(first.emails[4].references) === '[]');
  check('bez Gmailu nie sú thread_id, gm_msgid ani labels', !('thread_id' in s3) && !('gm_msgid' in s3) && !('labels' in s3));

  // po dávkach (limit 2)
  const v = first.uid_validity;
  const p1 = await a.fetchNew({ mailbox: BOX, limit: 2 });
  const p2 = await a.fetchNew({ mailbox: BOX, uidValidity: v, afterUid: p1.highest_uid, limit: 2 });
  const p3 = await a.fetchNew({ mailbox: BOX, uidValidity: String(v), afterUid: String(p2.highest_uid), limit: 2 });
  check('po dávkach: 2 + 2 + 1, has_more a highest_uid ako kurzor', p1.emails.map(m => m.id).join() === ids.slice(0, 2).join() && p1.has_more && p1.highest_uid === ids[1]
    && p2.uid_validity_changed === false && p2.emails.map(m => m.id).join() === ids.slice(2, 4).join() && p2.has_more
    && p3.emails.map(m => m.id).join() === String(ids[4]) && !p3.has_more && p3.highest_uid === ids[4],
    JSON.stringify([p1, p2, p3].map(p => ({ ids: p.emails.map(m => m.id), more: p.has_more, h: p.highest_uid, ch: p.uid_validity_changed }))));

  const none = await a.fetchNew({ mailbox: BOX, uidValidity: v, afterUid: p3.highest_uid });
  check('nič nové: prázdne, kurzor sa nevráti (ani posledný mail cez "n:*")', none.emails.length === 0 && none.highest_uid === ids[4] && !none.has_more, JSON.stringify(none));

  const s6 = await imap(GM.user, c => c.append(BOX, mail({ subject: 'S6 novy', mid: `<s6-${t}@test.local>` }), []).then(r => r.uid));
  const next = await a.fetchNew({ mailbox: BOX, uidValidity: v, afterUid: none.highest_uid });
  check('nový mail príde pri ďalšom behu', next.emails.map(m => m.id).join() === String(s6) && next.highest_uid === s6, JSON.stringify(next.emails.map(m => m.id)));

  const reset = await a.fetchNew({ mailbox: BOX, uidValidity: v + 1, afterUid: s6 });
  check('iná UIDVALIDITY: uid_validity_changed a maily od začiatku', reset.uid_validity_changed === true && reset.uid_validity === v && reset.emails.length === 6);
  const recent = await a.fetchNew({ mailbox: BOX, since: '2024-01-01' });
  check('so since len doručené od toho dňa, kurzor na konci priečinka', recent.emails.map(m => m.id).join() === [...ids.slice(2), s6].join() && recent.highest_uid === s6,
    JSON.stringify(recent.emails.map(m => `${m.id} ${m.received}`)));
  const oldOnly = await a.fetchNew({ mailbox: BOX, since: '2099-01-01' });
  check('so since bez výsledkov: kurzor aj tak na konci (staré maily sa znova neprechádzajú)', oldOnly.emails.length === 0 && oldOnly.highest_uid >= s6, JSON.stringify(oldOnly));

  const flags = await imap(GM.user, async c => {
    const lock = await c.getMailboxLock(BOX, { readOnly: true });
    try { const out = []; for await (const m of c.fetch('1:*', { uid: true, flags: true })) out.push(m.flags.has('\\Seen')); return out; } finally { lock.release(); }
  });
  check('fetchNew neoznačí maily ako prečítané (účet full)', flags.length === 6 && flags.every(x => x === false), JSON.stringify(flags));

  const bad = async args => (await a.fetchNew(args).catch(e => e))?.code;
  check('neplatné argumenty a neexistujúci priečinok', await bad({ mailbox: BOX, afterUid: 'abc' }) === 'invalid_argument'
    && await bad({ mailbox: BOX, uidValidity: 'x' }) === 'invalid_argument' && await bad({ mailbox: BOX, since: 'včera' }) === 'invalid_argument'
    && await bad({ mailbox: 'Neexistuje' }) === 'mailbox_not_found');
  const big = await a.fetchNew({ mailbox: BOX, limit: 100000 });
  check('limit má strop (200), maily sa vrátia', big.emails.length === 6);

  // hlavičky na triedenie pošty (Google skupina, hromadná a automatická pošta, komu doručené)
  const plain = { list_id: null, list_unsubscribe: false, auto_submitted: null, precedence: null, delivered_to: [], x_original_to: null, x_forwarded_to: null };
  check('mail bez týchto hlavičiek: headers s prázdnymi hodnotami', JSON.stringify(big.emails[0].headers) === JSON.stringify(plain), JSON.stringify(big.emails[0].headers));
  const groupMail = [
    'From: zakaznik@test.local', 'To: reklamacie@firma.test', `Subject: skupina`, `Message-ID: <grp-${t}@test.local>`,
    'Delivered-To: clen@firma.test', 'Delivered-To: reklamacie@firma.test', 'X-Original-To: reklamacie@firma.test',
    'X-Forwarded-To: clen@firma.test', 'List-Id: "Reklamacie"\r\n <reklamacie.firma.test>', 'List-Unsubscribe: <mailto:x@firma.test>',
    'Precedence: list', 'Auto-Submitted: auto-generated', 'Content-Type: text/plain', '', 'telo', '',
  ].join('\r\n');
  const g7 = await imap(GM.user, c => c.append(BOX, groupMail, []).then(r => r.uid));
  const viaSync = (await a.fetchNew({ mailbox: BOX, uidValidity: v, afterUid: g7 - 1 })).emails[0];
  const [viaGet] = await a.getEmails({ ids: [g7], mailbox: BOX });
  const want = { list_id: '"Reklamacie" <reklamacie.firma.test>', list_unsubscribe: true, auto_submitted: 'auto-generated', precedence: 'list',
    delivered_to: ['clen@firma.test', 'reklamacie@firma.test'], x_original_to: 'reklamacie@firma.test', x_forwarded_to: 'clen@firma.test' };
  check('fetchNew: headers (List-Id aj zalomený, viac Delivered-To)', viaSync?.id === g7 && JSON.stringify(viaSync.headers) === JSON.stringify(want), JSON.stringify(viaSync?.headers));
  check('getEmails: rovnaké headers, is_bulk ostáva', JSON.stringify(viaGet.headers) === JSON.stringify(want) && viaGet.is_bulk === true, JSON.stringify(viaGet.headers));

  // Gmail (X-GM-EXT-1): GreenMail ho nemá, preto len prevod položky z odpovede imapflow
  const fake = { uid: 9, envelope: { messageId: '<g@x>', subject: 'g', from: [{ address: 'A@x.sk' }] }, flags: new Set(['\\Seen']),
    internalDate: new Date(), size: 1, headers: Buffer.from('References: <a@x>\r\n\r\n'), threadId: '1790', emailId: '1791', labels: new Set(['\\Inbox', '\\Sent', 'Reklamácie']) };
  const g = a.syncItem(fake, '[Gmail]/All Mail', true);
  check('Gmail: thread_id, gm_msgid, labels', g.thread_id === '1790' && g.gm_msgid === '1791' && g.labels.join() === '\\Inbox,\\Sent,Reklamácie'
    && JSON.stringify(g.references) === '["<a@x>"]' && g.flags.join() === '\\Seen', JSON.stringify(g));
  check('specialMailbox: sent z konfigurácie, all bez Gmailu chýba', await a.specialMailbox('sent') === 'Sent'
    && (await a.specialMailbox('all').catch(e => e.code)) === 'mailbox_not_found');
  await accs.closeAll();
});

await section('[L5] maxConnections: najviac N spojení naraz, chyba jednej schránky neblokuje ostatné', async () => {
  const list = [
    raw(GM.user, { id: 'a' }),
    raw(GM2.user, { id: 'b' }),
    raw('zly@test.local', { id: 'zly', imap: { user: GM.user } }),
    raw('mimo@test.local', { id: 'mimo', imap: { port: 1 } }), // nič tam nepočúva
  ];
  const pw = byLogin(list);
  const accs = createAccounts(list, { getPassword: (id, kind, email) => (id === 'zly' ? 'zle-heslo' : id === 'mimo' ? 'x' : pw(id, kind, email)), log: () => {}, maxConnections: 1 });
  const [a, b, zly, mimo] = ['a', 'b', 'zly', 'mimo'].map(id => accs.get(id));
  const results = await Promise.allSettled([
    a.listEmails({ limit: 1 }), b.listEmails({ limit: 1 }), zly.listEmails({ limit: 1 }), mimo.listEmails({ limit: 1 }),
    a.fetchNew({ mailbox: 'INBOX', limit: 1 }), b.listMailboxes(), a.listMailboxes({ withCounts: false }),
  ]);
  const st = results.map(r => (r.status === 'fulfilled' ? 'ok' : r.reason.code));
  check('dobré schránky prejdú, zlé heslo imap_auth, nedostupný server imap_unavailable',
    st.join() === 'ok,ok,imap_auth,imap_unavailable,ok,ok,ok', st.join());
  check('nikdy viac ako 1 spojenie naraz', accs.pool.peak === 1, `peak=${accs.pool.peak}`);
  check('po chybách sa miesta uvoľnili', accs.pool.open <= 1 && !accs.pool.hasWaiters, `open=${accs.pool.open}`);

  await a.listEmails({ limit: 1 });
  const aOpen = !!a.client;
  await b.listEmails({ limit: 1 });
  check('nečinné spojenie sa zavrie hneď, keď čaká iná schránka', aOpen && !a.client && !!b.client && accs.pool.open === 1, `a=${!!a.client} b=${!!b.client} open=${accs.pool.open}`);
  await accs.closeAll();
  await sleep(50);
  check('po closeAll žiadne spojenie', accs.pool.open === 0, `open=${accs.pool.open}`);

  const free = createAccounts(list.slice(0, 2), { getPassword: pw, log: () => {} });
  await Promise.all([free.get('a').listEmails({ limit: 1 }), free.get('b').listEmails({ limit: 1 })]);
  check('bez maxConnections sa schránky nečakajú (2 spojenia naraz)', free.pool.peak === 2, `peak=${free.pool.peak}`);
  await free.closeAll();

  const quick = createAccounts(list.slice(0, 1), { getPassword: pw, log: () => {}, idleCloseMs: 100 });
  await quick.get('a').listEmails({ limit: 1 });
  const openNow = !!quick.get('a').client;
  await sleep(500);
  check('idleCloseMs: nečinné spojenie sa zavrie po nastavenom čase', openNow && !quick.get('a').client && quick.pool.open === 0, `open=${quick.pool.open}`);
  await quick.closeAll();
});

await section('[L6] readAttachment z knižnice nevyprázdni buffer volajúceho', async () => {
  const text = 'Riadok prílohy\n'.repeat(1000); // > 4 kB: Buffer má vlastný ArrayBuffer (ten by sa presunul do vlákna)
  const buf = Buffer.from(text, 'utf8');
  const own = buf.byteOffset === 0 && buf.byteLength === buf.buffer.byteLength;
  const r = await lib.readAttachment({ content: buf, filename: 'poznamka.txt', contentType: 'text/plain' }, { max_chars: 1000 });
  check('text sa prečíta', r.format === 'text' && r.text.startsWith('Riadok prílohy'), JSON.stringify(r).slice(0, 200));
  check('buffer ostal celý', own && buf.length === Buffer.byteLength(text) && buf.toString('utf8') === text, `own=${own} len=${buf.length}`);
  const ab = new Uint8Array(Buffer.from('a,b\n1,2\n')).buffer;
  const r2 = await lib.readAttachment({ content: ab, filename: 'x.csv' });
  check('ArrayBuffer aj Uint8Array ako obsah', r2.text?.includes('1,2') && ab.byteLength === 8, JSON.stringify(r2).slice(0, 200));
  check('bez obsahu: invalid_argument', (await lib.readAttachment({ filename: 'x.txt' }).catch(e => e.code)) === 'invalid_argument');
});

await section('[L7] closeAll počas práce: čakajúci dostanú chybu closed, žiadne spojenie sa už neotvorí', async () => {
  const list = [raw(GM.user, { id: 'a' }), raw(GM2.user, { id: 'b' })];
  const accs = createAccounts(list, { getPassword: byLogin(list), log: () => {}, maxConnections: 1 });
  const [a, b] = [accs.get('a'), accs.get('b')];
  const ops = [a.listEmails({ limit: 1 }), b.listEmails({ limit: 1 }), b.fetchNew({ limit: 1 })].map(p => p.then(() => 'ok', e => e.code));
  await sleep(5); // a sa práve pripája, b čaká na miesto
  await accs.closeAll();
  const st = await Promise.all(ops);
  check('čakajúce operácie skončili chybou closed', st[1] === 'closed' && st[2] === 'closed', st.join());
  check('po closeAll nie je otvorené žiadne spojenie', !a.client && !b.client && accs.pool.open === 0 && !accs.pool.hasWaiters, `a=${!!a.client} b=${!!b.client} open=${accs.pool.open}`);
  await sleep(300);
  check('ani o chvíľu sa žiadne neotvorí', !a.client && !b.client && accs.pool.open === 0, `open=${accs.pool.open}`);
  check('ďalšie volanie: closed', (await a.listEmails().catch(e => e.code)) === 'closed');

  // closeAll počas bežiacej operácie s otvoreným spojením: operácia dobehne (LOGOUT ide v imapflow za ňou)
  // alebo skončí chybou closed, ale spojenie sa potom už znova neotvorí
  const accs2 = createAccounts(list, { getPassword: byLogin(list), log: () => {} });
  const a2 = accs2.get('a');
  await a2.listEmails({ limit: 1 });
  const running = a2.withMailbox('INBOX', {}, async c => { await sleep(100); return c.search({ all: true }, { uid: true }); }).then(() => 'ok', e => e.code || 'chyba');
  await sleep(20);
  await accs2.closeAll();
  const res = await running;
  await sleep(200);
  check('bežiaca operácia dobehne alebo skončí chybou closed, spojenie sa znova neotvorí', ['ok', 'closed'].includes(res) && !a2.client && accs2.pool.open === 0,
    `výsledok=${res} open=${accs2.pool.open}`);
  check('  a ďalšia operácia už nie', (await a2.fetchNew().catch(e => e.code)) === 'closed' && !a2.client);
});

finish();
