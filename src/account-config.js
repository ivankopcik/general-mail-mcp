// Účty v tvare ACCOUNTS_JSON: kontrola a doplnenie predvolených hodnôt, odvodenie id z adresy.
// Bez vedľajších účinkov: chyba je výnimka (MailError s kódom invalid_config), nikdy nie process.exit.
// Používa ju server (config.js) aj knižnica (lib.js).

import { MailError } from './errors.js';

const invalid = msg => new MailError(msg, 'invalid_config');

const ACCESS = ['full', 'read'];

function port(v, def, where) {
  const n = Number(v === undefined || v === null || v === '' ? def : v);
  if (!Number.isInteger(n) || n < 1 || n > 65535) throw invalid(`${where}: neplatný port "${v}"`);
  return n;
}

export function asBool(v, def) {
  if (v === undefined || v === null || v === '') return def;
  if (typeof v === 'boolean') return v;
  return ['1', 'true', 'yes', 'ano', 'áno', 'on'].includes(String(v).toLowerCase());
}

// heslo priamo ("password") alebo odkaz na premennú prostredia ("password_env")
function secret(obj, key, where, env) {
  if (obj?.[key]) return String(obj[key]);
  const envName = obj?.[key + '_env'];
  if (envName) {
    const v = env?.[envName];
    if (!v) throw invalid(`${where}: premenná prostredia ${envName} nie je nastavená`);
    return v;
  }
  return '';
}

// env: odkiaľ sa berú heslá zadané cez password_env (číta sa až pri volaní, nie pri importe)
export function normalizeAccount(raw, index, { env = process.env } = {}) {
  const where = `accounts.json[${index}]`;
  if (!raw || typeof raw !== 'object') throw invalid(`${where}: neplatný záznam`);
  const email = String(raw.email || raw.imap?.user || '').trim().toLowerCase();
  if (!email) throw invalid(`${where}: chýba email`);
  const id = String(raw.id || '').trim().toLowerCase(); // prázdne = odvodí sa z adresy (assignAccountIds)

  // full = čítanie aj zmeny (presun, koncepty, odosielanie); read = len čítanie, do schránky sa nič nezapíše
  const access = String(raw.access ?? 'full').trim().toLowerCase();
  if (!ACCESS.includes(access)) throw invalid(`${where}: access musí byť "full" alebo "read", nie "${raw.access}"`);

  const imap = raw.imap || {};
  if (!imap.host) throw invalid(`${where}: chýba imap.host`);
  const imapUser = String(imap.user || email);
  const imapPass = secret(imap, 'password', where + '.imap', env);

  let smtp = null;
  if (raw.smtp && raw.smtp.host) {
    const smtpPort = port(raw.smtp.port, 465, where + '.smtp.port');
    smtp = {
      host: String(raw.smtp.host),
      port: smtpPort,
      secure: asBool(raw.smtp.secure, smtpPort === 465),
      user: String(raw.smtp.user || imapUser),
      pass: secret(raw.smtp, 'password', where + '.smtp', env), // prázdne = rovnaké ako IMAP
      rejectUnauthorized: asBool(raw.smtp.tls_verify, true),
      // bez šifrovania od začiatku (napr. port 587) je STARTTLS povinné, inak by heslo mohlo ísť nešifrovane
      requireTls: asBool(raw.smtp.require_tls, true),
    };
  }

  const imapPort = port(imap.port, 993, where + '.imap.port');
  return {
    id,
    email,
    name: String(raw.name || ''),
    access,
    imap: {
      host: String(imap.host),
      port: imapPort,
      secure: asBool(imap.secure, imapPort === 993),
      user: imapUser,
      pass: imapPass,
      rejectUnauthorized: asBool(imap.tls_verify, true),
      requireTls: asBool(imap.require_tls, true), // ako pri SMTP: pri porte 143 je STARTTLS povinné
    },
    smtp,
    canSend: access === 'full' && !!smtp && asBool(raw.send_enabled, true),
    saveSent: asBool(raw.save_sent, true), // Gmail ukladá odoslané sám -> nastav false
    signature: raw.signature ? String(raw.signature) : '',
    mailboxes: {
      archive: raw.mailboxes?.archive || '',
      trash: raw.mailboxes?.trash || '',
      drafts: raw.mailboxes?.drafts || '',
      sent: raw.mailboxes?.sent || '',
    },
  };
}

// Celý zoznam účtov: kontrola každého a id (zadané alebo odvodené z adresy).
export function normalizeAccounts(list, opts = {}) {
  if (!Array.isArray(list) || !list.length) throw invalid('Zoznam účtov je prázdny.');
  const accounts = list.map((raw, i) => normalizeAccount(raw, i, opts));
  const ids = assignAccountIds(accounts);
  accounts.forEach((a, i) => { a.id = ids[i]; });
  return accounts;
}

const ID_RE = /^[a-z0-9][a-z0-9_-]{0,63}$/;

// Text -> id: malé písmená bez diakritiky, iné znaky ako a-z, 0-9, _ a - nahradí pomlčka (jan.novak -> jan-novak).
const slug = s => String(s).normalize('NFD').replace(/\p{M}+/gu, '').toLowerCase()
  .replace(/[^a-z0-9_-]+/g, '-').replace(/-{2,}/g, '-').replace(/^[^a-z0-9]+/, '')
  .slice(0, 64).replace(/-+$/, '');

// Id účtov. Zadané id (v konfigurácii) musí byť platné a jedinečné. Inak sa odvodí z adresy: časť pred @
// (jan.novak@firma.sk -> jan-novak); ak je obsadená, pridá sa doména (info@firma2.sk -> info-firma2-sk),
// prípadne číslo. Odvodzuje sa v poradí zoznamu, takže schránka pridaná na koniec nezmení id tých, ktoré
// v zozname už sú. Keby sa id predsa zmenilo (preusporiadanie, odobratá schránka), heslo z /setup aj prístup
// pripojení sa viažu na adresu schránky (secrets.js, oauth.js), nie na id, takže neprejdú na inú schránku.
export function assignAccountIds(list) {
  const taken = new Set();
  list.forEach((a, i) => {
    if (!a.id) return;
    if (!ID_RE.test(a.id)) throw invalid(`accounts.json[${i}]: id "${a.id}" smie obsahovať len a-z, 0-9, - a _ (najviac 64 znakov)`);
    if (taken.has(a.id)) throw invalid(`Duplicitné id účtu: ${a.id}`);
    taken.add(a.id);
  });
  return list.map(a => {
    if (a.id) return a.id;
    const at = a.email.lastIndexOf('@');
    const local = at > 0 ? a.email.slice(0, at) : a.email;
    let id = slug(local) || 'ucet';
    if (taken.has(id) && at > 0) id = slug(`${local}-${a.email.slice(at + 1)}`) || id;
    const base = id.slice(0, 60).replace(/-+$/, '');
    for (let n = 2; taken.has(id); n++) id = `${base}-${n}`;
    taken.add(id);
    return id;
  });
}
