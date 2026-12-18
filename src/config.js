// Konfigurácia: server z premenných prostredia (.env), účty zo súboru accounts.json.

import fs from 'node:fs';

function fail(msg) {
  console.error('[config] ' + msg);
  process.exit(1);
}

function req(name) {
  const v = process.env[name];
  if (!v || !String(v).trim()) fail(`Chýba povinná premenná ${name}`);
  return String(v).trim();
}

function opt(name, def) {
  const v = process.env[name];
  return v === undefined || v === '' ? def : String(v).trim();
}

// Číselná premenná prostredia. Preklep (napr. "40/h") by dal NaN a s NaN každé porovnanie vráti false,
// takže by sa potichu vyplo obmedzenie odosielania alebo expirácia tokenov. Preto radšej server nespustíme.
function num(name, def, { min = 1, max = Number.MAX_SAFE_INTEGER, int = false } = {}) {
  const raw = opt(name, String(def));
  const n = Number(raw);
  if (!Number.isFinite(n) || n < min || n > max || (int && !Number.isInteger(n))) {
    fail(`${name}="${raw}" nie je platné číslo (${int ? 'celé číslo ' : ''}od ${min}${max < Number.MAX_SAFE_INTEGER ? ` do ${max}` : ''})`);
  }
  return n;
}

function port(v, def, where) {
  const n = Number(v === undefined || v === null || v === '' ? def : v);
  if (!Number.isInteger(n) || n < 1 || n > 65535) fail(`${where}: neplatný port "${v}"`);
  return n;
}

function asBool(v, def) {
  if (v === undefined || v === null || v === '') return def;
  if (typeof v === 'boolean') return v;
  return ['1', 'true', 'yes', 'ano', 'áno', 'on'].includes(String(v).toLowerCase());
}

function secret(obj, key, where) {
  // heslo priamo ("password") alebo odkaz na premennú prostredia ("password_env")
  if (obj?.[key]) return String(obj[key]);
  const envName = obj?.[key + '_env'];
  if (envName) {
    const v = process.env[envName];
    if (!v) fail(`${where}: premenná prostredia ${envName} nie je nastavená`);
    return v;
  }
  return '';
}

function normalizeAccount(raw, index) {
  const where = `accounts.json[${index}]`;
  if (!raw || typeof raw !== 'object') fail(`${where}: neplatný záznam`);
  const email = String(raw.email || raw.imap?.user || '').trim().toLowerCase();
  if (!email) fail(`${where}: chýba email`);
  const id = String(raw.id || '').trim().toLowerCase(); // prázdne = odvodí sa z adresy (assignAccountIds)

  const imap = raw.imap || {};
  if (!imap.host) fail(`${where}: chýba imap.host`);
  const imapUser = String(imap.user || email);
  const imapPass = secret(imap, 'password', where + '.imap');
  if (!imapPass && !process.env.SETUP_TOKEN) fail(`${where}: chýba imap.password alebo imap.password_env (alebo nastav SETUP_TOKEN a zadaj heslo cez /setup)`);

  let smtp = null;
  if (raw.smtp && raw.smtp.host) {
    const smtpPort = port(raw.smtp.port, 465, where + '.smtp.port');
    smtp = {
      host: String(raw.smtp.host),
      port: smtpPort,
      secure: asBool(raw.smtp.secure, smtpPort === 465),
      user: String(raw.smtp.user || imapUser),
      pass: secret(raw.smtp, 'password', where + '.smtp'), // prázdne = rovnaké ako IMAP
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
    canSend: !!smtp && asBool(raw.send_enabled, true),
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

function loadAccounts() {
  const file = opt('ACCOUNTS_FILE', '/config/accounts.json');
  let list = null;
  if (process.env.ACCOUNTS_JSON) {
    try {
      const parsed = JSON.parse(process.env.ACCOUNTS_JSON);
      list = Array.isArray(parsed) ? parsed : parsed.accounts;
    } catch (err) {
      fail(`ACCOUNTS_JSON nie je platný JSON: ${err.message}`);
    }
  } else if (fs.existsSync(file)) {
    try {
      const parsed = JSON.parse(fs.readFileSync(file, 'utf8'));
      list = Array.isArray(parsed) ? parsed : parsed.accounts;
    } catch (err) {
      fail(`Súbor ${file} nie je platný JSON: ${err.message}`);
    }
  } else if (process.env.IMAP_HOST) {
    // jednoduchý režim: jeden účet z premenných prostredia
    list = [{
      id: opt('ACCOUNT_ID', ''),
      email: opt('ACCOUNT_EMAIL', process.env.IMAP_USER),
      name: opt('ACCOUNT_NAME', ''),
      // bez IMAP_PASSWORD sa heslo zadá cez /setup (ak je nastavený SETUP_TOKEN)
      imap: { host: process.env.IMAP_HOST, port: opt('IMAP_PORT', 993), user: process.env.IMAP_USER, password_env: process.env.IMAP_PASSWORD ? 'IMAP_PASSWORD' : undefined },
      smtp: process.env.SMTP_HOST ? { host: process.env.SMTP_HOST, port: opt('SMTP_PORT', 465), user: opt('SMTP_USER', ''), password_env: process.env.SMTP_PASSWORD ? 'SMTP_PASSWORD' : undefined } : null,
    }];
  }
  if (!Array.isArray(list) || !list.length) fail(`Nenašiel som žiadny účet. Vytvor ${file} (vzor: accounts.example.json).`);
  const accounts = list.map(normalizeAccount);
  let ids;
  try { ids = assignAccountIds(accounts); } catch (err) { fail(err.message); }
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
    if (!ID_RE.test(a.id)) throw new Error(`accounts.json[${i}]: id "${a.id}" smie obsahovať len a-z, 0-9, - a _ (najviac 64 znakov)`);
    if (taken.has(a.id)) throw new Error(`Duplicitné id účtu: ${a.id}`);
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

const publicUrl = req('PUBLIC_URL').replace(/\/+$/, '');
const loginPassword = req('LOGIN_PASSWORD');
if (loginPassword.length < 12) fail('LOGIN_PASSWORD musí mať aspoň 12 znakov');

const accounts = loadAccounts();
// predvolený účet: id alebo adresa (id môže byť odvodené z adresy)
const defaultRaw = opt('DEFAULT_ACCOUNT', accounts[0].id).toLowerCase();
const defaultAccount = accounts.find(a => a.id === defaultRaw || a.email === defaultRaw)?.id;
if (!defaultAccount) fail(`DEFAULT_ACCOUNT "${defaultRaw}" nie je v zozname účtov`);

export const config = {
  port: num('PORT', 3000, { max: 65535, int: true }),
  publicUrl,
  mcpUrl: publicUrl + '/mcp',
  serverName: opt('SERVER_NAME', 'FBC Mail'),
  loginPassword,
  dataDir: opt('DATA_DIR', '/data'),
  allowedRedirectHosts: opt('ALLOWED_REDIRECT_HOSTS', 'claude.ai,claude.com,chatgpt.com,localhost,127.0.0.1')
    .split(',').map(s => s.trim().toLowerCase()).filter(Boolean),
  accessTokenTtl: Math.round(num('ACCESS_TOKEN_TTL_HOURS', 24, { max: 24 * 365 }) * 3600),
  refreshTokenTtl: Math.round(num('REFRESH_TOKEN_TTL_DAYS', 180, { max: 3650 }) * 86400),
  sendLimitPerHour: num('SEND_LIMIT_PER_HOUR', 40, { min: 0, max: 10000, int: true }), // 0 = odosielanie vypnuté
  maxAttachmentBytes: Math.round(num('MAX_ATTACHMENT_MB', 20, { max: 100 }) * 1024 * 1024),
  trustProxyHops: num('TRUST_PROXY_HOPS', 1, { min: 0, max: 10, int: true }),
  accounts,
  defaultAccount,
  logLevel: opt('LOG_LEVEL', 'info'),
  setupToken: opt('SETUP_TOKEN', ''),
};
