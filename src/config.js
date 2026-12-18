// Konfigurácia: server z premenných prostredia (.env), účty zo súboru accounts.json.

import fs from 'node:fs';
import { normalizeAccounts, assignAccountIds } from './account-config.js';

export { assignAccountIds };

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
  let accounts;
  try { accounts = normalizeAccounts(list); } catch (err) { fail(err.message); }
  // bez hesla v konfigurácii sa dá zadať len cez /setup
  accounts.forEach((a, i) => {
    if (!a.imap.pass && !process.env.SETUP_TOKEN) fail(`accounts.json[${i}]: chýba imap.password alebo imap.password_env (alebo nastav SETUP_TOKEN a zadaj heslo cez /setup)`);
  });
  return accounts;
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
