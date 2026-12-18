// Heslá k schránkam zadané cez stránku /setup. Ukladajú sa len na serveri (DATA_DIR/secrets.json, práva 600).

import fs from 'node:fs';
import path from 'node:path';
import { config } from './config.js';

const file = path.join(config.dataDir, 'secrets.json');
let data = { accounts: {} };

try {
  fs.mkdirSync(config.dataDir, { recursive: true });
  if (fs.existsSync(file)) data = { accounts: {}, ...JSON.parse(fs.readFileSync(file, 'utf8')) };
} catch (err) {
  console.error('[secrets] nepodarilo sa načítať', file, err.message);
}

// Heslo patrí schránke s danou adresou. Id účtu sa môže zmeniť (odvodené z adresy, config.js), preto
// záznam uložený pre inú adresu sa nepoužije a heslo sa nájde aj podľa adresy pod starým id.
// Záznamy bez adresy (uložené pred jej zavedením) platia pre svoje id.
export function getPassword(accountId, kind = 'imap', email = '') {
  const own = data.accounts[accountId];
  if (own && (!own.email || !email || own.email === email)) return own[kind] || '';
  if (!email) return '';
  const other = Object.values(data.accounts).filter(e => e?.email === email)
    .sort((a, b) => String(b.updated_at || '').localeCompare(String(a.updated_at || '')))[0];
  return other?.[kind] || '';
}

export function setPasswords(accountId, { imap, smtp }, email = '') {
  const prev = data.accounts[accountId];
  const keep = prev && (!prev.email || !email || prev.email === email) ? prev : {};
  // tá istá schránka pod starým id: zmazať, aby neostali dve rôzne heslá
  if (email) for (const [k, e] of Object.entries(data.accounts)) if (k !== accountId && e?.email === email) delete data.accounts[k];
  data.accounts[accountId] = { ...keep, ...(email ? { email } : {}), ...(imap ? { imap } : {}), ...(smtp ? { smtp } : {}), updated_at: new Date().toISOString() };
  const tmp = file + '.tmp';
  fs.writeFileSync(tmp, JSON.stringify(data, null, 1), { mode: 0o600 });
  fs.renameSync(tmp, file);
}
