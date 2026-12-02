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

export function getPassword(accountId, kind = 'imap') {
  return data.accounts[accountId]?.[kind] || '';
}

export function setPasswords(accountId, { imap, smtp }) {
  data.accounts[accountId] = { ...(data.accounts[accountId] || {}), ...(imap ? { imap } : {}), ...(smtp ? { smtp } : {}), updated_at: new Date().toISOString() };
  const tmp = file + '.tmp';
  fs.writeFileSync(tmp, JSON.stringify(data, null, 1), { mode: 0o600 });
  fs.renameSync(tmp, file);
}
