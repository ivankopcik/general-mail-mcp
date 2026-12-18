// Konfigurácia: neplatné hodnoty musia zastaviť štart, platné musia naštartovať server.

import { spawn } from 'node:child_process';
import path from 'node:path';
import os from 'node:os';
import { REPO, LOGIN_PASSWORD, GM, check, section, finish } from './lib.mjs';

const dataDir = path.join(process.env.TEST_TMP || os.tmpdir(), 'config');

// Spustí server s presne týmto prostredím. 'started' = beží aj po 3 s, inak exit kód a posledný riadok výstupu.
function startServer(env) {
  return new Promise(resolve => {
    const proc = spawn(process.execPath, ['src/server.js'], {
      cwd: REPO, env: { PATH: process.env.PATH, HOME: process.env.HOME, DATA_DIR: dataDir, ...env }, stdio: ['ignore', 'pipe', 'pipe'],
    });
    let output = '';
    proc.stdout.on('data', d => { output += d; });
    proc.stderr.on('data', d => { output += d; });
    const timer = setTimeout(() => { proc.kill(); resolve({ started: true, output }); }, 3000);
    proc.on('exit', code => { clearTimeout(timer); if (code !== null) resolve({ started: false, code, output }); });
  });
}

const single = { PUBLIC_URL: 'http://localhost:3998', PORT: '3998', LOGIN_PASSWORD, ACCOUNTS_FILE: '/nonexistent',
  IMAP_HOST: GM.host, IMAP_PORT: String(GM.imapPort), IMAP_USER: GM.user };

const starts = async (name, env) => {
  const r = await startServer(env);
  check(name, r.started, `exit ${r.code}: ${r.output.trim().split('\n').pop()}`);
};
const fails = async (name, env, pattern) => {
  const r = await startServer(env);
  check(name, !r.started && r.code === 1 && pattern.test(r.output), r.started ? 'server naštartoval' : r.output.trim());
};

await section('[C1] jeden účet cez premenné prostredia', async () => {
  await starts('IMAP_HOST + SETUP_TOKEN bez IMAP_PASSWORD naštartuje (heslo sa zadá cez /setup)', { ...single, SETUP_TOKEN: 'abc' });
  await fails('bez hesla aj bez SETUP_TOKEN nenaštartuje', single, /chýba imap\.password/);
  await starts('s IMAP_PASSWORD naštartuje', { ...single, IMAP_PASSWORD: 'x' });
});

await section('[C2] číselné premenné: preklep nesmie potichu vypnúť limity', async () => {
  const base = { ...single, SETUP_TOKEN: 'abc' };
  await fails('SEND_LIMIT_PER_HOUR=40/h', { ...base, SEND_LIMIT_PER_HOUR: '40/h' }, /SEND_LIMIT_PER_HOUR/);
  await fails('ACCESS_TOKEN_TTL_HOURS=24h', { ...base, ACCESS_TOKEN_TTL_HOURS: '24h' }, /ACCESS_TOKEN_TTL_HOURS/);
  await fails('REFRESH_TOKEN_TTL_DAYS=0', { ...base, REFRESH_TOKEN_TTL_DAYS: '0' }, /REFRESH_TOKEN_TTL_DAYS/);
  await fails('MAX_ATTACHMENT_MB=abc', { ...base, MAX_ATTACHMENT_MB: 'abc' }, /MAX_ATTACHMENT_MB/);
  await fails('TRUST_PROXY_HOPS=-1', { ...base, TRUST_PROXY_HOPS: '-1' }, /TRUST_PROXY_HOPS/);
  await fails('IMAP_PORT=99999', { ...base, IMAP_PORT: '99999' }, /neplatný port/);
  await fails('PORT=http', { ...base, PORT: 'http' }, /PORT/);
  await starts('SEND_LIMIT_PER_HOUR=0 (odosielanie vypnuté) naštartuje', { ...base, SEND_LIMIT_PER_HOUR: '0' });
});

await section('[C3] ostatné povinné hodnoty', async () => {
  await fails('LOGIN_PASSWORD kratšie ako 12 znakov', { ...single, SETUP_TOKEN: 'abc', LOGIN_PASSWORD: 'kratke' }, /LOGIN_PASSWORD/);
  await fails('neplatný ACCOUNTS_JSON', { ...single, SETUP_TOKEN: 'abc', ACCOUNTS_JSON: '{nie json' }, /ACCOUNTS_JSON/);
});

await section('[C4] id účtov z adries', async () => {
  const base = { ...single, SETUP_TOKEN: 'abc' };
  const acc = (email, extra = {}) => ({ email, imap: { host: GM.host, port: GM.imapPort, secure: false, require_tls: false }, ...extra });
  const json = list => JSON.stringify(list);
  await starts('adresy s bodkou a s rovnakým začiatkom bez zadaného id naštartujú',
    { ...base, ACCOUNTS_JSON: json([acc('jan.novak@firma1.sk'), acc('jan.novak@firma2.sk'), acc('info@firma1.sk')]) });
  await starts('DEFAULT_ACCOUNT môže byť adresa', { ...base, ACCOUNTS_JSON: json([acc('a@x.sk'), acc('b.c@x.sk')]), DEFAULT_ACCOUNT: 'B.C@x.sk' });
  await fails('dve rovnaké zadané id nenaštartujú', { ...base, ACCOUNTS_JSON: json([acc('a@x.sk', { id: 'x' }), acc('b@x.sk', { id: 'x' })]) }, /Duplicitné id účtu: x/);
  await fails('neplatné zadané id nenaštartuje', { ...base, ACCOUNTS_JSON: json([acc('a@x.sk', { id: 'jan.novak' })]) }, /id "jan\.novak"/);
  await fails('neznámy DEFAULT_ACCOUNT nenaštartuje', { ...base, ACCOUNTS_JSON: json([acc('a@x.sk')]), DEFAULT_ACCOUNT: 'z@x.sk' }, /DEFAULT_ACCOUNT/);
});

await section('[C5] režim prístupu ku schránke (access)', async () => {
  const base = { ...single, SETUP_TOKEN: 'abc' };
  const acc = extra => JSON.stringify([{ email: 'a@x.sk', imap: { host: GM.host, port: GM.imapPort, secure: false, require_tls: false }, ...extra }]);
  await starts('access: "read" naštartuje', { ...base, ACCOUNTS_JSON: acc({ access: 'read' }) });
  await fails('neplatný access nenaštartuje', { ...base, ACCOUNTS_JSON: acc({ access: 'zapis' }) }, /access musí byť "full" alebo "read"/);
});

finish();
