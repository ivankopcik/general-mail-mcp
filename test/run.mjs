// Spustí všetky testy: npm test
// Potrebuje Docker. Spustí GreenMail (testovací IMAP/SMTP server) na 127.0.0.1:3143 a :3025,
// nikdy sa nepripája k ostrej schránke. Po skončení kontajner zmaže (KEEP_GREENMAIL=1 ho nechá bežať).

import { spawn, spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { ImapFlow } from 'imapflow';
import { REPO, GM, GM2, OLD_MAILBOX_PASSWORD, LOGIN_PASSWORD, SETUP_TOKEN, serverEnv } from './lib.mjs';

const CONTAINER = 'fbc-mail-mcp-test-greenmail';
const IMAGE = 'greenmail/standalone:2.1.3';
const TEST_DIR = path.join(REPO, 'test');
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'fbc-mail-test-'));
const results = [];

const sleep = ms => new Promise(r => setTimeout(r, ms));
const docker = args => spawnSync('docker', args, { encoding: 'utf8' });

async function startGreenMail() {
  if (docker(['version']).status !== 0) throw new Error('Docker nebeží. Testy potrebujú GreenMail v Dockeri.');
  docker(['rm', '-f', CONTAINER]);
  const opts = [
    '-Dgreenmail.setup.test.smtp', '-Dgreenmail.setup.test.imap', '-Dgreenmail.hostname=0.0.0.0',
    `-Dgreenmail.users=ivan:${GM.pass}@test.local,druhy:${GM2.pass}@test.local`, '-Dgreenmail.users.login=email', '-Dgreenmail.verbose=false',
  ].join(' ');
  const r = docker(['run', '-d', '--name', CONTAINER,
    '-p', `127.0.0.1:${GM.imapPort}:3143`, '-p', `127.0.0.1:${GM.smtpPort}:3025`,
    '-e', `GREENMAIL_OPTS=${opts}`, IMAGE]);
  if (r.status !== 0) throw new Error('GreenMail sa nespustil: ' + r.stderr);

  // počkaj na IMAP a vytvor priečinky, ktoré má bežná schránka (GreenMail má len INBOX)
  for (let i = 0; ; i++) {
    try {
      for (const u of [GM, GM2]) {
        const c = new ImapFlow({ host: GM.host, port: GM.imapPort, secure: false, auth: { user: u.user, pass: u.pass }, logger: false });
        c.on('error', () => {});
        try {
          await c.connect();
          for (const m of ['Drafts', 'Sent', 'Trash', 'Archive']) await c.mailboxCreate(m);
          await c.logout();
        } catch (err) { try { c.close(); } catch {} throw err; }
      }
      return;
    } catch (err) {
      if (i >= 120) throw new Error('GreenMail neodpovedá: ' + err.message);
      await sleep(500);
    }
  }
}

function runNode(file, env) {
  const r = spawnSync(process.execPath, [path.join(TEST_DIR, file)], { cwd: REPO, env, stdio: 'inherit' });
  return r.status === 0;
}

async function withServer({ name, port, seedSecrets, extraEnv = {}, logChecks }, fn) {
  const dataDir = path.join(tmp, name);
  fs.mkdirSync(dataDir, { recursive: true });
  if (seedSecrets) fs.writeFileSync(path.join(dataDir, 'secrets.json'), JSON.stringify(seedSecrets), { mode: 0o600 });
  const env = serverEnv({ port, dataDir, extra: extraEnv });
  const logFile = path.join(tmp, name + '.log');
  const out = fs.openSync(logFile, 'w');
  const proc = spawn(process.execPath, ['src/server.js'], { cwd: REPO, env, stdio: ['ignore', out, out] });
  const base = `http://localhost:${port}`;
  try {
    for (let i = 0; ; i++) {
      try { if ((await fetch(base + '/healthz')).ok) break; } catch {}
      if (proc.exitCode !== null || i >= 60) throw new Error(`server ${name} nenaštartoval:\n` + fs.readFileSync(logFile, 'utf8'));
      await sleep(250);
    }
    return fn({ ...env, BASE: base });
  } finally {
    proc.kill();
    await new Promise(r => (proc.exitCode !== null ? r() : proc.once('exit', r)));
    const log = fs.readFileSync(logFile, 'utf8');
    if (/\[tool\]|\[mcp\]|\[login\] Error|TypeError|ReferenceError/.test(log)) {
      console.log(`\n--- log servera ${name} obsahuje chyby:\n${log}`);
      results.push([`${name}: log servera bez chýb`, false]);
    }
    if (logChecks) {
      console.log(`\n--- obsah logu servera (${name}):`);
      for (const [check, ok] of logChecks(log)) {
        console.log(ok ? '  OK  ' : '  FAIL', check);
        results.push([`log ${name}: ${check}`, ok]);
      }
    }
  }
}

try {
  console.log('Spúšťam GreenMail v Dockeri…');
  await startGreenMail();

  console.log('\n=== Konfigurácia ===');
  results.push(['konfigurácia', runNode('config.test.mjs', { ...process.env, TEST_TMP: tmp })]);

  console.log('\n=== Knižnica (bez servera a jeho premenných prostredia) ===');
  results.push(['knižnica', runNode('library.test.mjs', { PATH: process.env.PATH, HOME: process.env.HOME })]);

  console.log('\n=== Testy nad triedami (Account, OAuth) ===');
  {
    const dataDir = path.join(tmp, 'unit');
    results.push(['triedy', runNode('unit.test.mjs', serverEnv({ port: 3990, dataDir }))]);
  }

  console.log('\n=== HTTP testy (OAuth, MCP nástroje) ===');
  // HTTP testy so zapnutým logom: potom sa overí, čo sa do logu zapísalo (a čo nie)
  const logChecks = log => [
    ['volania nástrojov (klient, nástroj, schránka, výsledok)', /^\[nástroj\] test\([\w-]{6}\) list_accounts schránka=- ok \d+ms$/m.test(log) && /^\[nástroj\] test\([\w-]{6}\) list_emails schránka=druhy ok \d+ms nájdené=\d+$/m.test(log)],
    ['chyba nástroja s kódom', /^\[nástroj\] .* list_emails schránka=ivan CHYBA unknown_account \d+ms$/m.test(log)],
    ['hľadanie: názvy filtrov a počet nájdených, bez hľadaného textu', /^\[nástroj\] .* search_emails schránka=ivan ok \d+ms hľadanie=query,since nájdené=0$/m.test(log)
      && /^\[nástroj\] .* search_emails schránka=ivan ok \d+ms hľadanie=subject nájdené=1$/m.test(log) && !log.includes('TajnyHladanyText')],
    ['hľadanie textu bez since: v logu, že len posledný rok', /^\[nástroj\] .* search_emails schránka=ivan ok \d+ms hľadanie=query,since\(rok\) nájdené=1$/m.test(log)
      && !log.includes('SlovoZMinulosti')],
    ['čítanie príloh: formát v logu, bez názvov súborov a obsahu', /^\[nástroj\] .* get_attachment schránka=ivan ok \d+ms formát=pdf$/m.test(log)
      && /^\[nástroj\] .* get_attachment schránka=ivan ok \d+ms formát=obrázok$/m.test(log)
      && /^\[nástroj\] .* get_attachment schránka=ivan CHYBA unsupported \d+ms$/m.test(log)
      && /^\[nástroj\] .* get_attachment schránka=ivan ok \d+ms formát=pdf obrázky=3$/m.test(log)
      && !/zapisnica|rozpocet|Uznesenie|Žiadosť|Sprievodny|sken\.pdf/.test(log)],
    ['odmietnutý /mcp bez tokenu', /^\[oauth\] \/mcp odmietnuté: chýba token \(IP .+\)$/m.test(log)],
    ['odmietnutý /mcp s neznámym tokenom', /^\[oauth\] \/mcp odmietnuté: neznámy token .*\(IP .+\)$/m.test(log)],
    ['obnova prihlásenia', /^\[oauth\] test\([\w-]{6}\): prihlásenie obnovené$/m.test(log)],
    ['zamietnutá obnova prihlásenia s dôvodom', /^\[oauth\] test\([\w-]{6}\): obnova prihlásenia zamietnutá \(neznámy alebo už použitý refresh token\)$/m.test(log)],
    ['zamietnutá výmena kódu', /^\[oauth\] test\([\w-]{6}\): výmena kódu po prihlásení zamietnutá/m.test(log)],
    ['žiadne tokeny v logu', !/Bearer|access_token|refresh_token/i.test(log)],
    ['povolené prihlásenie aj s vybranými schránkami', /^\[prihlásenie\] .*: povolené, schránky: druhy \(IP /m.test(log)],
    ['nesprávne heslo', /^\[prihlásenie\] .*: nesprávne heslo \(IP /m.test(log)],
    ['blokovanie po priveľa pokusoch', /^\[prihlásenie\] .*: zablokované, priveľa chybných pokusov/m.test(log)],
    ['zamietnutie vlastníkom', /^\[prihlásenie\] .*: zamietnuté vlastníkom/m.test(log)],
    ['registrácia nového klienta', /^\[oauth\] nový klient .*\(presmerovanie na localhost\)$/m.test(log)],
    ['žiadne heslá ani SETUP_TOKEN', ![LOGIN_PASSWORD, GM.pass, GM2.pass, OLD_MAILBOX_PASSWORD, SETUP_TOKEN].some(s => log.includes(s))],
    ['názov klienta s novým riadkom nevytvorí falošný riadok', log.includes('FALOŠNÝ') && !/^\[prihlásenie\] FALOŠNÝ/m.test(log)],
  ];
  results.push(['http', await withServer({ name: 'http', port: 3999, extraEnv: { LOG_LEVEL: 'info' }, logChecks }, env => runNode('http.test.mjs', env))]);

  // druhá schránka bez hesla v konfigurácii, so starým heslom uloženým z /setup (zmena hesla k nej nikoho neodhlási)
  const pwAccounts = JSON.parse(serverEnv({ port: 0, dataDir: '' }).ACCOUNTS_JSON);
  delete pwAccounts[1].imap.password;
  for (const mode of ['setup', 'login']) {
    console.log(`\n=== Zmena hesla k schránke (${mode}) ===`);
    const seedSecrets = { accounts: { ivan: { imap: OLD_MAILBOX_PASSWORD }, druhy: { imap: 'StareHesloDruheho-1' } } };
    results.push([`zmena hesla (${mode})`, await withServer({ name: 'pw-' + mode, port: 3996, seedSecrets, extraEnv: { ACCOUNTS_JSON: JSON.stringify(pwAccounts) } },
      env => runNode('password-change.test.mjs', { ...env, MODE: mode }))]);
  }
} catch (err) {
  console.error('\nCHYBA:', err.message);
  results.push(['príprava', false]);
} finally {
  if (process.env.KEEP_GREENMAIL !== '1') docker(['rm', '-f', CONTAINER]);
  fs.rmSync(tmp, { recursive: true, force: true });
}

console.log('\n=== Súhrn ===');
for (const [name, ok] of results) console.log(ok ? '  OK  ' : '  FAIL', name);
const failedCount = results.filter(([, ok]) => !ok).length;
console.log(failedCount ? `\nZLYHALO: ${failedCount}` : '\nVŠETKO PREŠLO');
process.exit(failedCount ? 1 : 0);
