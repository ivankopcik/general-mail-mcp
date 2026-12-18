// Štart servera v Cloudflare kontajneri. Disk kontajnera je dočasný, preto stav (prihlásenia a heslá zo /setup)
// drží Durable Object (worker.js): pred štartom servera ho sem pošle a po každej zmene si ho prečíta.
// Port 3001 je len pre Durable Object, z internetu nie je dostupný (worker.js preposiela iba port 3000).

import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';

const dataDir = process.env.DATA_DIR || '/data';
const FILES = ['oauth.json', 'secrets.json'];
let started = null; // Promise štartu servera

const read = () => Object.fromEntries(FILES.flatMap(f => {
  try { return [[f, fs.readFileSync(path.join(dataDir, f), 'utf8')]]; } catch { return []; }
}));

async function start(files) {
  fs.mkdirSync(dataDir, { recursive: true });
  for (const f of FILES) if (typeof files?.[f] === 'string') fs.writeFileSync(path.join(dataDir, f), files[f], { mode: 0o600 });
  await import('../src/server.js'); // pri chybe konfigurácie ukončí proces, dôvod je v logu
  const url = `http://127.0.0.1:${process.env.PORT || 3000}/healthz`;
  for (let i = 0; i < 100; i++) {
    try { if ((await fetch(url)).ok) return; } catch {}
    await new Promise(r => setTimeout(r, 50));
  }
  throw new Error('server neodpovedá');
}

http.createServer(async (req, res) => {
  const json = (status, body) => res.writeHead(status, { 'content-type': 'application/json' }).end(JSON.stringify(body));
  try {
    if (req.url === '/init' && req.method === 'POST') {
      const chunks = [];
      for await (const c of req) chunks.push(c);
      started ??= start(JSON.parse(Buffer.concat(chunks).toString('utf8')));
      await started;
      return json(200, { ok: true });
    }
    if (req.url === '/state') return started ? (await started, json(200, read())) : json(409, { error: 'not_started' });
    json(404, { error: 'not_found' });
  } catch (err) {
    console.error('[štart]', err);
    json(500, { error: 'start_failed' });
  }
}).listen(3001);
