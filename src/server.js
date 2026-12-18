import express from 'express';
import { rateLimit } from 'express-rate-limit';
import { StreamableHTTPServerTransport } from '@modelcontextprotocol/sdk/server/streamableHttp.js';
import { mcpAuthRouter, getOAuthProtectedResourceMetadataUrl } from '@modelcontextprotocol/sdk/server/auth/router.js';
import { requireBearerAuth } from '@modelcontextprotocol/sdk/server/auth/middleware/bearerAuth.js';
import { config } from './config.js';
import crypto from 'node:crypto';
import { OwnerOAuthProvider, messagePage, renderPage, escapeHtml } from './oauth.js';
import { setPasswords } from './secrets.js';
import { serverAccounts } from './server-accounts.js';
import { buildServer } from './tools.js';

const provider = new OwnerOAuthProvider();

if (process.argv.includes('--revoke-all')) {
  provider.revokeAll();
  console.log('Všetky tokeny aj zapamätané zariadenia zrušené. Každé zariadenie sa musí znova prihlásiť heslom.');
  process.exit(0);
}

const accounts = serverAccounts();

// Uloží overené heslo k schránke. Ak sa zmenilo heslo k predvolenej schránke (tým sa dá prihlásiť do konektora,
// napr. po podozrení na únik), odhlási všetky zariadenia (tokeny aj zapamätané zariadenia), aby staré heslo
// ani skôr vydané tokeny už neotvorili prístup. Heslá k ostatným schránkam na prihlásenie neslúžia, ich zmena
// nikoho neodhlási (pri desiatkach schránok by sa inak odhlasovalo pri každej zmene hesla niektorého kolegu).
// Prvé zadanie hesla ani zadanie rovnakého hesla nikoho neodhlási. Vráti true, ak sa zariadenia odhlásili.
async function rememberMailboxPassword(acc, password, source) {
  const previous = acc.imapPass();
  const changed = !!previous && previous !== password;
  const revoke = changed && acc.id === accounts.defaultId;
  // uloženie hesla a odhlásenie zariadení bez await medzi nimi: staré heslo prestane platiť v tom istom okamihu
  setPasswords(acc.id, { imap: password }, acc.acc.email);
  if (revoke) provider.revokeAll();
  console.log(`[${source}] heslo k schránke ${acc.id} overené a uložené${revoke ? ', zmenilo sa: všetky zariadenia odhlásené' : changed ? ', zmenilo sa' : ''}`);
  await acc.close().catch(() => {});
  return revoke;
}

// Prihlásenie Claude aj heslom k (predvolenej) schránke.
// Známe (už overené) heslo porovnáme lokálne, IMAP server sa pýtame len na neznáme heslo
// a len v obmedzenom počte (stráži OwnerOAuthProvider.checkPassword).
provider.mailboxPassword = {
  matchesKnown: password => {
    const known = accounts.get().imapPass();
    if (!known) return false;
    const a = crypto.createHash('sha256').update(String(password)).digest();
    const b = crypto.createHash('sha256').update(String(known)).digest();
    return crypto.timingSafeEqual(a, b);
  },
  verifyRemote: async password => {
    const acc = accounts.get();
    const r = await acc.testCredentials(password);
    if (r.imap !== 'ok') return false;
    if (!acc.acc.imap.pass && acc.imapPass() !== password) await rememberMailboxPassword(acc, password, 'login');
    return true;
  },
};
const app = express();
app.disable('x-powered-by');
app.set('trust proxy', config.trustProxyHops);

app.use((req, res, next) => {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('Referrer-Policy', 'no-referrer');
  res.setHeader('X-Frame-Options', 'DENY');
  next();
});

// OAuth: /.well-known/*, /authorize, /token, /register, /revoke
app.use(mcpAuthRouter({
  provider,
  issuerUrl: new URL(config.publicUrl),
  resourceServerUrl: new URL(config.mcpUrl),
  scopesSupported: ['mail'],
  resourceName: config.serverName,
  clientRegistrationOptions: { clientSecretExpirySeconds: 0 },
}));

app.post('/oauth/login',
  rateLimit({ windowMs: 15 * 60 * 1000, max: 30, standardHeaders: true, legacyHeaders: false }),
  express.urlencoded({ extended: false, limit: '10kb' }),
  (req, res) => provider.handleLogin(req, res).catch(err => {
    console.error('[login]', err);
    res.status(500).type('html').send(messagePage('Chyba', 'Prihlásenie zlyhalo.'));
  }));

const requireToken = requireBearerAuth({
  verifier: provider,
  resourceMetadataUrl: getOAuthProtectedResourceMetadataUrl(new URL(config.mcpUrl)),
});
// Odmietnutú požiadavku (401) zapíše do logu aj s dôvodom, aby sa dalo zistiť, prečo sa klient nepripojil.
const bearer = (req, res, next) => {
  res.once('finish', () => { if (res.statusCode === 401) provider.logRejectedMcp(req); });
  requireToken(req, res, next);
};

// Prílohy prichádzajú ako base64 v JSON (o 4/3 väčšie), plus text mailu a JSON-RPC obal.
const mcpBodyLimit = Math.ceil(config.maxAttachmentBytes * 4 / 3) + 2 * 1024 * 1024;

// MCP endpoint (Streamable HTTP, bezstavový režim)
app.post('/mcp', bearer, express.json({ limit: mcpBodyLimit }), async (req, res) => {
  // pripojenie vidí len schránky, ktoré vlastník zaškrtol pri prihlásení (staršie tokeny bez výberu: všetky)
  const allowed = req.auth?.extra?.accounts;
  const server = buildServer(Array.isArray(allowed) ? accounts.subset(allowed) : accounts,
    { client: provider.clientLabel(req.auth?.clientId) });
  const transport = new StreamableHTTPServerTransport({ sessionIdGenerator: undefined, enableJsonResponse: true });
  res.on('close', () => { transport.close(); server.close(); });
  try {
    await server.connect(transport);
    await transport.handleRequest(req, res, req.body);
  } catch (err) {
    console.error('[mcp]', err);
    if (!res.headersSent) res.status(500).json({ jsonrpc: '2.0', error: { code: -32603, message: 'Internal error' }, id: null });
  }
});

const notAllowed = (req, res) => res.status(405).set('Allow', 'POST')
  .json({ jsonrpc: '2.0', error: { code: -32000, message: 'Method not allowed' }, id: null });
app.get('/mcp', bearer, notAllowed);
app.delete('/mcp', bearer, notAllowed);

// ---------- /setup: zadanie hesla k schránke priamo na serveri (heslo nejde cez chat) ----------
const setupOk = token => {
  if (!config.setupToken || typeof token !== 'string') return false;
  const a = crypto.createHash('sha256').update(token).digest();
  const b = crypto.createHash('sha256').update(config.setupToken).digest();
  return crypto.timingSafeEqual(a, b);
};

function setupPage(token, results = {}, { revoked = false } = {}) {
  const rows = accounts.all().map(a => {
    const r = results[a.id];
    let status = a.hasPassword() ? '<div class="st ok">Heslo je nastavené.</div>' : '<div class="st">Heslo zatiaľ nie je zadané.</div>';
    if (r) {
      status = r.imap === 'ok'
        ? `<div class="st ok">Prihlásenie funguje${r.smtp === 'ok' ? ', odosielanie tiež' : r.smtp === 'error' ? `, ale odosielanie nie: ${escapeHtml(r.smtp_error)}` : ''}. Uložené.</div>`
        : `<div class="st bad">Prihlásenie zlyhalo: ${escapeHtml(r.imap_error)}. Nič som neuložil.</div>`;
    }
    return `<div class="acc"><label for="pw-${a.id}"><strong>${escapeHtml(a.acc.email)}</strong></label>${status}
<input id="pw-${a.id}" type="password" name="pw_${a.id}" autocomplete="off" placeholder="${a.hasPassword() ? 'Nechaj prázdne, ak nemeníš' : 'Heslo k schránke'}"></div>`;
  }).join('');
  return renderPage(`${config.serverName} – nastavenie`, `<form class="card" method="post" action="/setup">
<h1>${escapeHtml(config.serverName)}</h1>
<p>Zadaj heslo k schránke, rovnaké ako v Apple Mail. Uloží sa len na tomto serveri, až keď overím, že prihlásenie funguje.</p>
${revoked ? '<p class="st ok">Heslo sa zmenilo, preto som odhlásil všetky zariadenia. Claude sa musí znova pripojiť s novým heslom.</p>' : ''}
<input type="hidden" name="token" value="${escapeHtml(token)}">${rows}
<div class="row"><button class="primary" type="submit">Overiť a uložiť</button></div></form>`);
}

const setupLimiter = rateLimit({ windowMs: 15 * 60 * 1000, max: 20, standardHeaders: true, legacyHeaders: false });
app.get('/setup', setupLimiter, (req, res) => {
  res.set('Cache-Control', 'no-store');
  if (!setupOk(req.query.token)) return res.status(404).type('html').send(messagePage('Nenájdené', 'Tento odkaz neplatí.'));
  res.type('html').send(setupPage(req.query.token));
});
app.post('/setup', setupLimiter, express.urlencoded({ extended: false, limit: '10kb' }), async (req, res) => {
  res.set('Cache-Control', 'no-store');
  const token = req.body?.token;
  if (!setupOk(token)) return res.status(404).type('html').send(messagePage('Nenájdené', 'Tento odkaz neplatí.'));
  const results = {};
  let anyOk = false;
  let revoked = false;
  for (const a of accounts.all()) {
    const pw = req.body[`pw_${a.id}`];
    if (typeof pw !== 'string' || !pw) continue;
    const r = await a.testCredentials(pw);
    results[a.id] = r;
    if (r.imap === 'ok') {
      if (await rememberMailboxPassword(a, pw, 'setup')) revoked = true;
      anyOk = true;
      console.log(`[setup] smtp pre ${a.id}: ${r.smtp}`);
    } else {
      console.log(`[setup] heslo pre ${a.id} neprešlo: ${r.imap_error}`);
    }
  }
  // až po prípadnom odhlásení všetkých zariadení: tento prehliadač ostane zapamätaný
  if (anyOk) provider.rememberDevice(req, res);
  res.type('html').send(setupPage(token, results, { revoked }));
});

// /healthz = beží proces; /healthz?deep=1 overí aj IMAP a SMTP (len zo servera samotného)
app.get('/healthz', async (req, res) => {
  const local = ['127.0.0.1', '::1', '::ffff:127.0.0.1'].includes(req.socket.remoteAddress);
  if (req.query.deep === '1' && local) {
    const results = await Promise.all(accounts.all().map(a => a.health()));
    res.json({ ok: results.every(r => r.imap === 'ok' && r.smtp !== 'error'), accounts: results });
    return;
  }
  res.json({ ok: true, server: config.serverName });
});

app.get('/', (req, res) => res.type('html').send(messagePage(config.serverName,
  `MCP server pre e-mail. Do Claude ho pridaj ako vlastný konektor s adresou ${config.mcpUrl}`)));

app.use((req, res) => res.status(404).json({ error: 'not_found' }));

const httpServer = app.listen(config.port, () => {
  console.log(`[server] ${config.serverName} beží na porte ${config.port}, verejná adresa ${config.mcpUrl}`);
});

const shutdown = async () => {
  httpServer.close();
  await accounts.closeAll();
  process.exit(0);
};
process.on('SIGTERM', shutdown);
process.on('SIGINT', shutdown);
