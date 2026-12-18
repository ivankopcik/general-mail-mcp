// Cloudflare vstup: Worker prepošle požiadavku jedinému Durable Objectu, ten drží stav a spúšťa kontajner
// so serverom (src/server.js). Stav (oauth.json, secrets.json) je v úložisku Durable Objectu s lokalitou podľa JURISDICTION (EÚ).

import { DurableObject } from 'cloudflare:workers';

const APP_PORT = 3000;
const STATE_PORT = 3001;
// Nečinný kontajner zaspí. Viac ako hodina zámerne: v pamäti servera sú hodinové limity (odoslané maily,
// overenia hesla na IMAP), ktoré by sa skorším reštartom vynulovali.
const IDLE_MS = 65 * 60 * 1000;
// Len tieto cesty menia uložený stav. Odpoveď odíde až po jeho uložení.
const STATEFUL = new Set(['/register', '/authorize', '/token', '/revoke', '/oauth/login', '/setup']);

const sha256 = async text => [...new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(text)))]
  .map(b => b.toString(16).padStart(2, '0')).join('');

export class MailServer extends DurableObject {
  ready = null;
  saving = Promise.resolve();

  async fetch(request) {
    try {
      // súbežné požiadavky zdieľajú jeden štart
      this.ready ??= this.ensureRunning().finally(() => { this.ready = null; });
      await this.ready;
    } catch (err) {
      console.error('[cloudflare] kontajner sa nespustil:', err?.message || err);
      return Response.json({ error: 'unavailable' }, { status: 503, headers: { 'retry-after': '10' } });
    }
    const url = new URL(request.url);
    const target = new URL(url.pathname + url.search, 'http://container');
    const headers = new Headers(request.headers);
    headers.delete('host');
    // skutočná adresa klienta (TRUST_PROXY_HOPS=1); hodnota od klienta sa zahodí, aby sa nedal obísť limit prihlásení
    headers.set('x-forwarded-for', request.headers.get('cf-connecting-ip') || '0.0.0.0');
    headers.set('x-forwarded-proto', 'https');
    const response = await this.ctx.container.getTcpPort(APP_PORT).fetch(new Request(target, {
      method: request.method, headers, body: request.body, redirect: 'manual',
    }));
    if (STATEFUL.has(url.pathname)) await this.save();
    return response;
  }

  async ensureRunning() {
    const c = this.ctx.container;
    const missing = ['PUBLIC_URL', 'LOGIN_PASSWORD', 'SETUP_TOKEN', 'ACCOUNTS_JSON'].filter(k => !this.env[k]);
    if (missing.length) throw new Error(`v Cloudflare chýba nastavenie: ${missing.join(', ')}`);
    const env = {
      NODE_ENV: 'production', DATA_DIR: '/data', PORT: String(APP_PORT), TRUST_PROXY_HOPS: '1',
      ...Object.fromEntries(Object.entries(this.env).filter(([, v]) => typeof v === 'string')),
    };
    const image = c.images.app;
    // nová verzia alebo zmenené nastavenie: starý kontajner ukončiť (stav je už uložený)
    const version = await sha256(JSON.stringify([image, env]));
    if (c.running && this.ctx.storage.kv.get('version') !== version) await c.destroy();
    if (!c.running) {
      this.ctx.storage.kv.put('version', version);
      c.start({ image, instance: 'basic', enableInternet: true, env });
      this.ctx.waitUntil(c.monitor().then(
        () => console.log('[cloudflare] kontajner sa ukončil'),
        err => console.error('[cloudflare] kontajner spadol:', err?.message || err),
      ));
      this.initialized = false;
    }
    await c.setInactivityTimeout(IDLE_MS);
    if (this.initialized) return;
    const files = this.ctx.storage.kv.get('files') || {};
    for (let i = 0; ; i++) {
      try {
        // ak už server beží (reštartoval sa len Durable Object), /init nič neprepíše
        const r = await c.getTcpPort(STATE_PORT).fetch('http://container/init', { method: 'POST', body: JSON.stringify(files) });
        await r.body?.cancel();
        if (!r.ok) throw new Error(`štart servera zlyhal (${r.status})`);
        this.initialized = true;
        return;
      } catch (err) {
        if (!c.running || i >= 150) throw err;
        await scheduler.wait(200);
      }
    }
  }

  // Jedno ukladanie po druhom, aby staršie prečítanie neprepísalo novšie.
  save() {
    const run = this.saving.then(async () => {
      const r = await this.ctx.container.getTcpPort(STATE_PORT).fetch('http://container/state');
      if (!r.ok) throw new Error(`stav sa nedá prečítať (${r.status})`);
      this.ctx.storage.kv.put('files', await r.json());
      await this.ctx.storage.sync();
    });
    this.saving = run.catch(() => {});
    return run;
  }
}

export default {
  fetch(request, env) {
    const url = new URL(request.url);
    // podrobná kontrola (?deep=1) je len pre server samotný
    if (url.pathname === '/healthz' && url.search) return Response.json({ error: 'not_found' }, { status: 404 });
    // lokálny wrangler dev lokality nepozná, vtedy nastav JURISDICTION= v .dev.vars
    const servers = env.JURISDICTION ? env.MAIL_SERVER.jurisdiction(env.JURISDICTION) : env.MAIL_SERVER;
    return servers.getByName('main').fetch(request);
  },
};
