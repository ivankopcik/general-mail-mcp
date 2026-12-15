// Prístup k jednému e-mailovému účtu: IMAP (čítanie, presúvanie, koncepty) a SMTP (odosielanie).
// Čítanie vždy cez EXAMINE (read-only) a BODY.PEEK, takže otvorenie mailu ho NIKDY neoznačí ako prečítaný.
// Server natrvalo nemaže (len presun do koša). Jedinou výnimkou je koncept, ktorý sa práve odoslal.

import crypto from 'node:crypto';
import { ImapFlow } from 'imapflow';
import { simpleParser } from 'mailparser';
import nodemailer from 'nodemailer';
import MailComposerModule from 'nodemailer/lib/mail-composer';
import addressparserModule from 'nodemailer/lib/addressparser';
import { config } from './config.js';
import { getPassword } from './secrets.js';

const MailComposer = MailComposerModule.default || MailComposerModule;
const addressparser = addressparserModule.default || addressparserModule;

const MAX_SOURCE_BYTES = 6 * 1024 * 1024;
const IDLE_CLOSE_MS = 90 * 1000;

const log = (...a) => { if (config.logLevel !== 'silent') console.log('[mail]', ...a); };

export class MailError extends Error {
  constructor(message, code = 'mail_error') { super(message); this.code = code; }
}

// ---------- pomocné funkcie ----------

// Odkaz, ktorý otvorí mail v Apple Mail (macOS aj iOS): message://%3C<message-id>%3E
export function mailUrl(messageId) {
  if (!messageId) return null;
  const id = String(messageId).trim().replace(/^</, '').replace(/>$/, '');
  if (!id) return null;
  const enc = encodeURIComponent(id)
    .replace(/%40/g, '@')
    .replace(/[!'()*~]/g, c => '%' + c.charCodeAt(0).toString(16).toUpperCase());
  return 'message://%3C' + enc + '%3E';
}

// Voľby šifrovania. Pri spojení bez TLS od začiatku (IMAP 143, SMTP 587) je STARTTLS povinné (requireTls),
// inak by útočník na ceste mohol STARTTLS z ponuky servera odstrániť a heslo by išlo nešifrovane.
const imapTls = imap => ({ secure: imap.secure, ...(!imap.secure && imap.requireTls ? { doSTARTTLS: true } : {}) });
const smtpTls = smtp => ({ secure: smtp.secure, requireTLS: !smtp.secure && smtp.requireTls });

const addr = a => (a ? { name: a.name || '', email: (a.address || '').toLowerCase() } : null);
const addrList = list => (list || []).map(addr).filter(a => a && a.email);
// Meno so špeciálnymi znakmi (úvodzovky, zátvorky, <>, ;, @ …) musí byť v úvodzovkách,
// inak ho parser pri odosielaní rozbije, alebo dokonca vezme adresu z mena (napr. "Ján <x@y.sk>").
const fmtName = n => (/[()<>[\]:;@\\,."]/.test(n) ? '"' + n.replace(/(["\\])/g, '\\$1') + '"' : n);
const fmtAddr = a => (a.name ? `${fmtName(a.name.replace(/[\r\n]+/g, ' '))} <${a.email}>` : a.email);

function hasAttachments(node) {
  if (!node) return false;
  const disp = (node.disposition || '').toLowerCase();
  const fname = node.dispositionParameters?.filename || node.parameters?.name;
  if (disp === 'attachment') return true;
  if (fname && !String(node.type || '').startsWith('multipart/') && !String(node.type || '').startsWith('text/')) return true;
  return (node.childNodes || []).some(hasAttachments);
}

// IMAP UID je kladné celé číslo. Reťazce prijímame len ako čisté číslice ("1e1" ani "0x10" nie).
function parseUid(x) {
  if (typeof x === 'number') return Number.isSafeInteger(x) && x > 0 ? x : null;
  const s = String(x ?? '').trim();
  if (!/^\d{1,10}$/.test(s)) return null;
  const n = Number(s);
  return n > 0 && n <= 4294967295 ? n : null;
}

function parseUidList(ids) {
  const out = [];
  for (const x of Array.isArray(ids) ? ids : [ids]) {
    const n = parseUid(x);
    if (n) out.push(n);
  }
  return [...new Set(out)];
}

// Ohlásil server danú schopnosť výslovne? Zámerne bez odvodzovania z IMAP4rev2: imapflow sa podľa
// rovnakej schopnosti rozhoduje medzi UID EXPUNGE a obyčajným EXPUNGE, a výslovne ohlásenú schopnosť
// uzná každá jeho verzia. Prísnejšia kontrola nikdy nepustí obyčajný EXPUNGE, ktorý by zmazal aj iné maily.
function hasCapability(c, cap) {
  return !!c?.capabilities?.has(cap);
}

function toDate(s, field) {
  if (!s) return undefined;
  const d = new Date(s);
  if (isNaN(d.getTime())) throw new MailError(`Neplatný dátum v poli ${field}: ${s}`, 'invalid_argument');
  return d;
}

function headerValue(headers, name) {
  const v = headers.get(name);
  if (v == null) return null;
  if (typeof v === 'string') return v;
  if (v.text) return v.text;
  if (typeof v.value === 'string') return v.value;
  if (Array.isArray(v)) return v.join(' ');
  return JSON.stringify(v);
}

function listUnsubscribe(headers) {
  const u = headers.get('list')?.unsubscribe;
  if (u) {
    const parts = (Array.isArray(u) ? u : [u]).flatMap(x => [x.url, x.mail && 'mailto:' + x.mail]).filter(Boolean);
    if (parts.length) return parts.join(', ');
  }
  return headerValue(headers, 'list-unsubscribe');
}

function isConnectionError(err) {
  const code = err?.code || '';
  return ['NoConnection', 'ETIMEDOUT', 'ECONNRESET', 'EPIPE', 'ConnectionClosed'].includes(code)
    || /connection not available|socket|connection closed/i.test(err?.message || '');
}

function cleanList(v) {
  if (!v) return [];
  return (Array.isArray(v) ? v : String(v).split(/[,;]/)).map(s => String(s).trim()).filter(Boolean);
}

// Adresy pre SMTP obálku. Rozparsuje rovnako ako nodemailer hlavičku (úvodzovky, skupiny, viac adries
// v jednom reťazci), aby obálka vždy sedela s hlavičkami To/Cc/Bcc.
function envelopeAddresses(list) {
  const out = [];
  for (const s of list) {
    const parsed = addressparser(String(s), { flatten: true });
    if (!parsed.length) throw new MailError(`Neplatná adresa príjemcu: ${s}`, 'invalid_argument');
    for (const p of parsed) {
      const a = String(p.address || '').trim().toLowerCase();
      if (!/^[^\s@]+@[^\s@]+$/.test(a)) throw new MailError(`Neplatná adresa príjemcu: ${s}`, 'invalid_argument');
      out.push(a);
    }
  }
  return out;
}

function emailOf(s) {
  const [p] = addressparser(String(s), { flatten: true });
  return String(p?.address || s).trim().toLowerCase();
}

function withSignature(body, signature, use) {
  if (!use || !signature) return body;
  return String(body).replace(/\s+$/, '') + '\n\n' + signature;
}

function quoteBlock(orig) {
  const when = orig.date ? new Date(orig.date).toLocaleString('sk-SK', { timeZone: 'Europe/Bratislava' }) : '';
  const who = orig.from ? fmtAddr(orig.from) : '';
  const lines = String(orig.body || '').split('\n').map(l => '> ' + l).join('\n');
  return `\n\n${when}, ${who} napísal(a):\n${lines}`;
}

// ---------- jeden účet ----------

export class Account {
  constructor(acc) {
    this.acc = acc;
    this.client = null;
    this.connecting = null;
    this.idleTimer = null;
    this.busy = 0; // počet práve bežiacich operácií nad IMAP spojením
    this.special = null;
    this.lastError = null;
    this.sendLog = [];
    this._transport = null;
    this._transportPass = null;
  }

  // Heslá: z konfigurácie, inak zo stránky /setup.
  imapPass() { return this.acc.imap.pass || getPassword(this.id, 'imap'); }
  smtpPass() { return this.acc.smtp?.pass || getPassword(this.id, 'smtp') || this.imapPass(); }
  hasPassword() { return !!this.imapPass(); }

  requirePassword() {
    if (!this.hasPassword()) {
      throw new MailError(`[${this.id}] Heslo k schránke ${this.acc.email} ešte nie je zadané. Otvor ${config.publicUrl}/setup`, 'not_configured');
    }
  }

  get transport() {
    if (!this.acc.smtp) return null;
    const pass = this.smtpPass();
    if (!this._transport || this._transportPass !== pass) {
      this._transport?.close?.();
      this._transport = nodemailer.createTransport({
        host: this.acc.smtp.host,
        port: this.acc.smtp.port,
        ...smtpTls(this.acc.smtp),
        auth: { user: this.acc.smtp.user, pass },
        tls: { rejectUnauthorized: this.acc.smtp.rejectUnauthorized },
        connectionTimeout: 20000,
        greetingTimeout: 15000,
        socketTimeout: 60000,
      });
      this._transportPass = pass;
    }
    return this._transport;
  }

  // Overí heslo bez uloženia (pre /setup).
  async testCredentials(imapPassword, smtpPassword) {
    const { imap } = this.acc;
    const c = new ImapFlow({
      host: imap.host, port: imap.port, ...imapTls(imap),
      auth: { user: imap.user, pass: imapPassword },
      tls: { rejectUnauthorized: imap.rejectUnauthorized },
      logger: false, disableAutoIdle: true, connectionTimeout: 20000, greetingTimeout: 15000,
    });
    c.on('error', () => {});
    const out = { imap: 'ok', smtp: this.acc.smtp ? 'ok' : 'disabled' };
    try { await c.connect(); await c.logout(); }
    catch (err) { out.imap = 'error'; out.imap_error = err.authenticationFailed ? 'nesprávne meno alebo heslo' : err.message; }
    if (this.acc.smtp && out.imap === 'ok') {
      const t = nodemailer.createTransport({
        host: this.acc.smtp.host, port: this.acc.smtp.port, ...smtpTls(this.acc.smtp),
        auth: { user: this.acc.smtp.user, pass: smtpPassword || imapPassword },
        tls: { rejectUnauthorized: this.acc.smtp.rejectUnauthorized }, connectionTimeout: 20000,
      });
      try { await t.verify(); } catch (err) { out.smtp = 'error'; out.smtp_error = err.message; }
      t.close();
    }
    return out;
  }

  get id() { return this.acc.id; }

  info() {
    return {
      id: this.acc.id,
      email: this.acc.email,
      name: this.acc.name,
      configured: this.hasPassword(),
      can_send: this.acc.canSend,
      default: this.acc.id === config.defaultAccount,
    };
  }

  // ----- IMAP spojenie -----

  async getClient() {
    this.requirePassword();
    if (this.client && this.client.usable) { this.touch(); return this.client; }
    if (!this.connecting) {
      this.connecting = (async () => {
        const { imap } = this.acc;
        const c = new ImapFlow({
          host: imap.host,
          port: imap.port,
          ...imapTls(imap),
          auth: { user: imap.user, pass: this.imapPass() },
          tls: { rejectUnauthorized: imap.rejectUnauthorized },
          logger: false,
          disableAutoIdle: true,
          connectionTimeout: 20000,
          greetingTimeout: 15000,
          socketTimeout: 120000,
        });
        c.on('error', err => { this.lastError = err.message; log(`[${this.id}] IMAP chyba:`, err.message); });
        c.on('close', () => { if (this.client === c) this.client = null; });
        try {
          await c.connect();
        } catch (err) {
          this.lastError = err.message;
          const authFail = !!err.authenticationFailed || /auth|login|credentials/i.test(err.responseText || err.message || '');
          throw new MailError(authFail
            ? `[${this.id}] Prihlásenie do IMAP zlyhalo, skontroluj meno a heslo v accounts.json.`
            : `[${this.id}] Nepodarilo sa pripojiť k IMAP serveru ${imap.host}: ${err.message}`, authFail ? 'imap_auth' : 'imap_unavailable');
        }
        this.client = c;
        this.lastError = null;
        log(`[${this.id}] pripojené k ${imap.host}`);
        return c;
      })().finally(() => { this.connecting = null; });
    }
    const c = await this.connecting;
    this.touch();
    return c;
  }

  // Spojenie sa zavrie po IDLE_CLOSE_MS nečinnosti. Kým beží nejaká operácia, časovač nebeží,
  // aby sa spojenie nezavrelo uprostred dlhého čítania alebo presunu.
  touch() {
    clearTimeout(this.idleTimer);
    this.idleTimer = null;
    if (this.busy > 0) return;
    this.idleTimer = setTimeout(() => { if (!this.busy) this.close().catch(() => {}); }, IDLE_CLOSE_MS);
    this.idleTimer.unref?.();
  }

  // Spustí fn s IMAP spojením a počas behu drží spojenie otvorené.
  async withClient(fn) {
    this.busy++;
    try {
      return await fn(await this.getClient());
    } finally {
      this.busy--;
      this.touch();
    }
  }

  async close() {
    const c = this.client;
    this.client = null;
    if (c) { try { await c.logout(); } catch { try { c.close(); } catch {} } }
  }

  // Spustí fn nad otvoreným priečinkom. Pri výpadku spojenia raz zopakuje (len ak retry).
  async withMailbox(path, { readOnly = true, retry = true } = {}, fn) {
    this.busy++;
    try {
      for (let attempt = 0; ; attempt++) {
        const c = await this.getClient();
        let lock;
        try {
          lock = await c.getMailboxLock(path, { readOnly, acquireTimeout: 60000 });
        } catch (err) {
          if (err.mailboxMissing) throw new MailError(`[${this.id}] Priečinok "${path}" neexistuje.`, 'mailbox_not_found');
          if (attempt === 0 && isConnectionError(err)) { await this.close(); continue; }
          throw err;
        }
        try {
          return await fn(c);
        } catch (err) {
          if (retry && attempt === 0 && isConnectionError(err)) { lock.release(); lock = null; await this.close(); continue; }
          throw err;
        } finally {
          lock?.release();
        }
      }
    } finally {
      this.busy--;
      this.touch();
    }
  }

  // ----- priečinky -----

  async listMailboxes({ withCounts = true } = {}) {
    const list = await this.withClient(c => c.list(withCounts ? { statusQuery: { messages: true, unseen: true } } : {}));
    this.rememberSpecial(list);
    return list.map(b => ({
      path: b.path,
      name: b.name,
      special_use: b.specialUse || null,
      messages: b.status?.messages ?? null,
      unseen: b.status?.unseen ?? null,
    }));
  }

  rememberSpecial(list) {
    const find = (flags, names) => {
      for (const f of flags) {
        const s = list.find(b => b.specialUse === f);
        if (s) return s.path;
      }
      const lower = names.map(n => n.toLowerCase());
      return list.find(b => lower.includes(b.path.toLowerCase()))?.path || null;
    };
    const m = this.acc.mailboxes;
    this.special = {
      archive: m.archive || find(['\\Archive', '\\All'], ['INBOX.Archive', 'Archive', 'INBOX/Archive', 'Archív']),
      trash: m.trash || find(['\\Trash'], ['INBOX.Trash', 'Trash', 'INBOX.Deleted Messages', 'Deleted Messages', 'Kôš']),
      drafts: m.drafts || find(['\\Drafts'], ['INBOX.Drafts', 'Drafts', 'Koncepty']),
      sent: m.sent || find(['\\Sent'], ['INBOX.Sent', 'Sent', 'INBOX.Sent Messages', 'Sent Messages', 'Odoslané']),
      junk: find(['\\Junk'], ['INBOX.Junk', 'Junk', 'INBOX.spam', 'Spam']),
    };
  }

  async specialMailbox(kind) {
    if (!this.special) await this.listMailboxes({ withCounts: false });
    const p = this.special?.[kind];
    if (!p) throw new MailError(`[${this.id}] Nenašiel som priečinok typu "${kind}". Nastav ho v accounts.json (mailboxes.${kind}).`, 'mailbox_not_found');
    return p;
  }

  // ----- čítanie -----

  summarize(m, mailbox) {
    const env = m.envelope || {};
    const flags = m.flags || new Set();
    const messageId = env.messageId || null;
    const d = env.date || m.internalDate;
    return {
      account: this.id,
      id: m.uid,
      mailbox,
      date: d ? new Date(d).toISOString() : null,
      received: m.internalDate ? new Date(m.internalDate).toISOString() : null,
      from: addr((env.from || [])[0]),
      to: addrList(env.to),
      cc: addrList(env.cc),
      subject: env.subject || '',
      seen: flags.has('\\Seen'),
      flagged: flags.has('\\Flagged'),
      answered: flags.has('\\Answered'),
      draft: flags.has('\\Draft'),
      has_attachments: hasAttachments(m.bodyStructure),
      size: m.size || null,
      message_id: messageId,
      in_reply_to: env.inReplyTo || null,
      mail_url: mailUrl(messageId),
    };
  }

  async listEmails({ mailbox = 'INBOX', since, before, unread_only = false, from, to, subject, text, limit = 50, offset = 0 } = {}) {
    limit = Math.max(1, Math.min(Number(limit) || 50, 200));
    offset = Math.max(0, Number(offset) || 0);
    const crit = {};
    const s = toDate(since, 'since'); if (s) crit.since = s;
    const b = toDate(before, 'before'); if (b) crit.before = b;
    if (unread_only) crit.seen = false;
    if (from) crit.from = String(from);
    if (to) crit.to = String(to);
    if (subject) crit.subject = String(subject);
    if (text) crit.text = String(text);
    if (!Object.keys(crit).length) crit.all = true;

    return this.withMailbox(mailbox, { readOnly: true }, async c => {
      const found = (await c.search(crit, { uid: true })) || [];
      const uids = found.sort((x, y) => y - x);
      const page = uids.slice(offset, offset + limit);
      const emails = [];
      if (page.length) {
        for await (const m of c.fetch(page.join(','), {
          uid: true, envelope: true, flags: true, internalDate: true, size: true, bodyStructure: true,
        }, { uid: true })) emails.push(this.summarize(m, mailbox));
      }
      emails.sort((x, y) => y.id - x.id);
      return { account: this.id, mailbox, total: uids.length, offset, limit, has_more: offset + page.length < uids.length, emails };
    });
  }

  // Vráti rozparsované maily. withContent=true ponechá obsah príloh (na preposlanie).
  async getEmails({ ids, mailbox = 'INBOX', max_chars = 20000, withContent = false } = {}) {
    const uids = parseUidList(ids);
    if (!uids.length) throw new MailError('Zadaj aspoň jedno platné id.', 'invalid_argument');
    if (uids.length > 50) throw new MailError('Naraz najviac 50 mailov.', 'invalid_argument');
    max_chars = Math.max(200, Math.min(Number(max_chars) || 20000, 200000));

    return this.withMailbox(mailbox, { readOnly: true }, async c => {
      const metas = new Map();
      for await (const m of c.fetch(uids.join(','), {
        uid: true, envelope: true, flags: true, internalDate: true, size: true, bodyStructure: true,
      }, { uid: true })) metas.set(m.uid, m);

      const out = [];
      for (const uid of uids) {
        const meta = metas.get(uid);
        if (!meta) { out.push({ account: this.id, id: uid, mailbox, error: 'not_found' }); continue; }
        const truncatedSource = !withContent && (meta.size || 0) > MAX_SOURCE_BYTES;
        const full = await c.fetchOne(String(uid), {
          uid: true,
          source: truncatedSource ? { start: 0, maxLength: MAX_SOURCE_BYTES } : true,
        }, { uid: true });
        const parsed = await simpleParser(full.source, { skipImageLinks: true, skipTextLinks: true, skipTextToHtml: true });
        let body = (parsed.text || '').replace(/\r\n/g, '\n').replace(/\n{3,}/g, '\n\n').trim();
        const bodyTruncated = body.length > max_chars;
        if (bodyTruncated) body = body.slice(0, max_chars);
        const h = parsed.headers;
        const item = {
          ...this.summarize(meta, mailbox),
          reply_to: addrList(parsed.replyTo?.value),
          bcc: addrList(parsed.bcc?.value),
          references: Array.isArray(parsed.references) ? parsed.references : (parsed.references ? [parsed.references] : []),
          is_bulk: !!(h.get('list') || h.get('list-unsubscribe') || h.get('list-id') || /bulk|list/i.test(headerValue(h, 'precedence') || '')),
          list_unsubscribe: listUnsubscribe(h),
          body,
          body_truncated: bodyTruncated || truncatedSource,
          attachments: (parsed.attachments || [])
            .filter(a => a.contentDisposition === 'attachment' || a.filename)
            .map(a => ({ filename: a.filename || null, content_type: a.contentType, size: a.size })),
        };
        if (withContent) Object.defineProperty(item, '_parsed', { value: parsed, enumerable: false });
        out.push(item);
      }
      return out;
    });
  }

  async getOne(id, mailbox, opts = {}) {
    const [m] = await this.getEmails({ ids: [id], mailbox, ...opts });
    if (!m || m.error) {
      throw new MailError(`[${this.id}] Mail ${id} v priečinku ${mailbox} neexistuje. ID platí len v priečinku, v ktorom si mail našiel `
        + '(pole mailbox vo výsledku), a po presune (napr. archivácii) sa zmení. Zadaj správny mailbox, alebo mail nájdi podľa '
        + 'message_id (pri odpovedi reply_to_message_id), to sa presunom nemení.', 'not_found');
    }
    return m;
  }

  // Nájde mail podľa Message-ID (to sa na rozdiel od UID pri presune nemení). Hľadá najprv v zadanom priečinku,
  // potom v doručenej pošte, archíve, odoslaných, konceptoch a koši. Vráti { id, mailbox }.
  async locateByMessageId(messageId, preferred) {
    const bare = String(messageId ?? '').trim().replace(/^<(.*)>$/, '$1');
    if (!bare || /[\s<>"]/.test(bare)) throw new MailError(`Neplatné message_id "${String(messageId ?? '').slice(0, 200)}".`, 'invalid_argument');
    const wanted = `<${bare}>`;
    if (!this.special) await this.listMailboxes({ withCounts: false });
    const s = this.special || {};
    const boxes = [...new Set([preferred, 'INBOX', s.archive, s.sent, s.drafts, s.trash].filter(Boolean))];
    for (const box of boxes) {
      let uid = null;
      try {
        uid = await this.withMailbox(box, { readOnly: true }, async c => {
          const found = (await c.search({ header: { 'message-id': wanted } }, { uid: true })) || [];
          if (!found.length) return null;
          // HEADER hľadá podreťazec, preto ešte presná zhoda
          for await (const m of c.fetch(found.join(','), { uid: true, envelope: true }, { uid: true })) {
            if ((m.envelope?.messageId || '').trim() === wanted) return m.uid;
          }
          return null;
        });
      } catch (err) {
        if (err.code === 'mailbox_not_found') continue;
        throw err;
      }
      if (uid) return { id: uid, mailbox: box };
    }
    throw new MailError(`[${this.id}] Mail s message_id ${wanted} som nenašiel (hľadal som v: ${boxes.join(', ')}).`, 'not_found');
  }

  // Jeden mail podľa id (v priečinku mailbox) alebo message_id. Ak je zadané oboje a id v priečinku už nie je
  // (mail sa medzitým presunul), nájde ho podľa message_id.
  async resolveOne({ id, message_id, mailbox = 'INBOX' }, opts = {}) {
    const hasId = id !== undefined && id !== null && id !== '';
    if (!hasId && !message_id) throw new MailError('Zadaj id mailu alebo message_id.', 'invalid_argument');
    if (hasId) {
      try {
        return await this.getOne(id, mailbox, opts);
      } catch (err) {
        if (!(err.code === 'not_found' && message_id)) throw err;
      }
    }
    const loc = await this.locateByMessageId(message_id, mailbox);
    return this.getOne(loc.id, loc.mailbox, opts);
  }

  // ----- zmeny (bez trvalého mazania) -----

  async moveEmails({ ids, mailbox = 'INBOX', destination }) {
    const uids = parseUidList(ids);
    if (!uids.length) throw new MailError('Zadaj aspoň jedno platné id.', 'invalid_argument');
    if (uids.length > 500) throw new MailError('Naraz najviac 500 mailov.', 'invalid_argument');
    if (!destination) throw new MailError('Chýba cieľový priečinok.', 'invalid_argument');
    if (destination === mailbox) throw new MailError('Cieľ je rovnaký ako zdroj.', 'invalid_argument');

    return this.withMailbox(mailbox, { readOnly: false, retry: false }, async c => {
      // Bez MOVE robí imapflow presun cez COPY + EXPUNGE. Bez UIDPLUS by EXPUNGE natrvalo zmazal
      // aj iné maily označené \Deleted v zdrojovom priečinku, preto taký presun radšej odmietneme.
      if (!hasCapability(c, 'MOVE') && !hasCapability(c, 'UIDPLUS')) {
        throw new MailError(`[${this.id}] IMAP server nepodporuje MOVE ani UIDPLUS, presun by nebol bezpečný.`, 'unsupported');
      }
      const existing = new Set((await c.search({ uid: uids.join(',') }, { uid: true })) || []);
      const toMove = uids.filter(u => existing.has(u));
      let uidMap = null;
      if (toMove.length) {
        const res = await c.messageMove(toMove.join(','), destination, { uid: true });
        if (res === false) throw new MailError(`Presun do "${destination}" zlyhal.`, 'move_failed');
        uidMap = res?.uidMap || null;
      }
      const still = toMove.length ? new Set((await c.search({ uid: toMove.join(',') }, { uid: true })) || []) : new Set();
      const moved = toMove.filter(u => !still.has(u));
      return {
        account: this.id,
        mailbox,
        destination,
        total: uids.length,
        succeeded: moved.length,
        failed: uids.length - moved.length,
        moved: moved.map(u => ({ id: u, new_id: uidMap?.get(u) ?? null })),
        not_found: uids.filter(u => !existing.has(u)),
        still_in_source: toMove.filter(u => still.has(u)),
      };
    });
  }

  async markEmails({ ids, mailbox = 'INBOX', read, flagged, answered }) {
    const uids = parseUidList(ids);
    if (!uids.length) throw new MailError('Zadaj aspoň jedno platné id.', 'invalid_argument');
    if (read === undefined && flagged === undefined && answered === undefined) throw new MailError('Zadaj read, flagged alebo answered.', 'invalid_argument');
    return this.withMailbox(mailbox, { readOnly: false, retry: false }, async c => {
      const range = uids.join(',');
      const set = async (flag, on) => {
        if (on === true) await c.messageFlagsAdd(range, [flag], { uid: true });
        if (on === false) await c.messageFlagsRemove(range, [flag], { uid: true });
      };
      await set('\\Seen', read);
      await set('\\Flagged', flagged);
      await set('\\Answered', answered);
      return { account: this.id, mailbox, updated: uids.length, read: read ?? null, flagged: flagged ?? null, answered: answered ?? null };
    });
  }

  // ----- skladanie správ -----

  fromHeader() {
    return this.acc.name ? { name: this.acc.name, address: this.acc.email } : this.acc.email;
  }

  // Doplní príjemcov, predmet a väzbu na pôvodný mail pri odpovedi.
  async replyContext({ reply_to_id, reply_to_message_id, mailbox = 'INBOX', reply_all = false, quote = true }) {
    const orig = await this.resolveOne({ id: reply_to_id, message_id: reply_to_message_id, mailbox }, { max_chars: 20000 });
    const me = this.acc.email;
    const base = orig.reply_to?.length ? orig.reply_to : (orig.from ? [orig.from] : []);
    let to = base.filter(a => a.email !== me).map(fmtAddr);
    if (!to.length) to = orig.to.map(fmtAddr); // odpoveď na vlastný odoslaný mail
    let cc = [];
    if (reply_all) {
      const seen = new Set([me, ...to.map(emailOf)]);
      cc = [...orig.to, ...orig.cc].filter(a => !seen.has(a.email) && (seen.add(a.email), true)).map(fmtAddr);
    }
    const subject = /^\s*(re|odp|aw|sv)\s*:/i.test(orig.subject || '') ? orig.subject : 'Re: ' + (orig.subject || '');
    return {
      orig,
      to,
      cc,
      subject,
      inReplyTo: orig.message_id || undefined,
      references: [...(orig.references || []), orig.message_id].filter(Boolean),
      quoteText: quote ? quoteBlock(orig) : '',
    };
  }

  decodeAttachments(list) {
    let total = 0;
    return (list || []).map((a, i) => {
      if (!a || !a.content_base64) throw new MailError(`Príloha ${i + 1} nemá content_base64.`, 'invalid_argument');
      const content = Buffer.from(String(a.content_base64), 'base64');
      total += content.length;
      if (total > config.maxAttachmentBytes) throw new MailError('Prílohy sú príliš veľké.', 'invalid_argument');
      return { filename: a.filename || `priloha-${i + 1}`, content, contentType: a.content_type || undefined };
    });
  }

  async buildRaw(opts, { keepBcc = false } = {}) {
    const node = new MailComposer(opts).compile();
    node.keepBcc = keepBcc;
    return node.build();
  }

  // Uloží koncept do Konceptov (Apple Mail ho zobrazí na Macu aj iPhone). Neodosiela.
  async saveDraft({ to, cc, bcc, subject, body, reply_to_id, reply_to_message_id, mailbox = 'INBOX', reply_all = false, signature = true, quote = false }) {
    if (!body || !String(body).trim()) throw new MailError('Koncept nemá text.', 'invalid_argument');
    const drafts = await this.specialMailbox('drafts');
    let ctx = null;
    if (reply_to_id || reply_to_message_id) ctx = await this.replyContext({ reply_to_id, reply_to_message_id, mailbox, reply_all, quote });

    const toList = cleanList(to).length ? cleanList(to) : (ctx?.to || []);
    const ccList = cleanList(cc).length ? cleanList(cc) : (ctx?.cc || []);
    const finalSubject = subject || ctx?.subject || '';
    const text = withSignature(body, this.acc.signature, signature) + (ctx?.quoteText || '');

    const raw = await this.buildRaw({
      from: this.fromHeader(), to: toList, cc: ccList, bcc: cleanList(bcc), subject: finalSubject, text,
      inReplyTo: ctx?.inReplyTo, references: ctx?.references, date: new Date(),
      messageId: `<${crypto.randomUUID()}@${this.acc.email.split('@')[1]}>`,
    }, { keepBcc: true });

    const res = await this.withClient(c => c.append(drafts, raw, ['\\Draft', '\\Seen']));
    return { account: this.id, saved: true, mailbox: drafts, id: res?.uid ?? null, to: toList, cc: ccList, subject: finalSubject, in_reply_to: ctx?.inReplyTo || null };
  }

  // ----- odosielanie -----

  // Overí, či sa smie odoslať, a rezervuje miesto v hodinovom limite. Volá sa synchrónne tesne pred
  // odoslaním (bez await medzi kontrolou a rezerváciou), takže súbežné odoslania limit neobídu.
  // Vráti rezerváciu, ktorú treba pri neúspechu uvoľniť cez releaseSendSlot().
  reserveSendSlot(recipientCount) {
    this.requirePassword();
    if (!this.acc.canSend) throw new MailError(`[${this.id}] Odosielanie nie je pre tento účet zapnuté (chýba smtp v accounts.json).`, 'send_disabled');
    if (!recipientCount) throw new MailError('Chýba príjemca.', 'invalid_argument');
    if (recipientCount > 50) throw new MailError('Najviac 50 príjemcov na jeden mail.', 'invalid_argument');
    const hourAgo = Date.now() - 3600 * 1000;
    this.sendLog = this.sendLog.filter(t => t.at > hourAgo);
    if (this.sendLog.length >= config.sendLimitPerHour) {
      throw new MailError(`[${this.id}] Dosiahnutý limit ${config.sendLimitPerHour} odoslaných mailov za hodinu (SEND_LIMIT_PER_HOUR).`, 'rate_limited');
    }
    const slot = { at: Date.now() };
    this.sendLog.push(slot);
    return slot;
  }

  releaseSendSlot(slot) {
    const i = this.sendLog.indexOf(slot);
    if (i >= 0) this.sendLog.splice(i, 1);
  }

  async deliver(opts) {
    const recipients = envelopeAddresses([...cleanList(opts.to), ...cleanList(opts.cc), ...cleanList(opts.bcc)]);
    const slot = this.reserveSendSlot(recipients.length);
    const messageId = opts.messageId || `<${crypto.randomUUID()}@${this.acc.email.split('@')[1]}>`;
    const date = opts.date || new Date();
    const full = { ...opts, from: this.fromHeader(), messageId, date };

    let info;
    try {
      info = await this.transport.sendMail({ ...full, envelope: { from: this.acc.email, to: recipients } });
    } catch (err) {
      this.releaseSendSlot(slot);
      throw new MailError(`[${this.id}] SMTP server mail neprijal: ${err.message}`, 'send_failed');
    }
    slot.at = Date.now();
    log(`[${this.id}] odoslané ${messageId} -> ${recipients.length} príjemcov`);

    let savedTo = null;
    let saveError = null;
    if (this.acc.saveSent) {
      try {
        const sent = await this.specialMailbox('sent');
        const raw = await this.buildRaw(full, { keepBcc: true });
        await this.withClient(c => c.append(sent, raw, ['\\Seen']));
        savedTo = sent;
      } catch (err) {
        saveError = err.message;
      }
    }
    return {
      account: this.id,
      sent: true,
      message_id: messageId,
      accepted: info.accepted || [],
      rejected: info.rejected || [],
      saved_to_sent: savedTo,
      save_sent_error: saveError,
      mail_url: mailUrl(messageId),
    };
  }

  async sendEmail({ to, cc, bcc, subject, body, html, reply_to_id, reply_to_message_id, mailbox = 'INBOX', reply_all = false, signature = true, quote = true, attachments }) {
    if (!body || !String(body).trim()) throw new MailError('Mail nemá text.', 'invalid_argument');
    let ctx = null;
    if (reply_to_id || reply_to_message_id) ctx = await this.replyContext({ reply_to_id, reply_to_message_id, mailbox, reply_all, quote });
    const toList = cleanList(to).length ? cleanList(to) : (ctx?.to || []);
    const ccList = cleanList(cc).length ? cleanList(cc) : (ctx?.cc || []);
    const finalSubject = subject || ctx?.subject || '';
    if (!finalSubject) throw new MailError('Chýba predmet.', 'invalid_argument');

    const result = await this.deliver({
      to: toList, cc: ccList, bcc: cleanList(bcc), subject: finalSubject,
      text: withSignature(body, this.acc.signature, signature) + (ctx?.quoteText || ''),
      html: html || undefined,
      inReplyTo: ctx?.inReplyTo, references: ctx?.references,
      attachments: this.decodeAttachments(attachments),
    });
    if (ctx) {
      // pôvodný mail tam, kde sa naozaj našiel (pri message_id to môže byť napr. archív)
      const { id: origId, mailbox: origBox } = ctx.orig;
      await this.markEmails({ ids: [origId], mailbox: origBox, answered: true }).catch(() => {});
      result.replied_to = { id: origId, mailbox: origBox, message_id: ctx.orig.message_id };
    }
    return { ...result, to: toList, cc: ccList, subject: finalSubject };
  }

  async forwardEmail({ id, message_id, mailbox = 'INBOX', to, cc, bcc, note = '', include_attachments = true, signature = true }) {
    const orig = await this.resolveOne({ id, message_id, mailbox }, { max_chars: 100000, withContent: include_attachments });
    const header = [
      '---------- Preposlaná správa ----------',
      `Od: ${orig.from ? fmtAddr(orig.from) : ''}`,
      `Dátum: ${orig.date ? new Date(orig.date).toLocaleString('sk-SK', { timeZone: 'Europe/Bratislava' }) : ''}`,
      `Predmet: ${orig.subject || ''}`,
      `Komu: ${orig.to.map(fmtAddr).join(', ')}`,
      orig.cc.length ? `Kópia: ${orig.cc.map(fmtAddr).join(', ')}` : null,
    ].filter(Boolean).join('\n');
    const intro = note ? withSignature(note, this.acc.signature, signature) + '\n\n' : '';
    let attachments = [];
    if (include_attachments && orig._parsed) {
      let total = 0;
      attachments = (orig._parsed.attachments || []).map(a => {
        total += a.size || a.content?.length || 0;
        return { filename: a.filename, content: a.content, contentType: a.contentType, cid: a.cid || undefined };
      });
      if (total > config.maxAttachmentBytes) throw new MailError('Prílohy pôvodného mailu sú príliš veľké na preposlanie.', 'invalid_argument');
    }
    const subject = /^\s*(fwd?|pd)\s*:/i.test(orig.subject || '') ? orig.subject : 'Fwd: ' + (orig.subject || '');
    const result = await this.deliver({
      to: cleanList(to), cc: cleanList(cc), bcc: cleanList(bcc), subject,
      text: intro + header + '\n\n' + (orig.body || ''),
      references: [...(orig.references || []), orig.message_id].filter(Boolean),
      attachments,
    });
    return { ...result, forwarded: { id: orig.id, mailbox: orig.mailbox, message_id: orig.message_id }, subject, attachments: attachments.length };
  }

  // Odošle existujúci koncept z Konceptov a koncept potom odstráni (ako Apple Mail).
  async sendDraft({ id }) {
    const uid = parseUid(id);
    if (!uid) throw new MailError('Zadaj platné id konceptu.', 'invalid_argument');
    const drafts = await this.specialMailbox('drafts');
    const d = await this.getOne(uid, drafts, { max_chars: 200000, withContent: true });
    const p = d._parsed;
    const list = v => addrList(v?.value).map(fmtAddr);
    const result = await this.deliver({
      to: list(p.to), cc: list(p.cc), bcc: list(p.bcc),
      subject: p.subject || '',
      text: p.text || undefined,
      html: p.html || undefined,
      inReplyTo: p.inReplyTo || undefined,
      references: p.references || undefined,
      attachments: (p.attachments || []).map(a => ({ filename: a.filename, content: a.content, contentType: a.contentType, cid: a.cid || undefined })),
    });
    // Jediné povolené trvalé zmazanie: práve odoslaný koncept. Len cez UID EXPUNGE (UIDPLUS),
    // obyčajný EXPUNGE by zmazal aj všetky ostatné maily označené \Deleted v Konceptoch.
    let draftRemoved = false;
    let draftRemoveError = null;
    try {
      await this.withMailbox(drafts, { readOnly: false, retry: false }, async c => {
        if (!hasCapability(c, 'UIDPLUS')) throw new MailError('IMAP server nepodporuje UIDPLUS, koncept som nechal v Konceptoch.', 'unsupported');
        if (!(await c.messageDelete(String(uid), { uid: true }))) throw new MailError('Koncept sa nepodarilo odstrániť.', 'delete_failed');
      });
      draftRemoved = true;
    } catch (err) { draftRemoveError = err.message; /* koncept ostane, mail je však odoslaný */ }
    if (p.inReplyTo) {
      // označ pôvodný mail v INBOX ako zodpovedaný, ak ho nájdeme
      try {
        await this.withMailbox('INBOX', { readOnly: false, retry: false }, async c => {
          const found = await c.search({ header: { 'message-id': p.inReplyTo } }, { uid: true });
          if (found?.length) await c.messageFlagsAdd(found.join(','), ['\\Answered'], { uid: true });
        });
      } catch { /* nevadí */ }
    }
    return { ...result, draft_removed: draftRemoved, draft_remove_error: draftRemoveError, subject: p.subject || '' };
  }

  async health() {
    const out = { account: this.id, email: this.acc.email };
    if (!this.hasPassword()) return { ...out, imap: 'not_configured', smtp: 'not_configured' };
    try {
      await this.withClient(c => c.noop());
      out.imap = 'ok';
    } catch (err) {
      out.imap = 'error'; out.imap_error = err.message;
    }
    if (this.transport) {
      try { await this.transport.verify(); out.smtp = 'ok'; } catch (err) { out.smtp = 'error'; out.smtp_error = err.message; }
    } else out.smtp = 'disabled';
    return out;
  }
}

// ---------- všetky účty ----------

export class Accounts {
  constructor(list) {
    this.map = new Map(list.map(a => [a.id, new Account(a)]));
  }
  get defaultId() { return config.defaultAccount; }
  all() { return [...this.map.values()]; }
  get(idOrEmail) {
    if (!idOrEmail) return this.map.get(config.defaultAccount);
    const key = String(idOrEmail).trim().toLowerCase();
    const acc = this.map.get(key) || this.all().find(a => a.acc.email === key);
    if (!acc) throw new MailError(`Účet "${idOrEmail}" neexistuje. Dostupné: ${[...this.map.keys()].join(', ')}`, 'unknown_account');
    return acc;
  }
  // Pohľad len na vybrané účty (pre pripojenie, ktoré má prístup len k niektorým schránkam).
  // Predvolený je config.defaultAccount, ak je medzi nimi, inak prvý povolený. Účty (a ich IMAP spojenia) sú zdieľané.
  subset(ids) {
    const allowed = new Set(ids);
    const list = this.all().filter(a => allowed.has(a.id));
    const defaultId = allowed.has(config.defaultAccount) ? config.defaultAccount : list[0]?.id;
    return {
      defaultId,
      all: () => list,
      get(idOrEmail) {
        const key = idOrEmail ? String(idOrEmail).trim().toLowerCase() : defaultId;
        const acc = list.find(a => a.id === key || a.acc.email === key);
        if (!acc) {
          throw new MailError(`Účet "${idOrEmail ?? ''}" neexistuje alebo k nemu toto pripojenie nemá prístup. Dostupné: ${list.map(a => a.id).join(', ') || 'žiadne'}`, 'unknown_account');
        }
        return acc;
      },
    };
  }
  async closeAll() { await Promise.all(this.all().map(a => a.close().catch(() => {}))); }
}
