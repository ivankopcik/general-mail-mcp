// Knižnica: prístup k IMAP/SMTP schránkam bez servera (bez HTTP, OAuth, /setup a premenných prostredia).
// Import nič nespúšťa: nečíta premenné prostredia ani súbory, nespúšťa server ani časovače a pri chybe
// nevolá process.exit (chyba konfigurácie je výnimka MailError s kódom invalid_config).
//
//   import { createAccounts } from 'fbc-mail-mcp/lib';
//   const accounts = createAccounts(rawAccounts, { getPassword: (id, kind, email) => heslo, maxConnections: 5 });
//   const r = await accounts.get('predajna-1').fetchNew({ mailbox: 'INBOX', uidValidity, afterUid });
//   await accounts.closeAll();
//
// Pravidlá ako na serveri: žiadne trvalé mazanie, čítanie neoznačí mail ako prečítaný, účet s access "read"
// do schránky nič nezapíše (MailError read_only). Platí to pre metódy Account a Accounts; getClient() a withClient()
// dávajú surové IMAP spojenie bez týchto kontrol a mimo knižnice sa nemajú používať.
// closeAll() je koniec práce: inštancia sa potom už nedá použiť (MailError closed).

import { Account, Accounts, ConnectionPool, mailOptions, mailUrl } from './mail.js';
import { normalizeAccounts, assignAccountIds } from './account-config.js';
import { readAttachment as readAttachmentInPlace } from './attachments.js';
import { MailError } from './errors.js';

export { Account, Accounts, ConnectionPool, mailOptions, mailUrl, normalizeAccounts, assignAccountIds, MailError };
export { detectKind } from './attachments.js';

// Obsah prílohy z bufferu (to isté, čo robí Account.getAttachment po stiahnutí prílohy z IMAP):
// file = { content: Buffer | Uint8Array | ArrayBuffer, filename, contentType, charset }, opts = { offset, max_chars, page }.
// Číta z kópie: vnútorná funkcia presúva dáta do vlákna, takže pôvodný buffer by ostal prázdny.
export function readAttachment(file, opts) {
  const src = file?.content instanceof ArrayBuffer ? new Uint8Array(file.content) : file?.content;
  if (!src || typeof src.length !== 'number') return Promise.reject(new MailError('Príloha nemá obsah (content).', 'invalid_argument'));
  const content = Buffer.alloc(src.length);
  content.set(src);
  return readAttachmentInPlace({ ...file, content }, opts);
}

// rawAccounts: zoznam účtov v tvare ACCOUNTS_JSON (pole alebo { accounts: [...] }); kontrola a id ako na serveri.
// options (všetko nepovinné):
//   getPassword(accountId, kind, email) -> heslo ('' = nie je), synchrónne; kind je imap alebo smtp.
//                        Heslo v konfigurácii účtu (imap.password) má prednosť. Predvolene žiadne.
//   log(...args)         predvolene console.log('[mail]', ...)
//   sendLimitPerHour     odoslaných mailov za hodinu na účet (predvolene 40, 0 = nič)
//   maxAttachmentBytes   prílohy odosielaného mailu spolu (predvolene 20 MB)
//   defaultAccount       id alebo adresa (predvolene prvý účet)
//   idleCloseMs          nečinné IMAP spojenie sa zavrie po (predvolene 90 000 ms, najviac 2^31-1)
//   maxConnections       najviac súčasne otvorených IMAP spojení pre všetky účty (predvolene bez obmedzenia)
//   setupHint            text doplnený do chyby not_configured (chýba heslo)
//   env                  odkiaľ brať heslá zadané cez password_env (predvolene process.env, číta sa pri volaní)
export function createAccounts(rawAccounts, options = {}) {
  const list = Array.isArray(rawAccounts) ? rawAccounts : rawAccounts?.accounts;
  const { env, ...rest } = options || {};
  return new Accounts(normalizeAccounts(list, env ? { env } : {}), rest);
}
