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
// do schránky nič nezapíše (MailError read_only).

import { Account, Accounts, ConnectionPool, mailOptions, mailUrl } from './mail.js';
import { normalizeAccounts, assignAccountIds } from './account-config.js';

export { Account, Accounts, ConnectionPool, mailOptions, mailUrl, normalizeAccounts, assignAccountIds };
export { MailError } from './errors.js';
// obsah prílohy z bufferu (to isté, čo robí Account.getAttachment po stiahnutí prílohy z IMAP)
export { readAttachment, detectKind } from './attachments.js';

// rawAccounts: zoznam účtov v tvare ACCOUNTS_JSON (pole alebo { accounts: [...] }); kontrola a id ako na serveri.
// options (všetko nepovinné):
//   getPassword(accountId, kind, email) -> heslo ('' = nie je), synchrónne; kind je imap alebo smtp.
//                        Heslo v konfigurácii účtu (imap.password) má prednosť. Predvolene žiadne.
//   log(...args)         predvolene console.log('[mail]', ...)
//   sendLimitPerHour     odoslaných mailov za hodinu na účet (predvolene 40, 0 = nič)
//   maxAttachmentBytes   prílohy odosielaného mailu spolu (predvolene 20 MB)
//   defaultAccount       id alebo adresa (predvolene prvý účet)
//   idleCloseMs          nečinné IMAP spojenie sa zavrie po (predvolene 90 000 ms)
//   maxConnections       najviac súčasne otvorených IMAP spojení pre všetky účty (predvolene bez obmedzenia)
//   setupHint            text doplnený do chyby not_configured (chýba heslo)
//   env                  odkiaľ brať heslá zadané cez password_env (predvolene process.env, číta sa pri volaní)
export function createAccounts(rawAccounts, options = {}) {
  const list = Array.isArray(rawAccounts) ? rawAccounts : rawAccounts?.accounts;
  const { env, ...rest } = options || {};
  return new Accounts(normalizeAccounts(list, env ? { env } : {}), rest);
}
