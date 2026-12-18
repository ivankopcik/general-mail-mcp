// Účty pre samostatný server: nastavenia z premenných prostredia (config.js), heslá aj zo stránky /setup (secrets.js).

import { config } from './config.js';
import { getPassword } from './secrets.js';
import { Accounts } from './mail.js';

export function serverAccounts(list = config.accounts) {
  return new Accounts(list, {
    getPassword,
    log: (...a) => { if (config.logLevel !== 'silent') console.log('[mail]', ...a); },
    sendLimitPerHour: config.sendLimitPerHour,
    maxAttachmentBytes: config.maxAttachmentBytes,
    defaultAccount: config.defaultAccount,
    setupHint: `Otvor ${config.publicUrl}/setup`,
  });
}
