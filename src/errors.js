// Chyba s kódom, ktorý sa vráti klientovi (a zapíše do logu), napr. not_found, invalid_argument, unsupported.
// Samostatný súbor, aby ju vedeli použiť aj moduly bez závislosti na konfigurácii (napr. vlákno na čítanie príloh).

export class MailError extends Error {
  constructor(message, code = 'mail_error') { super(message); this.code = code; }
}
