// Vlákno na čítanie jednej prílohy (spúšťa ho attachments.js s limitom času a pamäte).
// Poškodený alebo zámerne škodlivý súbor tak nezablokuje ani nezhodí server.

import { parentPort, workerData } from 'node:worker_threads';
import { extractText } from './attachments.js';
import { MailError } from './errors.js';

const { kind, data, opts } = workerData;
try {
  const result = await extractText(kind, Buffer.from(data.buffer, data.byteOffset, data.byteLength), opts);
  // PDF vráti aj obsah (bez kopírovania): strany bez textu sa potom prevedú na obrázky
  if (kind === 'pdf') parentPort.postMessage({ result, data }, [data.buffer]);
  else parentPort.postMessage({ result });
} catch (err) {
  if (err instanceof MailError) parentPort.postMessage({ error: { message: err.message, code: err.code } });
  else {
    console.error('[prílohy] chyba pri čítaní prílohy:', err?.name || 'Error', String(err?.message || err).slice(0, 300));
    parentPort.postMessage({ error: { message: 'Prílohu sa nepodarilo prečítať (poškodený alebo nepodporovaný súbor).', code: 'invalid_file' } });
  }
}
