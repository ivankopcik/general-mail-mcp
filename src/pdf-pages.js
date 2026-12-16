// Samostatný proces: prevedie strany PDF (naskenované dokumenty, strany bez textu) na obrázky JPEG.
// Spúšťa ho attachments.js (renderPdfPages) pre každé volanie zvlášť a po odpovedi skončí.
// JPEG kóduje jpeg-js (čistý JavaScript): sharp by tu zabral ďalších ~50 MB pamäte.
//
// Vykresľuje PDFium (knižnica z prehliadača Chrome, ako WebAssembly), ktorý potrebuje o polovicu menej
// pamäte ako PDF.js (strana A4 v 300 DPI okolo 170 MB, veľmi veľké skeny číta rovno zmenšené). Pamäť
// WebAssembly však nemá strop, preto beží v samostatnom procese s najvyšším oom_score_adj: keby PDF zabralo
// priveľa pamäte, limit kontajnera ukončí tento proces, nie server. Nedostane premenné prostredia (heslá) servera.

import fs from 'node:fs';

// pri nedostatku pamäte v kontajneri ukonči najprv tento proces (zvýšiť si hodnotu smie každý proces)
try { fs.writeFileSync('/proc/self/oom_score_adj', '1000'); } catch {}

class PageError extends Error {
  constructor(message, code) { super(message); this.code = code; }
}

const send = msg => new Promise(resolve => process.send(msg, resolve));

// data: obsah PDF, from: prvá strana (od 1), count: najviac strán, maxSide: dlhšia strana obrázka v px,
// maxBytes: najviac bajtov obrázkov spolu (aspoň jedna strana vždy), quality: kvalita JPEG.
async function render({ data, from, count, maxSide, maxBytes, quality }) {
  const { PDFiumLibrary } = await import('@hyzyla/pdfium');
  const jpeg = (await import('jpeg-js')).default;
  const lib = await PDFiumLibrary.init();
  let doc;
  try {
    doc = await lib.loadDocument(data);
  } catch (err) {
    if (/password|security/i.test(err?.message)) throw new PageError('PDF je chránené heslom.', 'unsupported');
    throw new PageError('PDF sa nepodarilo otvoriť (poškodený súbor?).', 'invalid_file');
  }
  const total = doc.getPageCount();
  if (from > total) throw new PageError(`PDF má ${total} ${total === 1 ? 'stranu' : total < 5 ? 'strany' : 'strán'}, strana ${from} v ňom nie je.`, 'invalid_argument');
  const images = [];
  const failed = [];
  let bytes = 0;
  let n = from;
  for (; n <= total && n < from + count; n++) {
    const page = doc.getPage(n - 1);
    let img = null;
    try {
      const { originalWidth: w, originalHeight: h } = page.getOriginalSize();
      // dlhšia strana na maxSide px; z extrémne malej strany nerobíme obrovské zväčšenie
      const scale = Math.min(maxSide / Math.max(w, h, 1), 20);
      // bitmapa RGBA na bielom pozadí
      const r = await page.render({ scale, render: 'bitmap', renderFormFields: true });
      img = { page: n, width: r.width, height: r.height, data: jpeg.encode({ data: r.data, width: r.width, height: r.height }, quality).data };
    } catch {
      failed.push(n);
    } finally {
      try { page.close(); } catch {}
    }
    if (!img) continue;
    if (images.length && bytes + img.data.length > maxBytes) break; // táto strana pôjde v ďalšom volaní
    bytes += img.data.length;
    images.push(img);
  }
  return { total, images, failed, next: n <= total ? n : null };
}

process.on('disconnect', () => process.exit(0)); // server skončil
process.once('message', async msg => {
  let reply;
  try {
    reply = { result: await render(msg) };
  } catch (err) {
    reply = err instanceof PageError
      ? { error: { message: err.message, code: err.code } }
      : { error: { message: 'Strany PDF sa nepodarilo previesť na obrázky.', code: 'invalid_file' } };
  }
  await send(reply);
  process.exit(0);
});
