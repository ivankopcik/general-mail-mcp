// Čítanie obsahu príloh (nástroj get_attachment): z dokumentov vytiahne text, obrázky zmenší.
// Prílohu môže poslať ktokoľvek, preto:
// - dokumenty sa čítajú v samostatnom vlákne s limitom času a pamäte (attachments-worker.js),
//   takže poškodený alebo zámerne škodlivý súbor nezablokuje ani nezhodí server,
// - ZIP (docx, xlsx, pptx, odt, …) sa rozbaľuje s limitom veľkosti (ochrana pred "zip bombou"),
// - PDF sa číta bez spúšťania kódu z PDF (isEvalSupported: false), obrázky s limitom počtu pixelov,
// - strany PDF bez textu (skeny) prevedie na obrázky samostatný proces (pdf-pages.js) s limitom času;
//   keby PDF zabralo priveľa pamäte, ukončí sa ten proces, nie server.
// Nič sa neukladá na disk.

import path from 'node:path';
import zlib from 'node:zlib';
import { fork } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { Worker } from 'node:worker_threads';
import { MailError } from './errors.js';

// Limity sú nastavené pre kontajner s 384 MB pamäte (server sám bežne zaberá okolo 100 MB).
const MAX_ZIP_ENTRY_BYTES = 25 * 1024 * 1024;
const MAX_ZIP_TOTAL_BYTES = 60 * 1024 * 1024;
const WORKER_TIMEOUT_MS = 45 * 1000;
const WORKER_HEAP_MB = 128;
const IMAGE_MAX_SIDE = 1568;                   // Claude väčšie obrázky aj tak zmenšuje na ~1568 px
const IMAGE_MAX_BYTES = 3.5 * 1024 * 1024;     // Claude berie obrázok do 5 MB v base64
const IMAGE_MAX_PIXELS = 50_000_000;           // 50 Mpx: fotky z mobilov prejdú
const MAX_COLS = 500;
const PDF_IMAGE_PAGES = 3;                     // strán PDF ako obrázky na jedno volanie (každá ~2 300 tokenov)
const PDF_IMAGES_MAX_BYTES = 3 * 1024 * 1024;  // obrázky strán spolu na jedno volanie (strana býva 150–500 kB)
const PDF_MIN_PAGE_CHARS = 20;                 // strana s menej znakmi (bez medzier) je bez textu, asi sken

const unsupported = msg => new MailError(msg, 'unsupported');
const invalidFile = msg => new MailError(msg, 'invalid_file');

// ---------- druh prílohy ----------

const KIND_BY_EXT = {
  pdf: 'pdf',
  docx: 'zip', docm: 'zip', xlsx: 'zip', xlsm: 'zip', pptx: 'zip', odt: 'zip', ods: 'zip', odp: 'zip',
  html: 'html', htm: 'html', eml: 'eml',
  txt: 'text', csv: 'text', tsv: 'text', md: 'text', json: 'text', xml: 'text', ics: 'text', vcf: 'text', log: 'text',
  svg: 'text', // SVG je XML: číta sa ako text, do knižnice na obrázky nejde (vedela by načítať externé súbory)
  jpg: 'image', jpeg: 'image', png: 'image', gif: 'image', webp: 'image', tif: 'image', tiff: 'image',
  heic: 'image', heif: 'image', avif: 'image',
  doc: 'ole', xls: 'ole', ppt: 'ole', msg: 'ole',
};

function sniffImageMime(buf) {
  if (buf.length < 12) return null;
  if (buf[0] === 0xff && buf[1] === 0xd8 && buf[2] === 0xff) return 'image/jpeg';
  if (buf.readUInt32BE(0) === 0x89504e47) return 'image/png';
  if (buf.toString('latin1', 0, 4) === 'GIF8') return 'image/gif';
  if (buf.toString('latin1', 0, 4) === 'RIFF' && buf.toString('latin1', 8, 12) === 'WEBP') return 'image/webp';
  return null;
}

// Podľa obsahu súboru (spoľahlivejšie, typ v maile býva aj application/octet-stream), potom podľa prípony a typu.
export function detectKind(buf, contentType = '', filename = '') {
  if (buf.toString('latin1', 0, 5) === '%PDF-') return 'pdf';
  if (buf.length >= 8 && buf.readUInt32BE(0) === 0xd0cf11e0 && buf.readUInt32BE(4) === 0xa1b11ae1) return 'ole';
  if (sniffImageMime(buf)) return 'image';
  if (buf.toString('latin1', 0, 4) === 'PK\x03\x04') return 'zip';
  const ext = (/\.([a-z0-9]{1,5})$/i.exec(String(filename || ''))?.[1] || '').toLowerCase();
  if (KIND_BY_EXT[ext]) return KIND_BY_EXT[ext];
  const ct = String(contentType || '').toLowerCase().split(';')[0].trim();
  if (ct === 'application/pdf') return 'pdf';
  if (ct === 'text/html') return 'html';
  if (ct === 'message/rfc822') return 'eml';
  if (ct === 'image/svg+xml') return 'text';
  if (ct.startsWith('image/')) return 'image';
  if (ct.startsWith('text/') || ['application/json', 'application/xml', 'application/csv'].includes(ct)) return 'text';
  return 'unknown';
}

// ---------- text ----------

// Text v neznámom kódovaní: BOM, deklarovaná znaková sada, UTF-8, inak staré slovenské kódovanie z Windows.
export function decodeText(buf, charset) {
  if (buf[0] === 0xef && buf[1] === 0xbb && buf[2] === 0xbf) return buf.toString('utf8', 3);
  if (buf[0] === 0xff && buf[1] === 0xfe) return new TextDecoder('utf-16le').decode(buf.subarray(2));
  if (buf[0] === 0xfe && buf[1] === 0xff) return new TextDecoder('utf-16be').decode(buf.subarray(2));
  for (const cs of [charset, 'utf-8']) {
    if (!cs) continue;
    try { return new TextDecoder(cs, { fatal: true }).decode(buf); } catch {}
  }
  try { return new TextDecoder('windows-1250').decode(buf); } catch { return buf.toString('latin1'); }
}

const ENTITIES = { lt: '<', gt: '>', amp: '&', quot: '"', apos: "'" };
function xmlText(s) {
  return String(s ?? '').replace(/&(#x[0-9a-f]+|#[0-9]+|[a-z]+);/gi, (m, e) => {
    if (e[0] !== '#') return ENTITIES[e.toLowerCase()] ?? m;
    const n = e[1] === 'x' || e[1] === 'X' ? parseInt(e.slice(2), 16) : parseInt(e.slice(1), 10);
    return Number.isInteger(n) && n > 0 && n <= 0x10ffff && !(n >= 0xd800 && n <= 0xdfff) ? String.fromCodePoint(n) : '';
  });
}

function attr(tag, name) {
  const m = new RegExp(`\\s${name}=(?:"([^"]*)"|'([^']*)')`).exec(tag);
  return m ? xmlText(m[1] ?? m[2]) : null;
}

// ---------- ZIP (docx, xlsx, pptx, odt, ods, odp) ----------

// Čítačka ZIP s limitom veľkosti rozbalených dát. Podporuje len to, čo používajú kancelárske dokumenty
// (bez kompresie a deflate, bez ZIP64 a šifrovania).
export function readZip(buf, { maxEntryBytes = MAX_ZIP_ENTRY_BYTES, maxTotalBytes = MAX_ZIP_TOTAL_BYTES } = {}) {
  const broken = () => invalidFile('Súbor je poškodený (neplatný ZIP).');
  let eocd = -1;
  for (let i = buf.length - 22; i >= Math.max(0, buf.length - 22 - 65535); i--) {
    if (buf.readUInt32LE(i) === 0x06054b50) { eocd = i; break; }
  }
  if (eocd < 0) throw broken();
  const count = buf.readUInt16LE(eocd + 10);
  let p = buf.readUInt32LE(eocd + 16);
  if (count === 0xffff || p === 0xffffffff) throw unsupported('Veľký ZIP (ZIP64) neviem prečítať.');
  const entries = new Map();
  for (let n = 0; n < count; n++) {
    if (p + 46 > buf.length || buf.readUInt32LE(p) !== 0x02014b50) throw broken();
    const nameLen = buf.readUInt16LE(p + 28);
    entries.set(buf.toString('utf8', p + 46, p + 46 + nameLen), {
      flags: buf.readUInt16LE(p + 8), method: buf.readUInt16LE(p + 10),
      csize: buf.readUInt32LE(p + 20), offset: buf.readUInt32LE(p + 42),
    });
    p += 46 + nameLen + buf.readUInt16LE(p + 30) + buf.readUInt16LE(p + 32);
  }
  let total = 0;
  const tooLarge = () => new MailError('Príloha je po rozbalení priveľká na prečítanie.', 'too_large');
  return {
    has: name => entries.has(name),
    read(name) {
      const e = name ? entries.get(name) : null;
      if (!e) return null;
      if (e.flags & 1) throw unsupported('Dokument je chránený heslom.');
      const o = e.offset;
      if (o + 30 > buf.length || buf.readUInt32LE(o) !== 0x04034b50) throw broken();
      const start = o + 30 + buf.readUInt16LE(o + 26) + buf.readUInt16LE(o + 28);
      const data = buf.subarray(start, start + e.csize);
      if (data.length < e.csize) throw broken();
      const limit = Math.min(maxEntryBytes, maxTotalBytes - total);
      if (limit <= 0) throw tooLarge();
      let out;
      if (e.method === 0) out = data;
      else if (e.method === 8) {
        try { out = zlib.inflateRawSync(data, { maxOutputLength: limit }); }
        catch (err) { throw err.code === 'ERR_BUFFER_TOO_LARGE' ? tooLarge() : broken(); }
      } else throw unsupported('Neznámy spôsob kompresie v ZIP.');
      if (out.length > limit) throw tooLarge();
      total += out.length;
      return out;
    },
  };
}

const zipText = (zip, name) => zip.read(name)?.toString('utf8') ?? null;

// Vzťahy časti dokumentu (Office Open XML): <priečinok>/_rels/<súbor>.rels, ciele sú relatívne k priečinku.
function relsOf(zip, partPath) {
  const dir = path.posix.dirname(partPath);
  const xml = zipText(zip, path.posix.join(dir, '_rels', path.posix.basename(partPath) + '.rels')) || '';
  const out = [];
  for (const m of xml.matchAll(/<Relationship\b[^>]*>/g)) {
    const target = attr(m[0], 'Target');
    if (!target || attr(m[0], 'TargetMode') === 'External') continue;
    out.push({
      id: attr(m[0], 'Id'), type: attr(m[0], 'Type') || '',
      target: target.startsWith('/') ? target.slice(1) : path.posix.normalize(path.posix.join(dir, target)),
    });
  }
  return out;
}

function officeText(zip) {
  const mime = zip.read('mimetype')?.toString('latin1').trim() || '';
  const odf = /^application\/vnd\.oasis\.opendocument\.(text|spreadsheet|presentation)/.exec(mime);
  if (odf) {
    const format = { text: 'odt', spreadsheet: 'ods', presentation: 'odp' }[odf[1]];
    return { format, text: odfText(zip, format) };
  }
  const main = relsOf(zip, '').find(r => r.type.endsWith('/officeDocument'))?.target || '';
  if (main.startsWith('word/') || (!main && zip.has('word/document.xml'))) return { format: 'docx', text: docxText(zip, main || 'word/document.xml') };
  if (main.startsWith('xl/') || (!main && zip.has('xl/workbook.xml'))) return { format: 'xlsx', text: xlsxText(zip, main || 'xl/workbook.xml') };
  if (main.startsWith('ppt/') || (!main && zip.has('ppt/presentation.xml'))) return { format: 'pptx', text: pptxText(zip, main || 'ppt/presentation.xml') };
  throw unsupported('ZIP archív (alebo iný súbor v ZIP než dokument Office či OpenDocument) neviem prečítať.');
}

// Word: odseky na riadky, bunky tabuľky oddelené " | ", riadok tabuľky na riadok.
// Vymazaný text (sledovanie zmien) a kódy polí sa vynechajú, náhradné kópie textových polí (mc:Fallback) tiež.
function docxText(zip, docPath) {
  let xml = zipText(zip, docPath);
  if (xml == null) throw invalidFile('V dokumente Word chýba text.');
  xml = xml.replace(/<mc:Fallback\b[\s\S]*?<\/mc:Fallback>/g, '');
  let out = '';
  let cell = 0;
  const re = /<w:t(?:\s[^>]*)?>([\s\S]*?)<\/w:t>|<w:tab\/>|<w:(?:br|cr)\b[^>]*\/>|<w:noBreakHyphen\/>|<w:tc(?:\s[^>]*)?>|<\/w:(?:p|tc|tr)>/g;
  for (const m of xml.matchAll(re)) {
    if (m[1] !== undefined) { out += xmlText(m[1]); continue; }
    const t = m[0];
    if (t === '<w:tab/>') out += '\t';
    else if (t === '<w:noBreakHyphen/>') out += '-';
    else if (t.startsWith('<w:br') || t.startsWith('<w:cr')) out += '\n';
    else if (t.startsWith('<w:tc')) cell++;
    else if (t === '</w:tc>') { cell = Math.max(0, cell - 1); out = out.replace(/ +$/, '') + ' | '; }
    else if (t === '</w:tr>') out += '\n';
    else if (t === '</w:p>') out += cell ? ' ' : '\n';
  }
  return out.replace(/(?: \| )+\n/g, '\n');
}

// Excel: každý hárok ako riadky s bunkami oddelenými tabulátorom. Dátumy podľa formátu bunky ako YYYY-MM-DD.
const BUILTIN_DATE_FORMATS = new Set([14, 15, 16, 17, 18, 19, 20, 21, 22, 27, 28, 29, 30, 31, 32, 33, 34, 35, 36, 45, 46, 47, 50, 51, 52, 53, 54, 55, 56, 57, 58]);

function xlsxDateStyles(xml) {
  const custom = new Map();
  for (const m of xml.matchAll(/<numFmt\b[^>]*>/g)) custom.set(Number(attr(m[0], 'numFmtId')), attr(m[0], 'formatCode') || '');
  const isDate = id => BUILTIN_DATE_FORMATS.has(id)
    || (custom.has(id) && /[dmyhs]/i.test(custom.get(id).replace(/"[^"]*"|\\.|\[[^\]]*\]/g, '')));
  const out = new Set();
  const xfs = /<cellXfs\b[^>]*>([\s\S]*?)<\/cellXfs>/.exec(xml)?.[1] || '';
  let i = 0;
  for (const m of xfs.matchAll(/<xf\b[^>]*>/g)) { if (isDate(Number(attr(m[0], 'numFmtId') || 0))) out.add(i); i++; }
  return out;
}

function excelDate(n, date1904) {
  if (!Number.isFinite(n) || n < 0 || n > 2958465) return String(n);
  const d = new Date(Math.round((n + (date1904 ? 1462 : 0) - 25569) * 86400) * 1000).toISOString();
  if (n < 1) return d.slice(11, 16);
  return Number.isInteger(n) ? d.slice(0, 10) : d.slice(0, 16).replace('T', ' ');
}

// text bunky so zdieľaným alebo vloženým textom: všetky <t>, bez fonetického prepisu
function runText(xml) {
  let s = '';
  for (const m of xml.replace(/<rPh\b[\s\S]*?<\/rPh>/g, '').matchAll(/<t(?:\s[^>]*)?>([\s\S]*?)<\/t>/g)) s += xmlText(m[1]);
  return s;
}

function colIndex(ref) {
  const m = /^([A-Z]+)/i.exec(ref);
  if (!m || m[1].length > 3) return -1;
  let n = 0;
  for (const ch of m[1].toUpperCase()) n = n * 26 + (ch.charCodeAt(0) - 64);
  return n - 1;
}

function xlsxText(zip, wbPath) {
  const wb = zipText(zip, wbPath);
  if (wb == null) throw invalidFile('V zošite Excel chýba zoznam hárkov.');
  const date1904 = /<workbookPr\b[^>]*\sdate1904="(?:1|true)"/.test(wb);
  const rels = relsOf(zip, wbPath);
  const byId = new Map(rels.map(r => [r.id, r.target]));
  const shared = [];
  const ss = zipText(zip, rels.find(r => r.type.endsWith('/sharedStrings'))?.target);
  if (ss) for (const m of ss.matchAll(/<si\b[^>]*>([\s\S]*?)<\/si>/g)) shared.push(runText(m[1]));
  const dateStyles = xlsxDateStyles(zipText(zip, rels.find(r => r.type.endsWith('/styles'))?.target) || '');

  const parts = [];
  for (const s of wb.matchAll(/<sheet\b[^>]*>/g)) {
    const xml = zipText(zip, byId.get(attr(s[0], 'r:id')));
    if (xml == null) continue;
    const state = attr(s[0], 'state');
    const lines = [`# Hárok: ${attr(s[0], 'name') || '?'}${state && state !== 'visible' ? ' (skrytý)' : ''}`];
    for (const r of xml.matchAll(/<row\b[^>]*?(?:\/>|>([\s\S]*?)<\/row>)/g)) {
      const cells = [];
      for (const c of (r[1] || '').matchAll(/<c\b([^>]*?)(?:\/>|>([\s\S]*?)<\/c>)/g)) {
        const a = c[1];
        const inner = c[2] || '';
        const ref = attr(a, 'r');
        const col = ref ? colIndex(ref) : cells.length;
        if (col < 0 || col >= MAX_COLS) continue;
        const t = attr(a, 't');
        const vm = /<v>([\s\S]*?)<\/v>/.exec(inner);
        const v = vm ? xmlText(vm[1]) : null;
        let val = '';
        if (t === 's') val = shared[Number(v)] ?? '';
        else if (t === 'inlineStr') val = runText(inner);
        else if (t === 'b') val = v === '1' ? 'TRUE' : 'FALSE';
        else if (v != null) val = (!t || t === 'n') && dateStyles.has(Number(attr(a, 's') || 0)) ? excelDate(Number(v), date1904) : v;
        cells[col] = val.replace(/\s*[\r\n\t]+\s*/g, ' ');
      }
      const line = Array.from(cells, x => x ?? '').join('\t').replace(/\t+$/, '');
      if (line.trim()) lines.push(line);
    }
    parts.push(lines.join('\n'));
  }
  return parts.join('\n\n');
}

// PowerPoint: text snímok v poradí prezentácie.
function pptxText(zip, presPath) {
  const pres = zipText(zip, presPath) || '';
  const byId = new Map(relsOf(zip, presPath).map(r => [r.id, r.target]));
  const parts = [];
  let i = 0;
  for (const s of pres.matchAll(/<p:sldId\b[^>]*>/g)) {
    const xml = zipText(zip, byId.get(attr(s[0], 'r:id')));
    if (xml == null) continue;
    let t = '';
    for (const m of xml.matchAll(/<a:t(?:\s[^>]*)?>([\s\S]*?)<\/a:t>|<\/a:p>|<a:br\b[^>]*\/>/g)) t += m[1] !== undefined ? xmlText(m[1]) : '\n';
    parts.push(`# Snímka ${++i}\n${t.trim()}`);
  }
  return parts.join('\n\n');
}

// OpenDocument (odt, ods, odp): odseky na riadky, tabuľky ako pri Word/Excel. Komentáre sa vynechajú.
function odfText(zip, format) {
  const xml = zipText(zip, 'content.xml');
  if (xml == null) throw invalidFile('V dokumente OpenDocument chýba obsah.');
  const body = (/<office:body\b[^>]*>([\s\S]*)<\/office:body>/.exec(xml)?.[1] ?? xml)
    .replace(/<office:annotation\b[\s\S]*?<\/office:annotation>/g, '');
  const sheet = format === 'ods';
  const sep = sheet ? '\t' : ' | ';
  let out = '';
  let cell = 0;
  for (const m of body.matchAll(/<[^>]*>|[^<]+/g)) {
    const t = m[0];
    if (t[0] !== '<') { out += xmlText(t); continue; }
    if (sheet && /^<table:table\s/.test(t)) out += `\n# Hárok: ${attr(t, 'table:name') || '?'}\n`;
    else if (/^<table:(?:covered-)?table-cell\b/.test(t)) { if (t.endsWith('/>')) out += sep; else cell++; }
    else if (/^<\/table:(?:covered-)?table-cell>/.test(t)) { cell = Math.max(0, cell - 1); out = out.replace(/ +$/, '') + sep; }
    else if (t === '</table:table-row>') out += '\n';
    else if (t === '</text:p>' || t === '</text:h>') out += cell ? ' ' : '\n';
    else if (/^<text:tab\b/.test(t)) out += '\t';
    else if (/^<text:line-break\b/.test(t)) out += '\n';
    else if (/^<text:s\b/.test(t)) out += ' '.repeat(Math.min(100, Math.max(1, Number(attr(t, 'text:c')) || 1)));
  }
  return sheet ? out.replace(/\t+\n/g, '\n') : out.replace(/(?: \| )+\n/g, '\n');
}

// ---------- PDF, HTML, mail ----------

// Číta strany, kým nemá aspoň limit znakov (pri dlhom PDF sa ďalšie časti dočítajú ďalším volaním).
// PDF.js si drží v pamäti všetko, čo z dokumentu prečítal, preto sa dlhé PDF číta po dávkach strán
// a po každej dávke sa dokument zatvorí a otvorí znova (pamäť tak nerastie s počtom strán).
const PDF_PAGES_PER_OPEN = 300;

async function pdfText(buf, limit) {
  const { getDocumentProxy } = await import('unpdf');
  const open = async () => {
    try {
      // kópia: PDF.js si dáta prevezme
      return await getDocumentProxy(new Uint8Array(buf), { isEvalSupported: false, disableFontFace: true, useSystemFonts: false, verbosity: 0 });
    } catch (err) {
      if (err?.name === 'PasswordException') throw unsupported('PDF je chránené heslom.');
      throw invalidFile('PDF sa nepodarilo otvoriť (poškodený súbor?).');
    }
  };
  let pdf = await open();
  const numPages = pdf.numPages;
  try {
    const pages = [];
    let len = 0;
    for (let i = 1; i <= numPages && len <= limit; i++) {
      if (i > 1 && (i - 1) % PDF_PAGES_PER_OPEN === 0) {
        await pdf.loadingTask.destroy().catch(() => {});
        pdf = await open();
      }
      const page = await pdf.getPage(i);
      const content = await page.getTextContent();
      page.cleanup();
      const t = content.items.map(x => (x.str ?? '') + (x.hasEOL ? '\n' : '')).join('');
      pages.push(t);
      len += t.length;
    }
    const multi = numPages > 1;
    const text = pages.map((t, i) => (multi ? `— strana ${i + 1} —\n` : '') + t.trim()).join('\n\n');
    // strany bez textu (alebo len s číslom strany či pečiatkou): asi sken, dajú sa poslať ako obrázky
    const noText = pages.map((t, i) => (t.replace(/\s+/g, '').length < PDF_MIN_PAGE_CHARS ? i + 1 : 0)).filter(Boolean);
    return { format: 'pdf', pages: numPages, text, complete: pages.length === numPages, noText, scanned: pages.length > 0 && noText.length === pages.length };
  } finally {
    await pdf.loadingTask?.destroy().catch(() => {});
  }
}

async function htmlText(html) {
  const { convert } = await import('html-to-text');
  return convert(html, {
    wordwrap: false,
    selectors: [
      { selector: 'a', options: { ignoreHref: true } }, { selector: 'img', format: 'skip' },
      ...['h1', 'h2', 'h3', 'h4', 'h5', 'h6'].map(selector => ({ selector, options: { uppercase: false } })),
      { selector: 'table', format: 'dataTable', options: { uppercaseHeaderCells: false } },
    ],
  });
}

// Priložený mail (.eml): hlavička, text a zoznam jeho príloh.
async function emlText(buf) {
  const { simpleParser } = await import('mailparser');
  const p = await simpleParser(buf, { skipImageLinks: true, skipTextLinks: true, skipTextToHtml: true });
  const addrs = v => [].concat(v || []).map(x => x.text).filter(Boolean).join(', ');
  const head = [
    `Od: ${addrs(p.from)}`, `Komu: ${addrs(p.to)}`, p.cc ? `Kópia: ${addrs(p.cc)}` : null,
    `Dátum: ${p.date ? p.date.toISOString() : ''}`, `Predmet: ${p.subject || ''}`,
  ].filter(x => x !== null);
  const body = p.text || (p.html ? await htmlText(p.html) : '');
  const att = (p.attachments || []).filter(a => a.filename).map(a => `${a.filename} (${a.contentType}, ${a.size} B)`);
  return head.join('\n') + '\n\n' + body + (att.length ? `\n\nPrílohy tohto mailu (ich obsah sa takto prečítať nedá): ${att.join(', ')}` : '');
}

// Vytiahne text z prílohy daného druhu. Volá sa vo vlákne (attachments-worker.js), testy ju môžu volať priamo.
export async function extractText(kind, buf, { limit = Infinity, charset } = {}) {
  switch (kind) {
    case 'pdf': return pdfText(buf, limit);
    case 'zip': return officeText(readZip(buf));
    case 'html': return { format: 'html', text: await htmlText(decodeText(buf, charset)) };
    case 'eml': return { format: 'mail', text: await emlText(buf) };
    case 'text': return { format: 'text', text: decodeText(buf, charset) };
    default: throw unsupported('Tento typ prílohy neviem prečítať.');
  }
}

const WORKER_URL = new URL('./attachments-worker.js', import.meta.url);

// Vráti { result, data }: data je obsah prílohy, ktorý vlákno pri PDF vráti späť (na prevod strán na obrázky).
function extractInWorker(kind, buf, opts) {
  return new Promise((resolve, reject) => {
    // Dáta sa do vlákna presunú bez kopírovania, ak buf zaberá celý svoj ArrayBuffer (tak ho vytvára
    // Buffer.concat pri sťahovaní); buf potom v tomto vlákne už nie je použiteľný.
    const own = buf.byteOffset === 0 && buf.byteLength === buf.buffer.byteLength;
    const data = own ? new Uint8Array(buf.buffer) : new Uint8Array(buf);
    const w = new Worker(WORKER_URL, {
      workerData: { kind, data, opts }, transferList: [data.buffer],
      execArgv: [], // nededí prepínače hlavného procesu (napr. --input-type pri node -e by vlákno nespustil)
      resourceLimits: { maxOldGenerationSizeMb: WORKER_HEAP_MB, maxYoungGenerationSizeMb: 16 },
    });
    let done = false;
    const finish = (fn, v) => {
      if (done) return;
      done = true;
      clearTimeout(timer);
      w.terminate().catch(() => {});
      fn(v);
    };
    const timer = setTimeout(() => finish(reject, new MailError('Čítanie prílohy trvalo priveľmi dlho, zastavil som ho.', 'timeout')), WORKER_TIMEOUT_MS);
    w.once('message', m => (m.error ? finish(reject, new MailError(m.error.message, m.error.code)) : finish(resolve, m)));
    w.once('error', err => finish(reject, err?.code === 'ERR_WORKER_OUT_OF_MEMORY'
      ? new MailError('Príloha je na prečítanie priveľká (došla pamäť).', 'too_large')
      : invalidFile('Prílohu sa nepodarilo prečítať.')));
    w.once('exit', () => finish(reject, invalidFile('Prílohu sa nepodarilo prečítať.')));
  });
}

// ---------- strany PDF ako obrázky ----------

const PDF_PAGES_PATH = fileURLToPath(new URL('./pdf-pages.js', import.meta.url));

// Prevedie strany PDF od strany from na obrázky JPEG v samostatnom procese (pdf-pages.js).
// Vráti { total, images: [{ page, width, height, data }], failed: [čísla strán], next: ďalšia strana alebo null }.
function renderPdfPages(buf, from) {
  return new Promise((resolve, reject) => {
    const child = fork(PDF_PAGES_PATH, [], {
      execArgv: ['--max-old-space-size=128'], // nededí prepínače servera
      env: { PATH: process.env.PATH || '' },    // ani jeho premenné prostredia (heslá)
      serialization: 'advanced',                // binárne dáta bez prevodu na text
      stdio: ['ignore', 'ignore', 'ignore', 'ipc'],
    });
    let done = false;
    const finish = (fn, v) => {
      if (done) return;
      done = true;
      clearTimeout(timer);
      if (child.exitCode === null && child.signalCode === null) child.kill('SIGKILL');
      fn(v);
    };
    const timer = setTimeout(() => finish(reject, new MailError('Prevod strán PDF na obrázky trval priveľmi dlho, zastavil som ho.', 'timeout')), WORKER_TIMEOUT_MS);
    const toBuffer = u => Buffer.from(u.buffer, u.byteOffset, u.byteLength);
    child.once('message', m => {
      if (m?.error) return finish(reject, new MailError(m.error.message, m.error.code));
      const r = m?.result;
      if (!r) return finish(reject, invalidFile('Strany PDF sa nepodarilo previesť na obrázky.'));
      finish(resolve, { ...r, images: r.images.map(i => ({ ...i, data: toBuffer(i.data) })) });
    });
    child.once('error', () => finish(reject, invalidFile('Strany PDF sa nepodarilo previesť na obrázky.')));
    // Bez odpovede ho takmer vždy ukončil limit pamäte kontajnera (SIGKILL). Po odpovedi proces skončí sám
    // (kód 0); setImmediate: správa s odpoveďou môže prísť až po udalosti exit.
    child.once('exit', (code, signal) => setImmediate(() => {
      if (done || code === 0) return;
      console.error(`[prílohy] prevod strán PDF na obrázky skončil bez výsledku (${signal || 'kód ' + code})`);
      finish(reject, signal === 'SIGKILL'
        ? new MailError('Strana PDF je na prevod na obrázok priveľká (došla pamäť).', 'too_large')
        : invalidFile('Strany PDF sa nepodarilo previesť na obrázky.'));
    }));
    child.send({ data: buf, from, count: PDF_IMAGE_PAGES, maxSide: IMAGE_MAX_SIDE, maxBytes: PDF_IMAGES_MAX_BYTES, quality: 80 });
  });
}

// Čísla strán ako krátky text: [1, 2, 3, 7] -> "1–3, 7"
export function pageRanges(nums) {
  const out = [];
  for (let i = 0; i < nums.length; i++) {
    let j = i;
    while (j + 1 < nums.length && nums[j + 1] === nums[j] + 1) j++;
    out.push(j > i ? `${nums[i]}–${nums[j]}` : String(nums[i]));
    i = j;
  }
  return out.join(', ');
}

// Výsledok get_attachment so stranami PDF ako obrázkami (images: [{ page, data, mimeType, width, height }]).
async function pdfImages(buf, from, why) {
  const r = await renderPdfPages(buf, from);
  if (!r.images.length) throw invalidFile(`${r.failed.length > 1 ? 'Strany' : 'Stranu'} ${pageRanges(r.failed)} sa nepodarilo previesť na obrázok.`);
  const shown = r.images.map(i => i.page);
  const note = [
    why,
    shown.length > 1 ? `Strany ${pageRanges(shown)} z ${r.total} posielam ako obrázky.` : `Stranu ${shown[0]} z ${r.total} posielam ako obrázok.`,
    r.failed.length ? `${r.failed.length > 1 ? 'Strany' : 'Stranu'} ${pageRanges(r.failed)} sa previesť nepodarilo.` : null,
    r.next ? `Ďalšie strany vráti get_attachment s page: ${r.next}.` : null,
  ].filter(Boolean).join(' ');
  return {
    format: 'pdf', pages: r.total, page_images: shown, next_page: r.next,
    ...(r.failed.length ? { failed_pages: r.failed } : {}),
    note,
    images: r.images.map(i => ({ page: i.page, width: i.width, height: i.height, data: i.data, mimeType: 'image/jpeg' })),
  };
}

// ---------- obrázky ----------

let sharpLib;
async function loadSharp() {
  if (sharpLib === undefined) {
    try {
      sharpLib = (await import('sharp')).default;
      sharpLib.cache(false);     // nič nedržať v pamäti medzi volaniami
      sharpLib.concurrency(1);   // jeden obrázok naraz jedným vláknom: menšia špička pamäte
    }
    catch (err) { sharpLib = null; console.error('[prílohy] knižnica sharp sa nenačítala, obrázky sa nebudú zmenšovať:', err.message); }
  }
  return sharpLib;
}

// Obrázok zmenší na najviac 1568 px na dlhšej strane, otočí podľa EXIF a odstráni metadáta (aj polohu GPS).
// PNG a GIF (snímky obrazovky, grafy) ostanú PNG, fotky idú ako JPEG.
async function imageResult(buf) {
  const sharp = await loadSharp();
  if (!sharp) {
    const mime = sniffImageMime(buf);
    if (mime && buf.length <= IMAGE_MAX_BYTES) return { format: 'obrázok', image: { data: buf, mimeType: mime } };
    throw unsupported('Obrázok je priveľký a zmenšiť ho teraz neviem.');
  }
  let meta = null;
  try {
    const input = () => sharp(buf, { limitInputPixels: IMAGE_MAX_PIXELS, failOn: 'none', sequentialRead: true })
      .autoOrient().resize({ width: IMAGE_MAX_SIDE, height: IMAGE_MAX_SIDE, fit: 'inside', withoutEnlargement: true });
    meta = await sharp(buf, { limitInputPixels: IMAGE_MAX_PIXELS }).metadata();
    let out = null;
    if (meta.format === 'png' || meta.format === 'gif') out = await input().png({ compressionLevel: 9 }).toBuffer({ resolveWithObject: true });
    if (!out || out.data.length > IMAGE_MAX_BYTES) {
      out = await input().flatten({ background: '#ffffff' }).jpeg({ quality: 82 }).toBuffer({ resolveWithObject: true });
    }
    return {
      format: 'obrázok',
      original: { width: meta.width, height: meta.height, type: meta.format },
      width: out.info.width, height: out.info.height,
      image: { data: out.data, mimeType: out.info.format === 'png' ? 'image/png' : 'image/jpeg' },
    };
  } catch {
    throw unsupported(meta?.format === 'heif' ? 'Obrázok HEIC (z iPhonu) zatiaľ neviem prečítať.' : 'Obrázok sa nepodarilo načítať (poškodený alebo nepodporovaný formát).');
  }
}

// ---------- vstup pre get_attachment ----------

const normalize = t => String(t)
  .replace(/\r\n?/g, '\n')
  .replace(/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]/g, '')
  .replace(/[ \t\u00a0]+\n/g, '\n')
  .replace(/\n{3,}/g, '\n\n')
  .trim();

// Časť textu od offset, najviac max znakov. complete=false: text nie je celý (PDF sa číta len po potrebnú stranu).
function pageOf(text, offset, max, complete) {
  if (offset > 0 && offset >= text.length && complete) {
    throw new MailError(`offset ${offset} je za koncom textu (${text.length} znakov).`, 'invalid_argument');
  }
  let end = Math.min(text.length, offset + max);
  const c = text.charCodeAt(end - 1);
  if (end < text.length && c >= 0xd800 && c <= 0xdbff) end--; // nerozdeliť dvojznak (emoji)
  return {
    total_chars: complete ? text.length : null, offset, text: text.slice(offset, end),
    next_offset: end < text.length || !complete ? end : null,
  };
}

// a: { content (Buffer), contentType, filename, charset } – príloha stiahnutá z IMAP. Pozor: obsah sa presunie
// do vlákna na čítanie, a.content potom už nemusí byť použiteľný.
// page: len PDF, strany od tejto vráti ako obrázky (inak sa to stane samo, keď PDF nemá text).
// Vráti { format, text, offset, next_offset, total_chars, … }, pri obrázku { format, image: { data, mimeType }, … },
// pri stranách PDF ako obrázkoch { format, pages, page_images, next_page, note, images: [...] }.
export async function readAttachment(a, { offset = 0, max_chars = 30000, page } = {}) {
  const buf = a.content;
  if (!Buffer.isBuffer(buf) || !buf.length) throw invalidFile('Príloha je prázdna.');
  const kind = detectKind(buf, a.contentType, a.filename);
  if (page !== undefined && page !== null && kind !== 'pdf') throw new MailError('page platí len pre PDF.', 'invalid_argument');
  if (kind === 'pdf' && page) return pdfImages(buf, page);
  if (kind === 'image') return imageResult(buf);
  if (kind === 'ole') throw unsupported('Starý formát Word, Excel alebo PowerPoint (.doc, .xls, .ppt), prípadne dokument chránený heslom, zatiaľ neviem prečítať.');
  if (kind === 'unknown') throw unsupported(`Tento typ prílohy (${String(a.contentType || 'neznámy').slice(0, 100)}) neviem prečítať.`);
  const { result: r, data } = await extractInWorker(kind, buf, { limit: offset + max_chars + 1, charset: a.charset || undefined });
  if (kind === 'pdf' && r.scanned && data) {
    return pdfImages(Buffer.from(data.buffer, data.byteOffset, data.byteLength), 1, 'PDF neobsahuje text, je to asi naskenovaný dokument.');
  }
  const text = normalize(r.text);
  if (!text.trim()) throw new MailError('Príloha neobsahuje žiadny text.', 'no_text');
  const out = { format: r.format, ...(r.pages ? { pages: r.pages } : {}), ...pageOf(text, offset, max_chars, r.complete !== false) };
  if (r.noText?.length) {
    const list = pageRanges(r.noText);
    out.pages_without_text = list;
    out.note = r.noText.length > 1
      ? `Strany ${list} nemajú text (asi sken alebo obrázok). Ako obrázky ich vráti get_attachment s page: ${r.noText[0]}.`
      : `Strana ${list} nemá text (asi sken alebo obrázok). Ako obrázok ju vráti get_attachment s page: ${r.noText[0]}.`;
  }
  return out;
}
