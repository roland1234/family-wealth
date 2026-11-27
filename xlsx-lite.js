/* Minimal, dependency-free reader for .xlsx (first sheet) and .csv files.
   Runs fully in the browser; nothing is uploaded anywhere. */
(function (global) {
  'use strict';

  async function inflateRaw(bytes) {
    const ds = new DecompressionStream('deflate-raw');
    const stream = new Blob([bytes]).stream().pipeThrough(ds);
    return new Uint8Array(await new Response(stream).arrayBuffer());
  }

  async function unzip(buf) {
    const u8 = new Uint8Array(buf);
    const dv = new DataView(buf);
    let eocd = -1;
    for (let i = u8.length - 22; i >= Math.max(0, u8.length - 65557); i--) {
      if (dv.getUint32(i, true) === 0x06054b50) { eocd = i; break; }
    }
    if (eocd < 0) throw new Error('Not a valid .xlsx file');
    const count = dv.getUint16(eocd + 10, true);
    let p = dv.getUint32(eocd + 16, true);
    const files = {};
    const dec = new TextDecoder();
    for (let n = 0; n < count; n++) {
      if (dv.getUint32(p, true) !== 0x02014b50) break;
      const method = dv.getUint16(p + 10, true);
      const csize = dv.getUint32(p + 20, true);
      const nlen = dv.getUint16(p + 28, true);
      const elen = dv.getUint16(p + 30, true);
      const clen = dv.getUint16(p + 32, true);
      const off = dv.getUint32(p + 42, true);
      const name = dec.decode(u8.subarray(p + 46, p + 46 + nlen));
      files[name] = { method, csize, off };
      p += 46 + nlen + elen + clen;
    }
    return {
      names: Object.keys(files),
      async read(name) {
        const f = files[name];
        if (!f) return null;
        const ln = dv.getUint16(f.off + 26, true);
        const le = dv.getUint16(f.off + 28, true);
        const start = f.off + 30 + ln + le;
        const data = u8.subarray(start, start + f.csize);
        const out = f.method === 0 ? data : await inflateRaw(data);
        return dec.decode(out);
      }
    };
  }

  function colIndex(ref) {
    let n = 0;
    for (const ch of ref.replace(/[0-9]/g, '')) n = n * 26 + (ch.charCodeAt(0) - 64);
    return n - 1;
  }

  function textOf(el) {
    // concatenate all <t> nodes (handles rich text runs)
    const ts = el.getElementsByTagName('t');
    let s = '';
    for (const t of ts) s += t.textContent;
    return s;
  }

  async function readXlsx(buf) {
    const zip = await unzip(buf);
    const parser = new DOMParser();
    const shared = [];
    const ssXml = await zip.read('xl/sharedStrings.xml');
    if (ssXml) {
      const doc = parser.parseFromString(ssXml, 'application/xml');
      for (const si of doc.getElementsByTagName('si')) shared.push(textOf(si));
    }
    let sheetName = 'xl/worksheets/sheet1.xml';
    if (!zip.names.includes(sheetName)) {
      sheetName = zip.names.filter(n => /^xl\/worksheets\/[^/]+\.xml$/.test(n)).sort()[0];
    }
    if (!sheetName) throw new Error('No worksheet found');
    const doc = parser.parseFromString(await zip.read(sheetName), 'application/xml');
    const rows = [];
    for (const r of doc.getElementsByTagName('row')) {
      const idx = parseInt(r.getAttribute('r'), 10) - 1;
      const row = [];
      for (const c of r.getElementsByTagName('c')) {
        const ref = c.getAttribute('r');
        const t = c.getAttribute('t');
        const v = c.getElementsByTagName('v')[0];
        let val = null;
        if (t === 's') val = v ? shared[parseInt(v.textContent, 10)] : null;
        else if (t === 'inlineStr') val = textOf(c);
        else if (v) val = v.textContent;
        if (val !== null && val !== '') row[ref ? colIndex(ref) : row.length] = val;
      }
      rows[isNaN(idx) ? rows.length : idx] = row;
    }
    for (let i = 0; i < rows.length; i++) if (!rows[i]) rows[i] = [];
    return rows;
  }

  function readCsv(text) {
    const sep = (text.split('\n')[0].match(/;/g) || []).length > (text.split('\n')[0].match(/,/g) || []).length ? ';' : ',';
    const rows = [];
    let row = [], cell = '', q = false;
    for (let i = 0; i < text.length; i++) {
      const ch = text[i];
      if (q) {
        if (ch === '"' && text[i + 1] === '"') { cell += '"'; i++; }
        else if (ch === '"') q = false;
        else cell += ch;
      } else if (ch === '"') q = true;
      else if (ch === sep) { row.push(cell); cell = ''; }
      else if (ch === '\n') { row.push(cell); rows.push(row); row = []; cell = ''; }
      else if (ch !== '\r') cell += ch;
    }
    if (cell || row.length) { row.push(cell); rows.push(row); }
    return rows.map(r => r.map(c => (c === '' ? undefined : c)));
  }

  async function readFile(file) {
    if (/\.csv$/i.test(file.name)) return readCsv(await file.text());
    return readXlsx(await file.arrayBuffer());
  }

  global.XlsxLite = { readFile, readXlsx, readCsv };
})(window);
