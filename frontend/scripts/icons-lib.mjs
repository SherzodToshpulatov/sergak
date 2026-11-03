// Brend fayllari: PNG/ICO header'larini o'qish, ICO yig'ish va public/ (yoki dist/)
// tekshiruvi. build-icons.mjs, tests/brand.test.js va CI (build'dan keyin) ishlatadi.
// Tashqi dependency yo'q.
import { existsSync, readFileSync } from 'node:fs';
import { join } from 'node:path';

const PNG_SIG = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);

// Kutilgan fayllar va o'lchamlari (PNG IHDR'dan)
export const PNG_SIZES = {
  'apple-touch-icon.png': [180, 180],
  'icon-192.png': [192, 192],
  'icon-512.png': [512, 512],
  'icon-maskable-512.png': [512, 512],
  'og-image.png': [1200, 630],
};
export const ICO_SIZES = [16, 32];
// Shaffof bo'lmasligi kerak (iOS shaffof joyni qora qiladi; maskable — to'liq fon)
export const OPAQUE = ['apple-touch-icon.png', 'icon-maskable-512.png', 'og-image.png'];

// PNG: { width, height, colorType } (colorType 2 = RGB, 6 = RGBA)
export function pngInfo(buf) {
  if (buf.length < 33 || !buf.subarray(0, 8).equals(PNG_SIG)) throw new Error('PNG emas');
  if (buf.toString('latin1', 12, 16) !== 'IHDR') throw new Error('PNG: IHDR birinchi emas');
  return { width: buf.readUInt32BE(16), height: buf.readUInt32BE(20), colorType: buf[25] };
}

// ICO: header (6 bayt) + har kadr uchun 16 baytlik yozuv; kadrlar ichida PNG.
export function icoEntries(buf) {
  if (buf.length < 6 || buf.readUInt16LE(0) !== 0 || buf.readUInt16LE(2) !== 1) throw new Error('ICO emas');
  const count = buf.readUInt16LE(4);
  const entries = [];
  for (let i = 0; i < count; i++) {
    const o = 6 + 16 * i;
    const size = buf.readUInt32LE(o + 8);
    const offset = buf.readUInt32LE(o + 12);
    entries.push({
      width: buf[o] || 256,
      height: buf[o + 1] || 256,
      bpp: buf.readUInt16LE(o + 6),
      size,
      offset,
      data: buf.subarray(offset, offset + size),
    });
  }
  return entries;
}

export function buildIco(pngs) {
  const header = Buffer.alloc(6 + 16 * pngs.length);
  header.writeUInt16LE(0, 0);
  header.writeUInt16LE(1, 2);                 // 1 = ikonka
  header.writeUInt16LE(pngs.length, 4);
  let offset = header.length;
  pngs.forEach((png, i) => {
    const { width, height } = pngInfo(png);
    const o = 6 + 16 * i;
    header[o] = width % 256;
    header[o + 1] = height % 256;
    header.writeUInt16LE(1, o + 4);           // planes
    header.writeUInt16LE(32, o + 6);          // bpp
    header.writeUInt32LE(png.length, o + 8);
    header.writeUInt32LE(offset, o + 12);
    offset += png.length;
  });
  return Buffer.concat([header, ...pngs]);
}

// dir (public/ yoki dist/) dagi brend fayllarini tekshiradi; muammolar ro'yxati.
export function checkIcons(dir) {
  const problems = [];
  const read = (name) => {
    const p = join(dir, name);
    if (!existsSync(p)) { problems.push(`${name}: yo'q`); return null; }
    return readFileSync(p);
  };

  for (const [name, [w, h]] of Object.entries(PNG_SIZES)) {
    const buf = read(name);
    if (!buf) continue;
    try {
      const info = pngInfo(buf);
      if (info.width !== w || info.height !== h) problems.push(`${name}: ${info.width}x${info.height}, kerak ${w}x${h}`);
      if (OPAQUE.includes(name) && info.colorType !== 2) problems.push(`${name}: alfa kanal bor (colorType ${info.colorType})`);
    } catch (e) { problems.push(`${name}: ${e.message}`); }
  }

  const ico = read('favicon.ico');
  if (ico) {
    try {
      const entries = icoEntries(ico);
      const sizes = entries.map((e) => `${e.width}x${e.height}`);
      const want = ICO_SIZES.map((s) => `${s}x${s}`);
      if (sizes.join() !== want.join()) problems.push(`favicon.ico: kadrlar ${sizes.join(', ')}, kerak ${want.join(', ')}`);
      for (const e of entries) {
        const p = pngInfo(e.data);
        if (p.width !== e.width || p.height !== e.height) problems.push(`favicon.ico: ${e.width} kadri ichida ${p.width}x${p.height}`);
      }
    } catch (e) { problems.push(`favicon.ico: ${e.message}`); }
  }

  const svg = read('favicon.svg');
  if (svg && !/^<svg[^>]*viewBox="0 0 32 32"/.test(svg.toString('utf8'))) problems.push('favicon.svg: viewBox 0 0 32 32 emas');

  const mf = read('manifest.webmanifest');
  if (mf) {
    let m;
    try { m = JSON.parse(mf.toString('utf8')); } catch (e) { problems.push(`manifest: JSON emas (${e.message})`); }
    for (const icon of m?.icons || []) {
      const name = icon.src.replace(/^\//, '');
      const buf = read(name);
      if (!buf) continue;
      const { width, height } = pngInfo(buf);
      if (icon.sizes !== `${width}x${height}`) problems.push(`manifest: ${icon.src} sizes=${icon.sizes}, fayl ${width}x${height}`);
    }
  }
  if (existsSync(join(dir, 'vite.svg'))) problems.push('vite.svg qolgan');
  return problems;
}

// node scripts/icons-lib.mjs dist  — CI'da build'dan keyin
if (import.meta.url === `file://${process.argv[1]}`) {
  const dir = process.argv[2] || 'public';
  const problems = checkIcons(dir);
  if (problems.length) {
    console.error(`${dir}: brend fayllarida xato:\n  ${problems.join('\n  ')}`);
    process.exit(1);
  }
  console.log(`${dir}: brend fayllari joyida`);
}
