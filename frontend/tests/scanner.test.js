// /scanner shaffoflik sahifasi: statik fayl (public/scanner/), React ilovasi va build'ga
// bog'liq emas — skript yo'q, faqat /scanner/ ichidagi resurslar, mavjud CSP'ga mos.
import { existsSync, readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';

const dir = new URL('../public/scanner/', import.meta.url);
const html = readFileSync(new URL('index.html', dir), 'utf8');
const css = readFileSync(new URL('scanner.css', dir), 'utf8');
const vercel = JSON.parse(readFileSync(new URL('../vercel.json', import.meta.url), 'utf8'));
const viteConfig = readFileSync(new URL('../vite.config.js', import.meta.url), 'utf8');

const attrs = (name) => [...html.matchAll(new RegExp(`\\s${name}="([^"]*)"`, 'g'))].map((m) => m[1]);
const cssUrls = [...css.matchAll(/url\(\s*['"]?([^'")]+)['"]?\s*\)/g)].map((m) => m[1]);

describe('/scanner statik sahifasi', () => {
  it('skript, inline uslub va hodisa atributlari yo‘q (CSP: script-src/style-src self)', () => {
    expect(html).not.toMatch(/<script/i);
    expect(html).not.toMatch(/<style/i);
    expect(html).not.toMatch(/\sstyle=/i);
    expect(html).not.toMatch(/\son[a-z]+=/i);
    expect(html).not.toMatch(/<(iframe|object|embed|form|img)\b/i);
    expect(html).not.toMatch(/id="root"/);
    expect(css).not.toMatch(/@import/);
  });

  it('faqat /scanner/ ichidagi resurslarga bog‘lanadi', () => {
    expect(attrs('src')).toEqual([]);
    const links = [...html.matchAll(/<link\b[^>]*>/g)].map((m) => m[0]);
    expect(links).toEqual(['<link rel="stylesheet" href="/scanner/scanner.css">']);
    expect(cssUrls.length).toBe(4);                                   // Sans 400/500/600, Mono 400
    for (const u of cssUrls) {
      expect(u).toMatch(/^\/scanner\/fonts\/[a-z0-9-]+\.woff2$/);
      expect(existsSync(new URL(u.replace('/scanner/', ''), dir))).toBe(true);
    }
    expect(existsSync(new URL('fonts/LICENSE.txt', dir))).toBe(true);     // OFL
  });

  it('tashqi havolalar: faqat email va GitHub; ichki — sayt navigatsiyasi va sahifa langarlari', () => {
    const external = attrs('href').filter((h) => !h.startsWith('/scanner/')
      && !/^\/[a-z]*$/.test(h) && !h.startsWith('#'));
    expect(new Set(external)).toEqual(new Set([
      'mailto:contact@sergak.dev', 'https://github.com/SherzodToshpulatov/sergak']));
    expect(html).not.toMatch(/gmail\.com/i);
  });

  it('mazmun: loyiha, trafik, User-Agent, chiqish, inglizcha xulosa', () => {
    expect(html).toMatch(/<html lang="uz">/);
    for (const text of ['TATU', 'Kiberxavfsizlik kafedrasi', 'ikki o\'lchov bosqichida',
      'Aktiv skan', 'Tadqiqotdan chiqish (opt-out)', 'contact@sergak.dev',
      'Sergak-Active/&lt;versiya&gt; (+https://sergak.dev/scanner)',
      'Summary for server administrators', 'Opt out']) {
      expect(html).toContain(text);
    }
    // jurnalda ko'rinadigan UA satrlari kod va protokol bilan bir xil
    const httpPy = readFileSync(
      new URL('../../sergak/collectors/http.py', import.meta.url), 'utf8');
    expect(httpPy).toContain('USER_AGENT = (f"Sergak/{__version__} (+https://sergak.dev/scanner; '
      + 'contact@sergak.dev; "\n              f"passive security research)")');
    expect(html).toContain('<span class="ua">Sergak/&lt;versiya&gt; (+https://sergak.dev/scanner; '
      + 'contact@sergak.dev; passive security research)</span>');
    const sampling = readFileSync(
      new URL('../../studies/uz100/sampling.md', import.meta.url), 'utf8');
    const obsUa = 'Sergak-research (+https://sergak.dev/scanner; contact@sergak.dev) '
      + 'mdn-http-observatory/1.7.2';
    expect(sampling).toContain(`RETRIEVER_USER_AGENT="${obsUa}"`);
    expect(html).toContain(`<span class="ua">${obsUa}</span>`);
    expect(html).not.toMatch(/passiv xavfsizlik auditi/);           // eski UA (DECISIONS 102)
    // tasdiqlangan qiymatlar: 2 bosqich, 24 soat, 3 takror, 3 ish kuni
    const text = html.replace(/\s+/g, ' ');
    for (const t of ['bosqichlar orasida kamida 24 soat', 'ko\'pi bilan 3 marta takrorlanadi',
      '3 ish kuni ichida tasdiq javobi',
      'bitta <code>GET</code> so\'rovi yuboriladi', '<code>/robots.txt</code> faylini so\'raydi',
      'bosh sahifaga (yoki u yo\'naltirgan sahifaga) bitta CORS tekshiruv so\'rovini (<code>OPTIONS</code>)',
      'cookie qiymatlarini yoki shaxsiy ma\'lumotlarni saqlamaydi']) {
      expect(text).toContain(t);
    }
    // 2026-12-22: xabar yuborilmaydi — security.txt so'rovi ham va'da qilinmaydi (UZ va EN)
    expect(text).not.toContain('<code>GET /.well-known/security.txt</code>');
    expect(text).not.toContain('Sites that are notified about results');
    // 1 soniya pauza — Sergak'ning o'z cheklovchisi (Observatory uchun va'da qilinmaydi)
    const ratelimit = readFileSync(
      new URL('../../sergak/collectors/ratelimit.py', import.meta.url), 'utf8');
    expect(ratelimit).toMatch(/DEFAULT_MIN_INTERVAL = 1\.0/);
    const sergakBlock = text.slice(text.indexOf('<dt>Sergak passiv skaneri</dt>'),
      text.indexOf('<dt>MDN HTTP Observatory'));
    expect(sergakBlock).toContain('kamida 1 soniya pauza');
    // sahifadagi chegaralar plagin kodidagi qiymatlar bilan bir xil
    const transport = readFileSync(
      new URL('../../sergak-active/sergak_active/transport.py', import.meta.url), 'utf8');
    expect(transport).toMatch(/DEFAULT_RATE, MAX_RATE = 2\.0, 5\.0/);
    expect(transport).toMatch(/DEFAULT_BUDGET, MAX_BUDGET = 150, 500/);
    expect(transport).toContain('(+https://sergak.dev/scanner)');
    expect(html).toMatch(/ko'pi bilan 2 ta/);
    // va'da qilingan so'rov turlari transport ruxsat bergan usullar bilan aynan bir xil
    const allowed = transport.match(/ALLOWED_METHODS = frozenset\(\{([^}]*)\}\)/)[1]
      .match(/[A-Z]+/g).sort();
    expect(allowed).toEqual(['GET', 'HEAD', 'OPTIONS']);
    const uzAt = html.indexOf('<dt>Aktiv skan</dt>');
    const uz = html.slice(uzAt, html.indexOf('</dl>', uzAt));
    const en = html.slice(html.indexOf('<strong>Active scans</strong>'));
    for (const block of [uz, en]) {
      for (const method of allowed) expect(block).toContain(`<code>${method}</code>`);
      expect(block).toContain('<code>Origin</code>');
    }
    expect(uz).toMatch(/Faqat tanasiz/);
    expect(uz).toMatch(/hech qachon chaqirilmaydi/);
    expect(en).toMatch(/Bodiless/);
    expect(en).toMatch(/never invoked/);
    // A1.3: sayt egasi jurnalida /.git/HEAD, /.env so'rovlarini ko'radi — sahifa buni aytadi
    for (const block of [uz, en]) {
      expect(block).toContain('<code>.git</code>');
      expect(block).toContain('<code>.env</code>');
    }
    expect(uz).toMatch(/ochiq-qolgan xizmat fayllari/);
    expect(uz).toMatch(/mazmuni hech qachon saqlanmaydi/);
    // A2 (--active-vuln): payload oilalari va kechikish kodga mos. F3 dan keyin (SQL shartlari
    // AND bilan) ham "ma'lumotni o'zgartirmaydi" deyilmaydi: ma'lumot o'zgartiradigan so'rov
    // baribir bajariladi, kechikish tanlangan har yozuv uchun ishlaydi.
    const uzN = uz.replace(/\s+/g, ' ');
    const enN = en.replace(/\s+/g, ' ');
    // A2.1 (v2): marker metabelgili — sahifa iborasi MARKER_SUFFIX ga tayanadi (pastda qotirilgan)
    for (const t of ['<code>--active-vuln</code>', 'zararsiz aks etish belgisi',
      'belgisi (<code>&lt; &gt; " \'</code> belgilari escape qilinmasdan qaytishini tekshiradi, lekin teg yoki skript hosil qilmaydi)',
      'doim rost va doim yolg\'on shartlar', '3 soniyalik kechikish so\'raydigan funksiyalar',
      'mavjud bo\'lmagan domenga', '<code>/etc/passwd</code>, <code>win.ini</code>',
      'faqat 3 soniyalik kechikish so\'raydigan OS buyruq', '<code>AND</code> bilan qo\'shiladi',
      'SQL Server uchun alohida kechikish buyrug\'i', 'bir marta bajariladi',
      'so\'rov baribir bajariladi', 'har bir tekshirilgan yozuv', '3 soniyadan uzoq',
      'ruxsat berilgan tizimlar uchun']) {
      expect(uzN).toContain(t);
    }
    for (const t of ['<code>--active-vuln</code>', 'harmless reflection marker',
      'marker (it checks whether <code>&lt; &gt; " \'</code> come back unescaped, but forms no tag or script)',
      'always-true and always-false conditions', 'request a 3-second delay',
      'non-existent domain', '<code>/etc/passwd</code>, <code>win.ini</code>',
      'OS-command probes that only request a 3-second delay', 'with <code>AND</code>',
      'separate delay statement for SQL Server', 'only waits and runs once',
      'that statement still runs', 'once per examined row', 'longer than 3 seconds',
      'authorized to test']) {
      expect(enN).toContain(t);
    }
    for (const block of [uzN, enN]) {
      expect(block).not.toMatch(/hech narsa o.zgartirmaydi|changes nothing|do not (read or )?change data/);
    }
    expect(en).toMatch(/contents\s+are never stored/);
    // sahifada tilga olingan fayllar plaginning qat'iy ro'yxatida bor
    const rules = readFileSync(
      new URL('../../sergak-active/sergak_active/rules/__init__.py', import.meta.url), 'utf8');
    expect(rules).toContain('"/.git/HEAD"');
    expect(rules).toContain('"/.env"');
    expect(rules).toMatch(/MAX_EXPOSED_PATHS = 15/);
    expect(rules).toMatch(/SQL_SLEEP_SECONDS = 3\b/);
    // F3: doim-rost va vaqt shartlari AND bilan (OR yo'q) — sahifadagi AND jumlasi shunga tayanadi
    expect(rules).toContain(`("mysql", "' AND SLEEP(3)-- -")`);
    expect(rules).toContain(`BOOLEAN_TRUE = ("' AND '1'='1"`);
    expect(rules).not.toMatch(/^BOOLEAN_TRUE = .*\bOR\b/m);
    // sahifadagi "SQL Server istisnosi": yagona stacked vaqt yozuvi sqlserver
    expect(rules).toContain('("sqlserver", "\'; WAITFOR');
    expect(rules).toContain('OPEN_REDIRECT_PROBE_HOST = "sgk-probe.invalid"');
    // A2.1 (v2): sahifadagi "< > \" '" iborasi shu suffiksga tayanadi
    expect(rules).toContain('MARKER_SUFFIX = "<>\\"\'"');
    // A2.4 (v2): chuqurlik 8 va bitta absolyut yo'l — sahifadagi /etc/passwd shunga tayanadi
    expect(rules).toContain('("linux", "../../../../../../../../etc/passwd")');
    expect(rules).toContain('("linux_absolute", "/etc/passwd")');
    expect(rules).not.toContain('"../../../../etc/passwd"');
    expect(rules).toMatch(/\\windows\\win\.ini/);
    for (const cmd of ['";sleep 3"', '"|sleep 3"', '"$(sleep 3)"', '"`sleep 3`"', '"& sleep 3"',
      '"& timeout /t 3 /nobreak"']) {
      expect(rules).toContain(cmd);
    }
    expect(html).toMatch(/150 ta\s+so'rov/);
  });

  it('build’ga bog‘liq emas: Vite public/ ni aynan ko‘chiradi, vercel.json o‘zgarmagan', () => {
    expect(viteConfig).not.toMatch(/publicDir|copyPublicDir/);     // standart: public/ -> dist/
    expect(Object.keys(vercel).sort()).toEqual(['headers', 'rewrites']);
    const csp = vercel.headers[0].headers.find((h) => h.key === 'Content-Security-Policy').value;
    expect(csp).toContain("style-src 'self'");
    expect(csp).toContain("font-src 'self'");
    expect(csp).toContain("script-src 'self'");
  });

  it('oshkor qilish bo‘limi (#oshkor-qilish): 2026-12-22 tartibi, opt-out\'dan keyin', () => {
    const at = html.indexOf('<section id="oshkor-qilish">');
    expect(at).toBeGreaterThan(0);
    expect(html.match(/id="oshkor-qilish"/g)).toHaveLength(1);
    expect(at).toBeGreaterThan(html.indexOf('<section id="opt-out">'));
    const sec = html.slice(at, html.indexOf('</section>', at)).replace(/\s+/g, ' ');
    for (const text of [
      '<h2>Mas\'uliyatli oshkor qilish</h2>',
      '<em>2026-12-22 da yangilandi.</em>',
      'Tadqiqot natijalari <strong>anonim</strong> nashr qilinadi',
      'Saytlarga <strong>individual xabar yuborilmaydi</strong>',
      'o\'z saytining natijasini <a href="mailto:contact@sergak.dev">contact@sergak.dev</a> orqali so\'rashi mumkin',
      'Natija faqat saytning o\'z domenidagi manzilga yoki uning <code>security.txt</code> faylida yoxud saytida ko\'rsatilgan rasmiy aloqa manziliga yuboriladi',
      'Avval bu yerda nashrdan kamida 30 kun oldin shaxsan xabar berish va\'da qilingan edi; uz100 tadqiqotida bu bajarilmadi (qaror o\'lchovdan keyin qabul qilingan',
      'hech qachon saytga hujum qilish uchun yetarli tafsilot bilan e\'lon qilinmaydi']) {
      expect(sec).toContain(text);
    }
    // eski faol va'da qolmagan (UZ va EN)
    const text = html.replace(/\s+/g, ' ');
    expect(text).not.toContain('sizga shaxsan xabar beriladi');
    expect(text).not.toContain('reported to you privately');
  });

  it('EN Disclosure: 2026-12-22 tartibi va avvalgi va\'da ochiq qayd etilgan', () => {
    const text = html.replace(/\s+/g, ' ');
    for (const t of [
      '<strong>Disclosure</strong> (updated 2026-12-22): results are published anonymously; sites are not notified individually.',
      'A site owner can request their own site\'s results at <a href="mailto:contact@sergak.dev">contact@sergak.dev</a>.',
      'Results are sent only to an address on the site\'s own domain, or to the official contact given in its <code>security.txt</code> file or on the site.',
      'Earlier this page promised private notice at least 30 days before publication; in the uz100 study this was not done (the decision was made after the measurement']) {
      expect(text).toContain(t);
    }
  });

  it('aloqa: tadqiqotchi va pochta bor', () => {
    expect(html).toContain('<li>Tadqiqotchi: Toshpo\'latov Sherzod, TATU magistranti</li>');
    expect(html).toContain('<li>Pochta: <a href="mailto:contact@sergak.dev">contact@sergak.dev</a></li>');
  });

  it('natijalar: anonim kod va ochiq nomlash chegarasi protokol bilan bir xil', () => {
    const text = html.replace(/\s+/g, ' ');
    expect(text).toContain('<strong>anonim kod</strong> bilan ko\'rsatiladi');
    expect(text).toContain('(E ≥ 80) va soxta xavfsizlik aniqlanmagan');
    const sampling = readFileSync(
      new URL('../../studies/uz100/sampling.md', import.meta.url), 'utf8');
    expect(sampling).toContain('E ≥ 80 va `is_theater` = yo\'q**');
    expect(sampling).toContain('`/scanner#oshkor-qilish`');
  });

  it('umumiy dizayn: rang tokenlari src/index.css bilan aynan bir xil (kunduzgi va tungi)', () => {
    const index = readFileSync(new URL('../src/index.css', import.meta.url), 'utf8');
    const vars = (block) => Object.fromEntries([...block.matchAll(/(--[a-z0-9-]+):\s*([^;]+);/g)]
      .map((m) => [m[1], m[2].trim()]));
    const light = (src, re) => vars(src.match(re)[1]);
    const appLight = light(index, /\/\* Kunduzgi — "Rang" \*\/\n:root \{([^}]*)\}/);
    const appDark = light(index, /:root:not\(\[data-theme='light'\]\) \{([^}]*)\}/);
    const pageLight = light(css, /\/\* Kunduzgi — "Rang" \(src\/index\.css\) \*\/\n:root \{([^}]*)\}/);
    const pageDark = light(css, /prefers-color-scheme: dark\) \{\s*:root \{([^}]*)\}/);
    expect(Object.keys(appLight).length).toBeGreaterThan(10);
    expect(pageLight).toEqual(appLight);
    expect(pageDark).toEqual(appDark);
    for (const legacy of ['--teal', '--ink', '--paper', 'border-radius: var(--radius)']) {
      expect(css).not.toContain(legacy);                               // eski alohida palitra yo'q
    }
  });

  it('umumiy dizayn: yuqori panel navigatsiyasi va pastki panel asosiy sayt bilan bir xil', () => {
    const topbar = readFileSync(new URL('../src/components/TopBar.jsx', import.meta.url), 'utf8');
    const nav = [...topbar.matchAll(/\{ to: '([^']+)', label: '([^']+)'/g)].map((m) => [m[1], m[2]]);
    expect(nav.length).toBe(5);
    const desktop = html.slice(html.indexOf('<nav class="top-nav"'), html.indexOf('</nav>'));
    const mobileAt = html.indexOf('<nav class="mobile-menu"');
    const mobile = html.slice(mobileAt, html.indexOf('</nav>', mobileAt));
    for (const block of [desktop, mobile]) {
      expect([...block.matchAll(/<a class="top-link" href="([^"]+)">([^<]+)<\/a>/g)]
        .map((m) => [m[1], m[2]])).toEqual(nav);
    }
    expect(html).toContain('<details class="mobile-nav">');           // menyu skriptsiz
    expect(html).toContain('<a class="skip-link" href="#asosiy">Asosiy mazmunga o‘tish</a>');
    expect(html).toContain('<main id="asosiy">');
    expect(html).toMatch(/<span>Ser<span class="logo-accent">gak<\/span><\/span>/);
    // logotip favicon.svg bilan bir xil shakl (inline: tashqi resurs yo'q)
    const fav = readFileSync(new URL('../public/favicon.svg', import.meta.url), 'utf8');
    expect(html).toContain(fav.match(/ d="([^"]+)"/)[0]);
    // pastki panel: matnlar Footer bilan, qoidalar versiyasi profile.json bilan
    for (const t of ['Sergak, TATU Kiberxavfsizlik kafedrasi',
      'Passiv skan saytga hujum yubormaydi. Natija faqat skan vaqtidagi holatni ko‘rsatadi.',
      'Mas’uliyatli oshkor qilish tartibi']) {
      expect(topbar).toContain(t);
      expect(html).toContain(t);
    }
    const profile = JSON.parse(readFileSync(
      new URL('../src/generated/profile.json', import.meta.url), 'utf8'));
    expect(html).toContain(`<div>Model sergak-v2, qoidalar ${profile.rules_version}</div>`);
    expect(html).toContain('<a href="#oshkor-qilish">Mas’uliyatli oshkor qilish tartibi</a>');
    // SPEC.md: bosh harfli yorliqlar va kartochkalar yo'q
    expect(css).not.toMatch(/text-transform:\s*uppercase/);
    expect(html).not.toMatch(/class="eyebrow"/);
  });
});

