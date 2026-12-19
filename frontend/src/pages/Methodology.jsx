// /metodika — Sergak qanday o'lchaydi (Figma "8. Metodika").
// Og'irliklar va chegaralar faqat profile.json dan (model.js) — bu yerda son yozilmaydi.

import { LAYERS, LAYER_ORDER, LAYER_WEIGHTS, THEATER_MIN_P, THEATER_MIN_T, fmtNum, nominalWeights } from '../model';
import { StatusMark } from '../components/ui';

const FORMULAS = [
  { title: 'Nominal qamrov', f: 'P = Σ w·bor / Σ w', text: 'Mavjud nazoratlarning og‘irlikdagi ulushi, 0 dan 100 gacha.' },
  { title: 'Samarali himoya', f: 'E = Σ w·q / Σ w', text: 'Xuddi shu hisob, lekin har bir nazorat sifati q bilan, 0 dan 1 gacha.' },
  {
    title: 'Soxta xavfsizlik indeksi', f: 'T = (P − E) / P',
    text: `P kamida ${THEATER_MIN_P} va T kamida ${fmtNum(THEATER_MIN_T, 2)} bo‘lsa, sayt soxta xavfsizlik zonasida. Chegara dastlabki.`,
  },
];

const STATES = [
  ['ok', 1, 'Nazorat bor va himoya qiladi, q = 1.'],
  ['misconfigured', 0.5, 'Nazorat bor, lekin himoya to‘liq emas. Masalan, HSTS muddati juda qisqa.'],
  ['misconfigured', 0, 'Nazorat bor, lekin hech narsani to‘xtatmaydi, q = 0. Masalan, DMARC p=none.'],
  ['missing', 0, 'Nazorat topilmadi. P ni ham, E ni ham pasaytiradi.'],
  ['not_applicable', 0, 'Saytga aloqasi yo‘q, masalan cookie o‘rnatilmagan. Hisobga kirmaydi.'],
  ['not_measured', 0, 'Tarmoq xatosi sabab aniqlanmadi. Hisobga kirmaydi va hisobot to‘liq emas deb belgilanadi.'],
];

function layerWeightsText() {
  const groups = {};
  for (const l of LAYER_ORDER) (groups[LAYER_WEIGHTS[l]] ||= []).push(LAYERS[l].label.toLowerCase());
  const parts = Object.entries(groups).sort((a, b) => b[0] - a[0])
    .map(([w, ls]) => `${ls.join(' va ')} ${ls.length > 1 ? 'qatlamlari' : ''} ${fmtNum(Number(w), Number(w) % 1 ? 1 : 0)}`.replace(/\s+/g, ' '));
  const s = parts.join(', ');
  return `${s.charAt(0).toUpperCase()}${s.slice(1)} og‘irlikda. Foiz — nazoratning umumiy balldagi ulushi.`;
}

export default function Methodology() {
  const weights = nominalWeights();
  const max = Math.max(...Object.values(weights).flatMap((l) => l.controls.map((c) => c.weight)));
  return (
    <article className="method">
      <section className="band band-surface">
        <h1 className="t-sarlavha-sahifa">Sergak qanday o‘lchaydi</h1>
        <p className="sec-desc">
          Har bir nazorat ikki marta baholanadi: u saytda bormi va brauzer uni haqiqatan bajaradimi.
          Ball shu ikki javobdan hisoblanadi.
        </p>
        <dl className="formulas">
          {FORMULAS.map((x) => (
            <div key={x.title} className="formula">
              <dt>{x.title}</dt>
              <dd className="formula-f t-kod">{x.f}</dd>
              <dd className="formula-text">{x.text}</dd>
            </div>
          ))}
        </dl>
      </section>

      <section className="band band-page" aria-labelledby="holatlar">
        <h2 id="holatlar" className="t-sarlavha-bolim">Holatlar nimani bildiradi</h2>
        <dl className="states-list">
          {STATES.map(([status, q, text]) => (
            <div key={`${status}${q}`}>
              <dt><StatusMark status={status} q={q} /></dt>
              <dd>{text}</dd>
            </div>
          ))}
        </dl>

        <h2 className="t-sarlavha-bolim weights-title">Og‘irliklar</h2>
        <p className="sec-desc">{layerWeightsText()}</p>
        <div className="weights">
          {LAYER_ORDER.map((l) => (
            <div key={l} className="weights-layer">
              <h3>{LAYERS[l].label}, {fmtNum(weights[l].share, 0)}%</h3>
              <ul>
                {weights[l].controls.map((c) => (
                  <li key={c.id}>
                    <span className="w-name">{c.label}</span>
                    <span className="w-val t-raqam-qator">{fmtNum(c.weight)}%</span>
                    <span className="w-bar" aria-hidden="true"><i style={{ width: `${(100 * c.weight) / max}%` }} /></span>
                  </li>
                ))}
              </ul>
            </div>
          ))}
        </div>
      </section>

      <section className="band band-surface" aria-labelledby="aytmaydi">
        <h2 id="aytmaydi" className="t-sarlavha-bolim">Nimani aytmaydi</h2>
        <p className="prose">
          Yuqori E sayt buzib bo‘lmas degani emas. Passiv skan ilova kodidagi zaifliklarni ko‘rmaydi va
          faqat skan vaqtidagi holatni aks ettiradi. Og‘irliklar muallifning metodik tanlovi, asosi
          dissertatsiyada keltirilgan.
        </p>
      </section>

      <section id="oshkor-qilish" className="band band-page" aria-labelledby="oshkor">
        <h2 id="oshkor" className="t-sarlavha-bolim">Mas’uliyatli oshkor qilish</h2>
        <p className="prose">
          Tadqiqot to‘plamidagi saytlar sukut bo‘yicha anonimlashtiriladi: ular faqat jamlangan
          ko‘rsatkichlarda (medianalar, ulushlar) hisobga olinadi va statistika yoki reytingda alohida
          nuqta yoki qator sifatida chiqmaydi. Sayt nomi faqat natijasi ochiq deb belgilangan saytlar
          uchun ko‘rsatiladi. Sergak.dev orqali qilingan skan natijasini uning havolasini bilgan kishi
          ko‘ra oladi.
        </p>
        <p className="prose">
          Sayt egalari uchun skaner haqida ma’lumot va bog‘lanish:{' '}
          <a href="/scanner/">sergak.dev/scanner</a>.
        </p>
      </section>
    </article>
  );
}
