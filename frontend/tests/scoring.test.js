// model.js (scoreLayer/scoreV2) backend sergak/scoring.py bilan bir xil natija
// beradimi — saqlangan haqiqiy hisobotlarda (review/ va sintetik korpus).
// Fixture'lar: python scripts/export_frontend_fixtures.py
import { readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { LAYER_ORDER, pyRound, scoreLayer, scoreV2 } from '../src/model';

const DIR = join(__dirname, 'fixtures', 'reports');
const REPORTS = readdirSync(DIR).filter((f) => f.endsWith('.json'))
  .map((f) => [f, JSON.parse(readFileSync(join(DIR, f), 'utf8'))]);
const TOL = 0.1;

function close(got, want, what) {
  if (want === null) return expect(got, what).toBeNull();
  expect(got, what).not.toBeNull();
  expect(Math.abs(got - want), `${what}: ${got} != ${want}`).toBeLessThanOrEqual(TOL);
}

function closeMap(got, want, what) {
  expect(Object.keys(got).sort(), what).toEqual(Object.keys(want).sort());
  for (const k of Object.keys(want)) close(got[k], want[k], `${what}.${k}`);
}

it('kamida 3 ta review/ hisoboti bor', () => {
  expect(REPORTS.filter(([f]) => !f.startsWith('corpus-')).length).toBeGreaterThanOrEqual(3);
});

it('pyRound — Python round() kabi', () => {
  // python3 -c "print(round(31.25,1), round(0.125,2), round(2.675,2), round(-1.25,1), round(0.35,1))"
  expect([pyRound(31.25, 1), pyRound(0.125, 2), pyRound(2.675, 2), pyRound(-1.25, 1), pyRound(0.35, 1)])
    .toEqual([31.2, 0.12, 2.67, -1.2, 0.3]);
});

describe.each(REPORTS)('%s', (_, report) => {
  const backend = report.scores['sergak-v2'];
  const front = scoreV2(report.findings);

  it('umumiy P/E/T va is_theater', () => {
    for (const k of ['P', 'E', 'T']) close(front[k], backend[k], k);
    expect(front.is_theater).toBe(backend.is_theater);
  });

  it('breakdown (P−E ga hissa)', () => {
    closeMap(front.breakdown, backend.breakdown, 'breakdown');
  });

  it('qatlamlar: scoreLayer va scoreV2.layers', () => {
    expect(Object.keys(front.layers).sort()).toEqual(Object.keys(backend.layers).sort());
    for (const l of LAYER_ORDER) {
      const want = backend.layers[l];
      const got = scoreLayer(l, report.findings);
      if (!want) {
        expect(got, l).toBeNull();
        continue;
      }
      for (const k of ['P', 'E', 'T']) close(got[k], want[k], `${l}.${k}`);
      closeMap(got.breakdown, want.breakdown, `${l}.breakdown`);
    }
  });

  it('not_applicable, not_measured, hygiene_issues', () => {
    expect(front.not_applicable).toEqual(backend.not_applicable);
    expect(front.not_measured).toEqual(backend.not_measured);
    expect(front.hygiene_issues).toEqual(backend.hygiene_issues);
  });
});
