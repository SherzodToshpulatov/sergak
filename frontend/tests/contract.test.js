// mock.js shakli haqiqiy sergak-api javoblari bilan bir xilmi.
// fixtures/api/* — xotiradagi API'dan olingan (scripts/export_frontend_fixtures.py);
// api/tests/test_contract.py ular eskirmaganini tekshiradi.
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { mockScanReport, mockStats } from '../src/api/mock';

const load = (f) => JSON.parse(readFileSync(join(__dirname, 'fixtures', 'api', f), 'utf8'));
const API = {
  research: load('stats-research.json'),
  public: load('stats-public.json'),
  scan: load('scan-done.json'),
};

// Frontend ishlatadigan /stats kalitlari (README shartnomasi)
const CONTRACT = ['pool', 'rules_version', 'n_sites', 'n_valid', 'n_complete', 'n_anonymized',
  'n_other_rules', 'summary', 'per_control', 'layers', 'by_sector', 'sites'];
const keys = (o) => Object.keys(o).sort();
const itemKeys = (arr) => (arr.length ? keys(arr[0]) : null);

describe.each(['research', 'public'])('/stats?pool=%s', (pool) => {
  const api = API[pool];
  const mock = mockStats(pool);

  it('shartnoma kalitlari ikkalasida ham bor', () => {
    for (const k of CONTRACT) {
      expect(api, `API: ${k}`).toHaveProperty(k);
      expect(mock, `mock: ${k}`).toHaveProperty(k);
    }
  });

  it('ichki obyektlar kalitlari bir xil', () => {
    expect(keys(mock.summary)).toEqual(keys(api.summary));
    expect(itemKeys(mock.per_control)).toEqual(itemKeys(api.per_control));
    expect(itemKeys(mock.layers)).toEqual(itemKeys(api.layers));
    expect(itemKeys(mock.by_sector)).toEqual(itemKeys(api.by_sector));
    expect(mock.layers.map((l) => l.layer)).toEqual(api.layers.map((l) => l.layer));
    expect(mock.per_control.map((r) => r.check_id)).toEqual(api.per_control.map((r) => r.check_id));
  });

  it('turlar bir xil', () => {
    for (const k of ['n_sites', 'n_valid', 'n_complete', 'n_anonymized', 'n_other_rules']) {
      expect(typeof mock[k]).toBe(typeof api[k]);
    }
    expect(Array.isArray(mock.by_sector) && Array.isArray(api.by_sector)).toBe(true);
  });
});

it('/stats sites: research — ochiq saytlar, public — bo‘sh (M1/M2)', () => {
  expect(itemKeys(mockStats('research').sites)).toEqual(itemKeys(API.research.sites));
  expect(mockStats('research').sites.every((s) => s.anonymized === false)).toBe(true);
  expect(API.research.sites.every((s) => s.anonymized === false)).toBe(true);
  expect(mockStats('public').sites).toEqual([]);
  expect(API.public.sites).toEqual([]);
  expect(mockStats('research').n_anonymized).toBeGreaterThan(0);
});

describe('GET /scan/{id} report', () => {
  const api = API.scan.report;                 // runScan natijasi — hisobotning o'zi
  const mock = mockScanReport('https://a.example');

  it('sxema 4: kelib chiqish hisobot ichida', () => {
    expect(api.schema_version).toBe(4);
    expect(mock.schema_version).toBe(4);
    expect(api.rules_version).toBe(API.scan.rules_version);
    for (const k of ['rules_version', 'analyzer_version', 'analyzed_at', 'reanalyzed']) {
      expect(typeof mock[k], k).toBe(typeof api[k]);
    }
  });

  it('yuqori daraja kalitlari', () => {
    expect(keys(mock)).toEqual(keys(api));
    expect(mock).toHaveProperty('http_tls_verified');
    expect(mock).not.toHaveProperty('tls_verified');
  });

  it('ballar va qatlamlar', () => {
    for (const p of ['sergak-v2', 'sergak-v1']) {
      expect(keys(mock.scores[p]), p).toEqual(keys(api.scores[p]));
    }
    const layerKeys = (r) => Object.values(r.scores['sergak-v2'].layers).map(keys);
    for (const k of [...layerKeys(mock), ...layerKeys(api)]) expect(k).toEqual(['E', 'P', 'T', 'breakdown']);
  });

  it('finding kalitlari', () => {
    expect(keys(mock.findings[0])).toEqual(keys(api.findings[0]));
  });

  it('evidence: frontend ishlatadigan maydonlar', () => {
    for (const k of ['url', 'final_url', 'requested_url', 'http_probe']) {
      expect(mock.evidence).toHaveProperty(k);
      expect(api.evidence).toHaveProperty(k);
    }
  });
});
