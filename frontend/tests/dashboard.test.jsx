// Dashboard: n_other_rules > 0 bo'lsa — izoh (bitta statistikada bitta qoidalar versiyasi).
import { renderToStaticMarkup } from 'react-dom/server';
import { describe, expect, it } from 'vitest';
import { OtherRulesNote } from '../src/pages/Dashboard';
import { OTHER_RULES_NOTE } from '../src/model';

describe('OtherRulesNote', () => {
  it('n_other_rules > 0 -> izoh soni va versiya bilan', () => {
    const html = renderToStaticMarkup(<OtherRulesNote n={3} version="rules-v2.0" />);
    expect(html).toContain('yana 3 ta sayt boshqa qoidalar versiyasi');
    expect(html).toContain('rules-v2.0');
    expect(html).toContain(OTHER_RULES_NOTE(3, 'rules-v2.0'));
  });

  it.each([0, undefined, null])('n_other_rules = %s -> izoh yo‘q', (n) => {
    expect(renderToStaticMarkup(<OtherRulesNote n={n} version="rules-v2.0" />)).toBe('');
  });
});
