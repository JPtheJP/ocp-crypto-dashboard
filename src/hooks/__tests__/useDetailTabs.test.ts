/**
 * Ordering and validation of detail tabs contributed by other plugins.
 */

import { describe, expect, it, vi } from 'vitest';

vi.mock('@openshift-console/dynamic-plugin-sdk', () => ({
  useResolvedExtensions: () => [[], true, []],
}));

import { orderDetailTabs } from '../useDetailTabs';

const C = () => null;
const tab = (id: string, insertAfter?: string) => ({
  id,
  name: id.toUpperCase(),
  pluginName: 'addon',
  Component: C,
  insertAfter,
});
const ids = (tabs: { id: string }[]) => tabs.map((t) => t.id);

describe('orderDetailTabs', () => {
  it('keeps declaration order by default', () => {
    expect(ids(orderDetailTabs([tab('b'), tab('a'), tab('c')]))).toEqual(['b', 'a', 'c']);
  });

  it('places a tab right after the one it names', () => {
    expect(ids(orderDetailTabs([tab('c', 'a'), tab('a'), tab('b')]))).toEqual(['a', 'c', 'b']);
  });

  it('keeps declaration order among tabs that follow the same tab', () => {
    expect(
      ids(orderDetailTabs([tab('a'), tab('x', 'a'), tab('y', 'a'), tab('b')])),
    ).toEqual(['a', 'x', 'y', 'b']);
  });

  it('follows chains', () => {
    expect(ids(orderDetailTabs([tab('c', 'b'), tab('b', 'a'), tab('a')]))).toEqual(['a', 'b', 'c']);
  });

  it('ignores an unknown or self reference and survives a cycle', () => {
    expect(ids(orderDetailTabs([tab('a', 'nope'), tab('b', 'b')]))).toEqual(['a', 'b']);
    expect(ids(orderDetailTabs([tab('a', 'b'), tab('b', 'a'), tab('c')]))).toEqual(['c', 'a', 'b']);
  });

  it('drops reserved, malformed and duplicate ids, and entries without a name or component', () => {
    const out = orderDetailTabs([
      tab('live'),
      tab('certificates'),
      tab('Upper'),
      tab('-dash'),
      { ...tab('noname'), name: ' ' },
      { ...tab('nocomp'), Component: undefined as never },
      tab('ok'),
      { ...tab('ok'), name: 'again' },
    ]);
    expect(out.map((t) => [t.id, t.name])).toEqual([['ok', 'OK']]);
  });
});
