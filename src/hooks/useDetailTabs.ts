/**
 * Resolves the detail tabs contributed by other plugins into a clean,
 * ordered list. Defensive on purpose: the entries come from other
 * plugins' console-extensions.json, so anything malformed is dropped
 * instead of breaking the page.
 */

import type React from 'react';
import { useMemo } from 'react';
import { useResolvedExtensions } from '@openshift-console/dynamic-plugin-sdk';
import {
  BUILT_IN_TAB_IDS,
  isDetailTab,
  type DetailTabExtension,
  type DetailTabLabelProps,
} from '@/extensions/detailTab';

export interface ContributedDetailTab {
  id: string;
  name: string;
  /** Name of the plugin that contributed the tab, for error messages. */
  pluginName: string;
  Component: React.ComponentType;
  Label?: React.ComponentType<DetailTabLabelProps>;
}

const ID_PATTERN = /^[a-z0-9][a-z0-9-]{0,62}$/;

interface Candidate extends ContributedDetailTab {
  insertAfter?: string;
}

/** Exported for tests: validation, de-duplication and ordering. */
export function orderDetailTabs(candidates: Candidate[]): ContributedDetailTab[] {
  const reserved = new Set<string>(BUILT_IN_TAB_IDS);
  const seen = new Set<string>();
  const valid: Candidate[] = [];
  for (const c of candidates) {
    if (typeof c.id !== 'string' || !ID_PATTERN.test(c.id)) continue;
    if (reserved.has(c.id) || seen.has(c.id)) continue;
    if (typeof c.name !== 'string' || c.name.trim() === '') continue;
    if (typeof c.Component !== 'function' && typeof c.Component !== 'object') continue;
    seen.add(c.id);
    valid.push(c);
  }

  // Declaration order, except that a tab naming a known `insertAfter`
  // goes right behind that tab. Unknown or cyclic references are ignored.
  const ordered: Candidate[] = valid.filter(
    (c) => !c.insertAfter || c.insertAfter === c.id || !seen.has(c.insertAfter),
  );
  let pending = valid.filter((c) => !ordered.includes(c));
  while (pending.length > 0) {
    const placeable = pending.filter((c) => ordered.some((o) => o.id === c.insertAfter));
    if (placeable.length === 0) {
      ordered.push(...pending); // cycle: keep them, in declaration order
      break;
    }
    for (const c of placeable) {
      let at = ordered.findIndex((o) => o.id === c.insertAfter) + 1;
      // Keep declaration order among tabs that follow the same tab.
      while (at < ordered.length && ordered[at].insertAfter === c.insertAfter) at += 1;
      ordered.splice(at, 0, c);
    }
    pending = pending.filter((c) => !placeable.includes(c));
  }

  return ordered.map(({ id, name, pluginName, Component, Label }) => ({
    id,
    name,
    pluginName,
    Component,
    Label,
  }));
}

export function useDetailTabs(): ContributedDetailTab[] {
  // Extensions whose code references fail to resolve are left out by the
  // SDK; the console reports them on its own plugin status page.
  const [extensions] = useResolvedExtensions<DetailTabExtension>(isDetailTab);
  return useMemo(
    () =>
      orderDetailTabs(
        (extensions ?? []).map((e) => ({
          id: e.properties?.id,
          name: e.properties?.name,
          pluginName: e.pluginName ?? 'unknown plugin',
          Component: e.properties?.component as React.ComponentType,
          Label: e.properties?.label as
            | React.ComponentType<DetailTabLabelProps>
            | undefined,
          insertAfter: e.properties?.insertAfter,
        })),
      ),
    [extensions],
  );
}
