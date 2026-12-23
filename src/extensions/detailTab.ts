/**
 * Extension point: detail tabs contributed by other console plugins.
 *
 * The dashboard page shows its detail views (live scan, certificate
 * inventory) as tabs. Another dynamic plugin can add tabs after them by
 * declaring extensions of this type in its own console-extensions.json:
 *
 *   {
 *     "type": "crypto-dashboard.detail-tab",
 *     "properties": {
 *       "id": "my-tab",
 *       "name": "My Tab",
 *       "component": { "$codeRef": "MyTab" },
 *       "label": { "$codeRef": "MyTabLabel" }
 *     },
 *     "flags": { "required": ["MY_FEATURE_PRESENT"] }
 *   }
 *
 * The contributing plugin owns everything behind the tab: its data, its
 * backend (proxied through its own ConsolePlugin resource) and when the
 * tab is shown (console feature flags, as above). This plugin only
 * renders what is contributed. See docs/EXTENDING.md.
 *
 * This file is the contract. Changing a property here is a breaking
 * change for add-on plugins and needs a major (pre-1.0: minor) version
 * bump of this plugin, which add-ons pin in their `dependencies`.
 */

import type React from 'react';
import type { CodeRef, Extension } from '@openshift-console/dynamic-plugin-sdk/lib/types';
import type { TabLabelProps } from '@/components/TabLabel';

export const DETAIL_TAB_EXTENSION_TYPE = 'crypto-dashboard.detail-tab';

/** Tab keys of the built-in tabs; a contributed tab cannot reuse them. */
export const BUILT_IN_TAB_IDS = ['live', 'certificates'] as const;

/** Props handed to a contributed `label` component. */
export interface DetailTabLabelProps {
  /** The extension's `name`. */
  name: string;
  /**
   * The dashboard's own tab title component (text, optional count badge,
   * optional spinner), so contributed tabs look like the built-in ones
   * without the add-on copying it.
   */
  TabLabel: React.ComponentType<TabLabelProps>;
}

export type DetailTabExtension = Extension<
  typeof DETAIL_TAB_EXTENSION_TYPE,
  {
    /** Stable tab key: lower-case letters, digits and dashes. */
    id: string;
    /** Plain-text title; also the fallback when `label` is absent or fails. */
    name: string;
    /** The tab body. Mounted on first selection, then kept mounted. */
    component: CodeRef<React.ComponentType>;
    /** Optional title component, for a count or a busy spinner. */
    label?: CodeRef<React.ComponentType<DetailTabLabelProps>>;
    /** Place this tab after the contributed tab with this id. */
    insertAfter?: string;
  }
>;

export const isDetailTab = (e: Extension): e is DetailTabExtension =>
  e.type === DETAIL_TAB_EXTENSION_TYPE;
