/**
 * The add-on's own state, shared between its tab title and its tab body
 * (two separate components, mounted by the core plugin at different
 * times). Fetches one JSON document from the add-on's own backend through
 * the console's plugin proxy.
 */

import { useSyncExternalStore } from 'react';
import { consoleFetchJSON } from '@openshift-console/dynamic-plugin-sdk';

// /api/proxy/plugin/<ConsolePlugin name>/<proxy alias>/<path on the Service>
const BACKEND_URL = '/api/proxy/plugin/crypto-dashboard-example/backend/data/hello.json';

export interface ExampleState {
  loading: boolean;
  items: string[] | null;
  error?: string;
}

let state: ExampleState = { loading: false, items: null };
let started = false;
const listeners = new Set<() => void>();

function set(next: ExampleState): void {
  state = next;
  listeners.forEach((l) => l());
}

export function load(): void {
  set({ ...state, loading: true, error: undefined });
  consoleFetchJSON(BACKEND_URL)
    .then((body: { items?: unknown }) => {
      const items = Array.isArray(body?.items) ? body.items.map(String) : [];
      set({ loading: false, items });
    })
    .catch((e: unknown) => {
      set({ loading: false, items: null, error: e instanceof Error ? e.message : String(e) });
    });
}

export function useExampleState(): ExampleState {
  if (!started) {
    started = true;
    load();
  }
  return useSyncExternalStore(
    (l) => {
      listeners.add(l);
      return () => listeners.delete(l);
    },
    () => state,
  );
}
