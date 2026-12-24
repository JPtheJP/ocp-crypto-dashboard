/**
 * RHOSO state from the add-on's backend, shared by the tab title and the
 * tab body.
 *
 *   GET /api/plugins/crypto-dashboard-rhoso/probe/rhoso          state (the
 *       backend starts its first scan by itself)
 *   GET /api/plugins/crypto-dashboard-rhoso/probe/rhoso/refresh  request a rescan
 *
 * The rescan trigger is a PATH, not a query string: the console's plugin
 * proxy drops query strings on some releases, which would turn a
 * `?refresh=1` button into a no-op.
 *
 * The title and the body are separate components that the core dashboard
 * mounts at different times, so the state lives here, outside React: one
 * poller, started by the first subscriber and stopped with the last one.
 * A failed poll keeps the last good answer, so a backend restart does not
 * blank the tab.
 */

import { useSyncExternalStore } from 'react';
import type { RhosoStatus } from './types';

export const RHOSO_URL = '/api/plugins/crypto-dashboard-rhoso/probe/rhoso';

export interface RhosoState {
  data: RhosoStatus | null;
  /** True only when the backend reports an existing control plane. */
  present: boolean;
  scanning: boolean;
  /** True while service images are being inspected in the sandbox (level 3). */
  inspecting: boolean;
  error?: string;
}

export interface RhosoStoreOptions {
  /** Poll interval while a scan runs. */
  scanPollMs?: number;
  /** Poll interval between scans, and while RHOSO is absent. */
  idlePollMs?: number;
}

export interface RhosoStore {
  subscribe: (listener: () => void) => () => void;
  getSnapshot: () => RhosoState;
  rescan: () => void;
}

export function createRhosoStore(options: RhosoStoreOptions = {}): RhosoStore {
  const scanPollMs = options.scanPollMs ?? 2500;
  const idlePollMs = options.idlePollMs ?? 60_000;

  let data: RhosoStatus | null = null;
  let error: string | undefined;
  let requested = false;
  let snapshot: RhosoState = {
    data: null,
    present: false,
    scanning: false,
    inspecting: false,
  };
  const listeners = new Set<() => void>();
  let timer: ReturnType<typeof setTimeout> | undefined;
  // Bumped whenever polling is restarted or stopped, so an answer to an
  // older request is dropped instead of scheduling a second poll chain.
  let generation = 0;

  const publish = () => {
    snapshot = {
      data,
      present: data?.present === true,
      scanning: requested || data?.scan?.status === 'running',
      inspecting: data?.libraries?.state === 'inspecting',
      error,
    };
    listeners.forEach((l) => l());
  };

  const poll = async (refresh: boolean) => {
    const mine = generation;
    let delay = idlePollMs;
    try {
      const resp = await fetch(refresh ? `${RHOSO_URL}/refresh` : RHOSO_URL, {
        credentials: 'same-origin',
        headers: { Accept: 'application/json' },
      });
      if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
      const json = (await resp.json()) as RhosoStatus;
      if (mine !== generation) return;
      data = json;
      error = undefined;
      // Keep the fast poll while a scan runs, and while service images
      // are still being inspected in the sandbox.
      if (json?.scan?.status === 'running' || json?.libraries?.state === 'inspecting') {
        delay = scanPollMs;
      }
    } catch (e) {
      if (mine !== generation) return;
      error = `OpenStack scanner unavailable (${String(e)})`;
    }
    requested = false;
    publish();
    timer = setTimeout(() => poll(false), delay);
  };

  const restart = (refresh: boolean) => {
    generation += 1;
    clearTimeout(timer);
    void poll(refresh);
  };

  return {
    subscribe(listener) {
      listeners.add(listener);
      if (listeners.size === 1) restart(false);
      return () => {
        listeners.delete(listener);
        if (listeners.size === 0) {
          generation += 1;
          clearTimeout(timer);
        }
      };
    },
    getSnapshot: () => snapshot,
    rescan() {
      requested = true;
      publish();
      restart(true);
    },
  };
}

/** The one store of the running plugin. */
export const rhosoStore = createRhosoStore();

export function useRhoso(store: RhosoStore = rhosoStore): RhosoState & { rescan: () => void } {
  const state = useSyncExternalStore(store.subscribe, store.getSnapshot);
  return { ...state, rescan: store.rescan };
}
