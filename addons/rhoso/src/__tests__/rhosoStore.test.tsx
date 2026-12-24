/**
 * Store tests — presence gating, the path-based rescan trigger, polling
 * cadence, and that the tab title and body share one poller. fetch is
 * mocked.
 */

import type { Mock } from 'vitest';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { act, cleanup, renderHook, waitFor } from '@testing-library/react';
import { createRhosoStore, RHOSO_URL, useRhoso } from '../rhosoStore';

const ok = (body: unknown) => ({ ok: true, status: 200, json: async () => body });
const scan = (status: string) => ({
  status,
  targetCount: 0,
  openssl: 'OpenSSL',
  results: [],
});
const presentBody = (status = 'complete') => ({
  present: true,
  detection: 'ok',
  controlPlanes: [],
  nodeSets: [],
  certificates: [],
  certificatesState: 'ok',
  scan: scan(status),
});

let fetchMock: Mock;
const use = (scanPollMs?: number, idlePollMs?: number) => {
  const store = createRhosoStore({ scanPollMs, idlePollMs });
  return { store, ...renderHook(() => useRhoso(store)) };
};

beforeEach(() => {
  fetchMock = vi.fn();
  vi.stubGlobal('fetch', fetchMock);
});

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

describe('rhosoStore', () => {
  it('uses the add-on plugin path, not the core plugin one', () => {
    expect(RHOSO_URL).toBe('/api/plugins/crypto-dashboard-rhoso/probe/rhoso');
  });

  it('is not present before the backend answers', () => {
    fetchMock.mockReturnValue(new Promise(() => undefined));
    const { result } = use();
    expect(result.current.present).toBe(false);
    expect(result.current.data).toBeNull();
  });

  it('first request is a plain GET (the backend self-starts its scan)', async () => {
    fetchMock.mockResolvedValue(ok(presentBody()));
    use();
    await waitFor(() => expect(fetchMock).toHaveBeenCalled());
    expect(fetchMock.mock.calls[0][0]).toBe(RHOSO_URL);
  });

  it('is present when a control plane is reported', async () => {
    fetchMock.mockResolvedValue(ok(presentBody()));
    const { result } = use();
    await waitFor(() => expect(result.current.present).toBe(true));
    expect(result.current.scanning).toBe(false);
  });

  it('is not present when no control plane exists', async () => {
    fetchMock.mockResolvedValue(ok({ present: false, detection: 'ok' }));
    const { result } = use();
    await waitFor(() => expect(result.current.data).not.toBeNull());
    expect(result.current.present).toBe(false);
  });

  it('is not present when the backend cannot tell (present: null)', async () => {
    fetchMock.mockResolvedValue(ok({ present: null, detection: 'denied' }));
    const { result } = use();
    await waitFor(() => expect(result.current.data).not.toBeNull());
    expect(result.current.present).toBe(false);
  });

  it('reports an error and no data when the backend is unreachable', async () => {
    fetchMock.mockResolvedValue({ ok: false, status: 502, json: async () => ({}) });
    const { result } = use();
    await waitFor(() => expect(result.current.error).toBeTruthy());
    expect(result.current.present).toBe(false);
    expect(result.current.data).toBeNull();
  });

  it('rescan uses the /refresh path, never a query string', async () => {
    fetchMock.mockResolvedValue(ok(presentBody()));
    const { result } = use();
    await waitFor(() => expect(result.current.present).toBe(true));

    fetchMock.mockResolvedValue(ok(presentBody('running')));
    act(() => result.current.rescan());
    expect(result.current.scanning).toBe(true);
    await waitFor(() => expect(fetchMock.mock.calls.length).toBe(2));
    expect(fetchMock.mock.calls[1][0]).toBe(`${RHOSO_URL}/refresh`);
    expect(String(fetchMock.mock.calls[1][0])).not.toContain('?');
    await waitFor(() => expect(result.current.scanning).toBe(true));
  });

  it('polls quickly while a scan runs, with plain GETs', async () => {
    fetchMock
      .mockResolvedValueOnce(ok(presentBody('running')))
      .mockResolvedValue(ok(presentBody('complete')));
    const { result } = use(10, 60_000);
    await waitFor(() => expect(fetchMock.mock.calls.length).toBe(2));
    expect(fetchMock.mock.calls[1][0]).toBe(RHOSO_URL);
    await waitFor(() => expect(result.current.scanning).toBe(false));
  });

  it('polls quickly while service images are being inspected', async () => {
    fetchMock
      .mockResolvedValueOnce(
        ok({ ...presentBody('complete'), libraries: { state: 'inspecting', images: [] } }),
      )
      .mockResolvedValue(ok(presentBody('complete')));
    const { result } = use(10, 60_000);
    await waitFor(() => expect(fetchMock.mock.calls.length).toBe(2));
    await waitFor(() => expect(result.current.inspecting).toBe(false));
    expect(result.current.scanning).toBe(false);
  });

  it('keeps the last good answer when a later poll fails', async () => {
    fetchMock
      .mockResolvedValueOnce(ok(presentBody('running')))
      .mockRejectedValue(new Error('down'));
    const { result } = use(10, 60_000);
    await waitFor(() => expect(result.current.error).toBeTruthy());
    expect(result.current.present).toBe(true);
  });

  it('keeps checking while RHOSO is absent, so it appears when deployed', async () => {
    fetchMock
      .mockResolvedValueOnce(ok({ present: false, detection: 'ok' }))
      .mockResolvedValue(ok(presentBody()));
    const { result } = use(10, 10);
    await waitFor(() => expect(result.current.present).toBe(true));
  });

  it('answers two subscribers with one request', async () => {
    fetchMock.mockResolvedValue(ok(presentBody()));
    const store = createRhosoStore({ scanPollMs: 10, idlePollMs: 60_000 });
    const title = renderHook(() => useRhoso(store));
    const body = renderHook(() => useRhoso(store));
    await waitFor(() => expect(body.result.current.present).toBe(true));
    expect(title.result.current.present).toBe(true);
    expect(fetchMock.mock.calls.length).toBe(1);
  });

  it('stops polling when the last subscriber leaves', async () => {
    fetchMock.mockResolvedValue(ok(presentBody()));
    const store = createRhosoStore({ scanPollMs: 10, idlePollMs: 10 });
    const title = renderHook(() => useRhoso(store));
    const body = renderHook(() => useRhoso(store));
    await waitFor(() => expect(fetchMock.mock.calls.length).toBeGreaterThan(2));

    title.unmount();
    await waitFor(() => expect(fetchMock.mock.calls.length).toBeGreaterThan(3));
    body.unmount();
    const after = fetchMock.mock.calls.length;
    await new Promise((r) => setTimeout(r, 80));
    expect(fetchMock.mock.calls.length).toBe(after);
  });
});
