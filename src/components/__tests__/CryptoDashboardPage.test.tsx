/**
 * Full-page smoke test: CryptoDashboardPage with every hook mocked.
 * Guards page assembly — the title, the loading state, and that a fully
 * loaded cluster state renders every section without a render-layer
 * crash — plus the detail tabs: their order on the page, their counts and
 * spinners, and switching between them. Component internals are covered in sections.test.tsx.
 */

import { afterEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen } from '@testing-library/react';
import type { CryptoDashboardState } from '@/models/types';
import type { DetailTabLabelProps } from '@/extensions/detailTab';

const clusterState: CryptoDashboardState = {
  components: [],
  certificates: [],
  nodePolicies: [],
  tlsReadiness: 'ready',
  mlKemReadiness: 'ready',
  mlDsaReadiness: 'not-ready',
  loaded: true,
};

// Detail tabs contributed by other plugins, as the console SDK hands them
// over: already filtered by feature flags, code references resolved.
const contributed: { list: unknown[] } = { list: [] };

vi.mock('@openshift-console/dynamic-plugin-sdk', () => ({
  // Renders nothing (the real component sets the browser tab title) so the
  // page title text appears exactly once in the rendered tree.
  DocumentTitle: () => null,
  useResolvedExtensions: () => [contributed.list, true, []],
}));

vi.mock('@/hooks/useClusterCryptoConfig', () => ({
  useClusterCryptoConfig: () => clusterState,
}));

const probeState: { data: unknown; scanning: boolean } = {
  data: null,
  scanning: false,
};

vi.mock('@/hooks/useTlsProbe', () => ({
  useTlsProbe: () => ({
    data: probeState.data,
    scanning: probeState.scanning,
    error: undefined,
    rescan: vi.fn(),
  }),
}));

vi.mock('@/hooks/useFipsStatus', () => ({
  useFipsStatus: () => ({
    source: 'none',
    state: 'unknown',
    totalNodes: 0,
    reportingNodes: 0,
    enabledNodes: 0,
    mismatchedNodes: [],
    nodes: [],
  }),
}));

import CryptoDashboardPage from '../CryptoDashboardPage';

afterEach(() => {
  cleanup();
  contributed.list = [];
});

describe('CryptoDashboardPage', () => {
  it('renders the title, banner, cards, and every section when loaded', () => {
    clusterState.loaded = true;
    render(<CryptoDashboardPage />);

    expect(screen.getByText('Cluster Cryptography')).toBeTruthy();
    // Posture banner rollup (empty state -> honest unknown)
    expect(screen.getByText('Quantum readiness unknown')).toBeTruthy();
    // Data-source legend line
    expect(screen.getByText(/Data sources: green/)).toBeTruthy();
    // Four status cards
    expect(screen.getByText('Key Exchange')).toBeTruthy();
    expect(screen.getByText('Certificate Signatures')).toBeTruthy();
    expect(screen.getByText('FIPS')).toBeTruthy();
    expect(screen.getByText('Operators')).toBeTruthy();
    // Sections
    expect(screen.getByText('Component Configuration')).toBeTruthy();
    expect(screen.getByText('Node Crypto Policy Distribution')).toBeTruthy();
    expect(
      screen.getByRole('tab', { name: /^Live TLS Liveness Scan/ }),
    ).toBeTruthy();
    expect(
      screen.getByRole('tab', { name: /^Certificate Inventory/ }),
    ).toBeTruthy();
    expect(screen.getByText('Recommendations')).toBeTruthy();
  });

  it('puts the tabs under the node crypto policy and recommendations after them', () => {
    render(<CryptoDashboardPage />);
    const follows = (a: Element, b: Element) =>
      Boolean(a.compareDocumentPosition(b) & Node.DOCUMENT_POSITION_FOLLOWING);

    const policy = screen.getByText('Node Crypto Policy Distribution');
    const tabs = screen.getByRole('tablist');
    const panel = screen.getByRole('tabpanel');
    const recommendations = screen.getByText('Recommendations');
    expect(follows(policy, tabs)).toBe(true);
    expect(follows(tabs, panel)).toBe(true);
    expect(follows(panel, recommendations)).toBe(true);
  });

  it('opens on the live scan and switches to the certificate inventory', () => {
    render(<CryptoDashboardPage />);
    const live = screen.getByRole('tab', { name: /^Live TLS Liveness Scan/ });
    const certs = screen.getByRole('tab', { name: /^Certificate Inventory/ });
    expect(live.getAttribute('aria-selected')).toBe('true');
    // Only the tab title so far; the card mounts on first selection.
    expect(screen.getAllByText('Certificate Inventory').length).toBe(1);

    fireEvent.click(certs);
    expect(certs.getAttribute('aria-selected')).toBe('true');
    expect(live.getAttribute('aria-selected')).toBe('false');
    expect(screen.getAllByText('Certificate Inventory').length).toBe(2);
  });

  it('shows no endpoint count before the first scan answer', () => {
    render(<CryptoDashboardPage />);
    expect(
      screen.getAllByRole('tab').map((t) => (t.textContent ?? '').trim()),
    ).toEqual(['Live TLS Liveness Scan', 'Certificate Inventory 0certificates']);
    expect(screen.queryByLabelText(/scan running/)).toBeNull();
  });

  it('shows the endpoint count, and a spinner while the scan runs', () => {
    probeState.data = {
      status: 'running',
      targetCount: 2,
      openssl: 'OpenSSL 3.5.0',
      results: ['a', 'b'].map((ns) => ({
        id: `service/${ns}/web:443`,
        kind: 'Service',
        namespace: ns,
        name: 'web',
        host: `web.${ns}.svc`,
        port: 443,
        verdict: 'modern-tls13',
        tls12Accepted: false,
        tls13Accepted: true,
      })),
    };
    probeState.scanning = true;
    render(<CryptoDashboardPage />);

    const live = screen.getByRole('tab', { name: /^Live TLS Liveness Scan/ });
    expect((live.textContent ?? '').trim()).toBe(
      'Live TLS Liveness Scan 2endpoints probed',
    );
    expect(
      screen.getByLabelText('Live TLS Liveness Scan: scan running'),
    ).toBeTruthy();
    probeState.data = null;
    probeState.scanning = false;
  });

  it('shows the loading state before the cluster data arrives', () => {
    clusterState.loaded = false;
    render(<CryptoDashboardPage />);

    expect(
      screen.getByText('Loading cluster crypto configuration…'),
    ).toBeTruthy();
    // Sections must not render in the loading state
    expect(screen.queryByRole('tablist')).toBeNull();
    clusterState.loaded = true;
  });

  describe('tabs contributed by other plugins', () => {
    const tabNames = () =>
      screen.getAllByRole('tab').map((t) => (t.textContent ?? '').trim());
    const ext = (properties: Record<string, unknown>, pluginName = 'addon') => ({
      type: 'crypto-dashboard.detail-tab',
      pluginName,
      uid: `${pluginName}[${String(properties.id)}]`,
      properties,
    });

    it('adds a contributed tab after the built-in ones and mounts it on selection', () => {
      const Body = vi.fn(() => <p>addon body</p>);
      contributed.list = [ext({ id: 'addon', name: 'Addon View', component: Body })];
      render(<CryptoDashboardPage />);

      expect(tabNames()).toEqual([
        'Live TLS Liveness Scan',
        'Certificate Inventory 0certificates',
        'Addon View',
      ]);
      expect(Body).not.toHaveBeenCalled();
      fireEvent.click(screen.getByRole('tab', { name: 'Addon View' }));
      expect(screen.getByText('addon body')).toBeTruthy();
    });

    it('lets the add-on render its title with the dashboard tab label', () => {
      contributed.list = [
        ext({
          id: 'addon',
          name: 'Addon View',
          component: () => null,
          label: ({ name, TabLabel }: DetailTabLabelProps) => (
            <TabLabel text={name} count={7} countLabel="things" busy />
          ),
        }),
      ];
      render(<CryptoDashboardPage />);
      expect(tabNames()[2]).toBe('Addon View 7things');
      expect(screen.getByLabelText('Addon View: scan running')).toBeTruthy();
    });

    it('ignores malformed, duplicate and reserved ids', () => {
      contributed.list = [
        ext({ id: 'live', name: 'Hijack', component: () => null }),
        ext({ id: 'Bad Id', name: 'Bad', component: () => null }),
        ext({ id: 'no-name', component: () => null }),
        ext({ id: 'ok', name: 'First', component: () => null }),
        ext({ id: 'ok', name: 'Second', component: () => null }),
      ];
      render(<CryptoDashboardPage />);
      expect(tabNames().slice(2)).toEqual(['First']);
    });

    it('contains a crashing tab body and a crashing title', () => {
      const quiet = vi.spyOn(console, 'error').mockImplementation(() => undefined);
      const Boom = () => {
        throw new Error('addon bug');
      };
      contributed.list = [
        ext({ id: 'addon', name: 'Addon View', component: Boom, label: Boom }, 'broken-addon'),
      ];
      render(<CryptoDashboardPage />);
      // Title falls back to the plain name.
      const tab = screen.getByRole('tab', { name: 'Addon View' });
      fireEvent.click(tab);
      expect(screen.getByText('"Addon View" could not be displayed')).toBeTruthy();
      expect(screen.getByText('broken-addon')).toBeTruthy();
      // The rest of the page is still there.
      expect(screen.getByText('Recommendations')).toBeTruthy();
      quiet.mockRestore();
    });

    it('falls back to the live scan when the selected contributed tab goes away', () => {
      contributed.list = [ext({ id: 'addon', name: 'Addon View', component: () => <p>addon body</p> })];
      const { rerender } = render(<CryptoDashboardPage />);
      fireEvent.click(screen.getByRole('tab', { name: 'Addon View' }));
      expect(screen.getByText('addon body')).toBeTruthy();

      contributed.list = [];
      rerender(<CryptoDashboardPage />);
      expect(screen.queryByRole('tab', { name: 'Addon View' })).toBeNull();
      expect(
        screen
          .getByRole('tab', { name: /^Live TLS Liveness Scan/ })
          .getAttribute('aria-selected'),
      ).toBe('true');
    });
  });
});
