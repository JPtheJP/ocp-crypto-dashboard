/**
 * Tab body and title: every backend answer gets an explanation, and the
 * title shows the probed-port count through the core's TabLabel.
 */

import { afterEach, describe, expect, it, vi } from 'vitest';
import { cleanup, render, screen } from '@testing-library/react';
import type { RhosoState } from '../rhosoStore';

const state: { current: RhosoState } = {
  current: { data: null, present: false, scanning: false, inspecting: false },
};

vi.mock('../rhosoStore', () => ({
  useRhoso: () => ({ ...state.current, rescan: vi.fn() }),
}));
vi.mock('../components/RhosoSection', () => ({
  RhosoSection: () => <p>the section</p>,
}));
vi.mock('../components/RhosoServiceCrypto', () => ({
  RhosoServiceCrypto: () => <p>the service crypto</p>,
}));

import RhosoTab from '../RhosoTab';
import RhosoTabLabel from '../RhosoTabLabel';
import RhosoServicesTab from '../RhosoServicesTab';
import RhosoServicesTabLabel from '../RhosoServicesTabLabel';

const present = (results: unknown[]) =>
  ({
    present: true,
    detection: 'ok',
    controlPlanes: [],
    nodeSets: [],
    certificates: [],
    certificatesState: 'ok',
    scan: { status: 'complete', targetCount: results.length, openssl: 'OpenSSL', results },
  }) as unknown as RhosoState['data'];

afterEach(() => {
  cleanup();
  state.current = { data: null, present: false, scanning: false, inspecting: false };
});

describe('RhosoTab', () => {
  it('shows a spinner until the backend answers', () => {
    render(<RhosoTab />);
    expect(screen.getByLabelText('Loading OpenStack cryptography')).toBeTruthy();
  });

  it('says so when the backend does not answer', () => {
    state.current = { data: null, present: false, scanning: false, inspecting: false, error: 'HTTP 502' };
    render(<RhosoTab />);
    expect(screen.getByText('OpenStack scanner unavailable')).toBeTruthy();
  });

  it('explains a cluster with the resource types but no control plane', () => {
    state.current = {
      data: { present: false, detection: 'ok' } as RhosoState['data'],
      present: false,
      scanning: false,
    inspecting: false,
    };
    render(<RhosoTab />);
    expect(screen.getByText('No OpenStack control plane found')).toBeTruthy();
  });

  it('points at the role when the listing is denied', () => {
    state.current = {
      data: { present: null, detection: 'denied' } as RhosoState['data'],
      present: false,
      scanning: false,
    inspecting: false,
    };
    render(<RhosoTab />);
    expect(screen.getByText('Cannot tell whether OpenStack is deployed')).toBeTruthy();
    expect(screen.getByText(/access denied/)).toBeTruthy();
  });

  it('renders the section when a control plane is present', () => {
    state.current = { data: present([]), present: true, scanning: false, inspecting: false };
    render(<RhosoTab />);
    expect(screen.getByText('the section')).toBeTruthy();
  });
});

describe('RhosoTabLabel', () => {
  const TabLabel = (p: { text: string; count: number | null; countLabel: string; busy?: boolean }) => (
    <span>
      {p.text}|{String(p.count)}|{p.countLabel}|{String(p.busy)}
    </span>
  );

  it('has no count before a control plane is known', () => {
    render(<RhosoTabLabel name="OpenStack" TabLabel={TabLabel} />);
    expect(screen.getByText('OpenStack|null|ports probed|false')).toBeTruthy();
  });

  it('counts probed ports and shows the scan as busy', () => {
    state.current = { data: present([{}, {}, {}]), present: true, scanning: true, inspecting: false };
    render(<RhosoTabLabel name="OpenStack" TabLabel={TabLabel} />);
    expect(screen.getByText('OpenStack|3|ports probed|true')).toBeTruthy();
  });
});

describe('RhosoServicesTab', () => {
  it('explains itself the same way when there is no control plane', () => {
    state.current = {
      data: { present: false, detection: 'ok' } as RhosoState['data'],
      present: false,
      scanning: false,
    inspecting: false,
    };
    render(<RhosoServicesTab />);
    expect(screen.getByText('No OpenStack control plane found')).toBeTruthy();
  });

  it('shows the detection levels above the service crypto', () => {
    state.current = { data: present([]), present: true, scanning: false, inspecting: false };
    render(<RhosoServicesTab />);
    expect(screen.getByRole('button', { name: /^Detection levels: 1 of 3 active/ })).toBeTruthy();
    expect(screen.getByText('the service crypto')).toBeTruthy();
  });

  it('title counts distinct components, not ports', () => {
    const TabLabel = (p: { text: string; count: number | null; countLabel: string }) => (
      <span>
        {p.text}|{String(p.count)}|{p.countLabel}
      </span>
    );
    state.current = {
      data: present([
        { component: 'Keystone', verdict: 'legacy-tls12' },
        { component: 'Keystone', verdict: 'legacy-tls12' },
        { component: 'Galera', verdict: 'legacy-tls12' },
      ]),
      present: true,
      scanning: false,
    inspecting: false,
    };
    render(<RhosoServicesTabLabel name="Services" TabLabel={TabLabel} />);
    expect(screen.getByText('Services|2|components')).toBeTruthy();
  });
});
