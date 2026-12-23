/**
 * Hook tests for useTlsProfiles — component construction across cluster
 * versions. Pins the round-two review fix: a user who cannot read
 * ClusterVersion must see Unknown TLS minimums with explanatory notes —
 * never a guessed Intermediate — and the etcd row must follow the same
 * platform-default resolution, including the unknown branch.
 */

import { beforeEach, describe, expect, it, vi } from 'vitest';
import { renderHook } from '@testing-library/react';

const fixtures: Record<string, { data: unknown; loaded: boolean }> = {};

vi.mock('@openshift-console/dynamic-plugin-sdk', () => ({
  // Kind-aware watch mock: each watch call keyed by GVK kind so
  // name-colliding singletons ('cluster' for both APIServer and Etcd)
  // return distinct data.
  useK8sWatchResource: vi.fn((opts: { groupVersionKind?: { kind?: string } }) => {
    const kind = opts?.groupVersionKind?.kind ?? '';
    const w = fixtures[kind] ?? { data: undefined, loaded: true };
    return [w.data, w.loaded, undefined];
  }),
}));

import { useTlsProfiles } from '../useTlsProfiles';

function setFixtures(over: Record<string, unknown>) {
  for (const k of Object.keys(fixtures)) delete fixtures[k];
  for (const [k, data] of Object.entries(over)) {
    fixtures[k] = { data, loaded: true };
  }
}

const INGRESS_ROW = {
  metadata: { name: 'default' },
  spec: {},
};

describe('useTlsProfiles component construction', () => {
  beforeEach(() => {
    setFixtures({});
  });

  it('on OCP 5.x with the APIServer set to Modern, unset ingress and etcd follow it', () => {
    setFixtures({
      ClusterVersion: { status: { desired: { version: '5.0.3' } } },
      APIServer: { spec: { tlsSecurityProfile: { type: 'Modern' } } },
      IngressController: [INGRESS_ROW],
      KubeletConfig: [],
      Etcd: { metadata: {} },
    });

    const { result } = renderHook(() => useTlsProfiles());
    expect(result.current.loaded).toBe(true);

    const byName = Object.fromEntries(
      result.current.components.map((c) => [c.name, c]),
    );

    expect(byName['API Server']).toMatchObject({
      tlsMinVersion: 'TLS1.3',
      tlsProfile: 'Modern',
      notes: 'TLS profile: Modern',
    });
    expect(byName['Ingress: default']).toMatchObject({
      tlsMinVersion: 'TLS1.3',
      tlsProfile: 'Modern',
      tlsProfileSource: 'apiserver',
      notes: 'Follows the APIServer profile (Modern)',
    });
    expect(byName['etcd']).toMatchObject({
      tlsMinVersion: 'TLS1.3',
      tlsProfileSource: 'apiserver',
      notes: 'etcd TLS is managed by the etcd operator; follows the APIServer profile (Modern)',
    });
  });

  it('on OCP 5.x with nothing set, unset rows use the Modern platform default', () => {
    setFixtures({
      ClusterVersion: { status: { desired: { version: '5.0.3' } } },
      APIServer: { spec: {} },
      IngressController: [INGRESS_ROW],
      KubeletConfig: [],
      Etcd: { metadata: {} },
    });
    const { result } = renderHook(() => useTlsProfiles());
    const byName = Object.fromEntries(
      result.current.components.map((c) => [c.name, c]),
    );
    expect(byName['Ingress: default']).toMatchObject({
      tlsMinVersion: 'TLS1.3',
      tlsProfileSource: 'platform',
      notes: 'Using platform default profile (Modern)',
    });
    expect(byName['etcd']).toMatchObject({
      tlsMinVersion: 'TLS1.3',
      notes:
        'etcd TLS is managed by the etcd operator; follows the platform default profile (Modern) for this OpenShift version',
    });
  });

  it('4.22 after TLS 1.3 preparation: explicit Modern everywhere, etcd follows the APIServer', () => {
    setFixtures({
      ClusterVersion: { status: { desired: { version: '4.22.25' } } },
      APIServer: { spec: { tlsSecurityProfile: { type: 'Modern', modern: {} } } },
      IngressController: [
        { metadata: { name: 'default' }, spec: { tlsSecurityProfile: { type: 'Modern', modern: {} } } },
      ],
      KubeletConfig: [
        { metadata: { name: 'pool-kc' }, spec: { tlsSecurityProfile: { type: 'Modern', modern: {} } } },
        { metadata: { name: 'no-profile-kc' }, spec: { kubeletConfig: { maxPods: 250 } } },
      ],
      Etcd: { metadata: {} },
    });
    const { result } = renderHook(() => useTlsProfiles());
    const byName = Object.fromEntries(
      result.current.components.map((c) => [c.name, c]),
    );
    expect(byName['API Server']).toMatchObject({ tlsMinVersion: 'TLS1.3', tlsProfileSource: 'explicit' });
    expect(byName['Ingress: default']).toMatchObject({
      tlsMinVersion: 'TLS1.3', tlsProfile: 'Modern', tlsProfileSource: 'explicit',
    });
    expect(byName['Kubelet: pool-kc']).toMatchObject({
      tlsMinVersion: 'TLS1.3', tlsProfile: 'Modern', tlsProfileSource: 'explicit',
    });
    // A KubeletConfig without a TLS profile does not change kubelet TLS
    // and gets no row of its own.
    expect(byName['Kubelet: no-profile-kc']).toBeUndefined();
    expect(byName['etcd']).toMatchObject({ tlsMinVersion: 'TLS1.3', tlsProfileSource: 'apiserver' });
  });

  it('a Custom APIServer profile is inherited with its own minimum', () => {
    setFixtures({
      ClusterVersion: { status: { desired: { version: '4.22.25' } } },
      APIServer: {
        spec: { tlsSecurityProfile: { type: 'Custom', custom: { minTLSVersion: 'VersionTLS13', ciphers: [] } } },
      },
      IngressController: [INGRESS_ROW],
      KubeletConfig: [],
      Etcd: { metadata: {} },
    });
    const { result } = renderHook(() => useTlsProfiles());
    const byName = Object.fromEntries(
      result.current.components.map((c) => [c.name, c]),
    );
    expect(byName['Ingress: default']).toMatchObject({
      tlsMinVersion: 'TLS1.3', tlsProfile: 'Custom', tlsProfileSource: 'apiserver',
    });
    expect(byName['etcd']).toMatchObject({ tlsMinVersion: 'TLS1.3' });
  });

  it('unreadable ClusterVersion, explicit APIServer profile: unset rows follow it (known, not guessed)', () => {
    setFixtures({
      IngressController: [INGRESS_ROW],
      APIServer: { spec: { tlsSecurityProfile: { type: 'Old' } } },
      KubeletConfig: [],
      Etcd: { metadata: {} },
    });
    const { result } = renderHook(() => useTlsProfiles());
    const byName = Object.fromEntries(
      result.current.components.map((c) => [c.name, c]),
    );
    // Explicit profiles still resolve (Old = min TLS 1.0) and are inherited.
    expect(byName['API Server']).toMatchObject({ tlsMinVersion: 'TLS1.0' });
    expect(byName['Ingress: default']).toMatchObject({
      tlsMinVersion: 'TLS1.0',
      notes: 'Follows the APIServer profile (Old)',
    });
    expect(byName['etcd']).toMatchObject({ tlsMinVersion: 'TLS1.0' });
  });

  it('unreadable ClusterVersion -> Unknown minimums with honest notes (no guessing)', () => {
    setFixtures({
      IngressController: [INGRESS_ROW],
      APIServer: { spec: {} },
      KubeletConfig: [],
      Etcd: { metadata: {} },
    });

    const { result } = renderHook(() => useTlsProfiles());
    const byName = Object.fromEntries(
      result.current.components.map((c) => [c.name, c]),
    );

    // The unset-profile rows must not assert a guessed minimum.
    expect(byName['Ingress: default']).toMatchObject({
      tlsMinVersion: 'Unknown',
      notes: 'Platform default profile unknown (ClusterVersion unreadable)',
    });
    expect(byName['etcd']).toMatchObject({
      tlsMinVersion: 'Unknown',
      notes:
        'etcd TLS is managed by the etcd operator; platform default unknown (ClusterVersion unreadable)',
    });
  });

  it('on OCP 4.x, an unset ingress profile resolves to Intermediate', () => {
    setFixtures({
      ClusterVersion: { status: { desired: { version: '4.19.0' } } },
      IngressController: [INGRESS_ROW],
      KubeletConfig: [],
      Etcd: { metadata: {} },
    });

    const { result } = renderHook(() => useTlsProfiles());
    const byName = Object.fromEntries(
      result.current.components.map((c) => [c.name, c]),
    );
    expect(byName['Ingress: default']).toMatchObject({
      tlsMinVersion: 'TLS1.2',
      notes: 'Using platform default profile (Intermediate)',
    });
    expect(byName['etcd']).toMatchObject({ tlsMinVersion: 'TLS1.2' });
  });

  it('tlsAdherence (feature-gated) is appended to the API Server notes when present', () => {
    setFixtures({
      ClusterVersion: { status: { desired: { version: '5.0.3' } } },
      APIServer: {
        spec: {
          tlsSecurityProfile: { type: 'Modern' },
          tlsAdherence: 'StrictAllComponents',
        },
      },
      IngressController: [INGRESS_ROW],
      KubeletConfig: [],
      Etcd: { metadata: {} },
    });

    const { result } = renderHook(() => useTlsProfiles());
    const byName = Object.fromEntries(
      result.current.components.map((c) => [c.name, c]),
    );
    expect(byName['API Server'].notes).toBe(
      'TLS profile: Modern; tlsAdherence: StrictAllComponents',
    );
  });

  it('custom.groups (TLSGroupPreferences gate) strengthens the config-side ML-KEM signal', () => {
    setFixtures({
      ClusterVersion: { status: { desired: { version: '5.0.3' } } },
      APIServer: {
        spec: {
          tlsSecurityProfile: {
            type: 'Custom',
            custom: {
              minTLSVersion: 'VersionTLS12',
              ciphers: ['ECDHE-RSA-AES128-GCM-SHA256'],
              groups: ['X25519MLKEM768', 'X25519'],
            },
          },
        },
      },
      IngressController: [INGRESS_ROW],
      KubeletConfig: [],
      Etcd: { metadata: {} },
    });

    const { result } = renderHook(() => useTlsProfiles());
    const byName = Object.fromEntries(
      result.current.components.map((c) => [c.name, c]),
    );
    // The group list is fed to the ML-KEM scanner alongside ciphers.
    expect(byName['API Server'].mlKemAvailable).toBe(true);
    expect(byName['API Server'].mlKemEnabled).toBe(true);
  });

  it('absent groups/adherence fields leave the API Server row unchanged (shape-guard)', () => {
    setFixtures({
      ClusterVersion: { status: { desired: { version: '5.0.3' } } },
      APIServer: {
        spec: {
          tlsSecurityProfile: {
            type: 'Custom',
            custom: { minTLSVersion: 'VersionTLS12', ciphers: ['ECDHE-RSA-AES128-GCM-SHA256'] },
          },
        },
      },
      IngressController: [INGRESS_ROW],
      KubeletConfig: [],
      Etcd: { metadata: {} },
    });

    const { result } = renderHook(() => useTlsProfiles());
    const byName = Object.fromEntries(
      result.current.components.map((c) => [c.name, c]),
    );
    expect(byName['API Server'].mlKemAvailable).toBe(false);
    expect(byName['API Server'].notes).toBe('TLS profile: Custom');
  });

  it('tlsAdherence is reported as value / null (omitted) / undefined (APIServer unreadable)', () => {
    const base = {
      ClusterVersion: { status: { desired: { version: '5.1.0' } } },
      IngressController: [],
      KubeletConfig: [],
      Etcd: { metadata: {} },
    };
    setFixtures({ ...base, APIServer: { spec: { tlsAdherence: 'StrictAllComponents' } } });
    expect(renderHook(() => useTlsProfiles()).result.current.tlsAdherence).toBe(
      'StrictAllComponents',
    );
    setFixtures({ ...base, APIServer: { spec: {} } });
    expect(renderHook(() => useTlsProfiles()).result.current.tlsAdherence).toBeNull();
    setFixtures(base);
    expect(renderHook(() => useTlsProfiles()).result.current.tlsAdherence).toBeUndefined();
  });

  it('ingress minimum comes from status.tlsProfile (what the operator applied) when present', () => {
    setFixtures({
      ClusterVersion: { status: { desired: { version: '5.1.0' } } },
      APIServer: { spec: {} },
      IngressController: [
        {
          metadata: { name: 'default' },
          spec: {},
          status: { tlsProfile: { minTLSVersion: 'VersionTLS12' } },
        },
      ],
      KubeletConfig: [],
      Etcd: { metadata: {} },
    });
    const { result } = renderHook(() => useTlsProfiles());
    const ic = result.current.components.find((c) => c.name === 'Ingress: default');
    expect(ic?.tlsMinVersion).toBe('TLS1.2');
  });

  it('kubelet inherits the API server profile unless a KubeletConfig sets its own', () => {
    const base = {
      ClusterVersion: { status: { desired: { version: '5.1.0' } } },
      APIServer: { spec: { tlsSecurityProfile: { type: 'Intermediate' } } },
      IngressController: [],
      Etcd: { metadata: {} },
    };
    // A KubeletConfig without a TLS profile does not change kubelet TLS.
    setFixtures({ ...base, KubeletConfig: [{ metadata: { name: 'max-pods' }, spec: {} }] });
    let rows = renderHook(() => useTlsProfiles()).result.current.components.filter(
      (c) => c.component === 'kubelet',
    );
    expect(rows.map((r) => [r.name, r.tlsMinVersion])).toEqual([['Kubelet', 'TLS1.2']]);

    setFixtures({
      ...base,
      KubeletConfig: [
        { metadata: { name: 'strict' }, spec: { tlsSecurityProfile: { type: 'Modern' } } },
      ],
    });
    rows = renderHook(() => useTlsProfiles()).result.current.components.filter(
      (c) => c.component === 'kubelet',
    );
    expect(rows.map((r) => [r.name, r.tlsMinVersion])).toEqual([['Kubelet: strict', 'TLS1.3']]);
  });
});
