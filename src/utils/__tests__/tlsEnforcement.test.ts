/**
 * TLS enforcement derivation: the floor on API server / ingress / kubelet
 * comes from a live handshake when the scan graded that surface, from the
 * configuration otherwise, and is never guessed; tlsAdherence keeps
 * "not set" apart from "unreadable".
 */

import { describe, expect, it } from 'vitest';
import type { ComponentCryptoStatus, TlsProbeTarget } from '@/models/types';
import {
  deriveTlsAdherence,
  deriveTlsFloor,
  summarizeTlsFloor,
} from '../tlsEnforcement';

const comp = (over: Partial<ComponentCryptoStatus>): ComponentCryptoStatus => ({
  name: 'API Server',
  component: 'apiserver',
  tlsMinVersion: 'TLS1.3',
  tlsMaxVersion: 'TLS1.3',
  cipherSuites: [],
  mlKemAvailable: false,
  mlKemEnabled: false,
  mlDsaAvailable: false,
  mlDsaEnabled: false,
  pqReadiness: 'not-ready',
  ...over,
});

const ingress = (min: ComponentCryptoStatus['tlsMinVersion']) =>
  comp({
    name: 'Ingress: default',
    component: 'ingress',
    tlsMinVersion: min,
    resourceRef: { kind: 'IngressController', name: 'default', apiVersion: 'v1' },
  });
const kubelet = (min: ComponentCryptoStatus['tlsMinVersion']) =>
  comp({ name: 'Kubelet', component: 'kubelet', tlsMinVersion: min });

const hit = (
  namespace: string,
  name: string,
  port: number,
  tls12Accepted: boolean,
  tls13Accepted = true,
): TlsProbeTarget => ({
  id: `${namespace}/${name}:${port}`,
  kind: 'Service',
  namespace,
  name,
  host: `${name}.${namespace}.svc`,
  port,
  verdict: tls12Accepted ? 'legacy-tls12' : tls13Accepted ? 'pq-ready' : 'unreachable',
  tls12Accepted,
  tls13Accepted,
});

describe('deriveTlsAdherence', () => {
  it('keeps set / unset / unreadable apart', () => {
    expect(deriveTlsAdherence('StrictAllComponents')).toMatchObject({
      state: 'set',
      strict: true,
      label: 'StrictAllComponents',
    });
    expect(deriveTlsAdherence('LegacyAdheringComponentsOnly')).toMatchObject({
      state: 'set',
      strict: false,
    });
    expect(deriveTlsAdherence(null)).toMatchObject({
      state: 'unset',
      strict: false,
      effective: 'LegacyAdheringComponentsOnly',
      label: 'Not set (platform default: LegacyAdheringComponentsOnly)',
    });
    expect(deriveTlsAdherence(undefined)).toMatchObject({ state: 'unknown', strict: false });
  });
});

describe('deriveTlsFloor', () => {
  it('without a scan, uses the configured minimum and says so', () => {
    const s = deriveTlsFloor([comp({}), ingress('TLS1.2'), kubelet('Unknown')], null);
    expect(s.map((x) => [x.name, x.state, x.source])).toEqual([
      ['API Server', 'tls13', 'configured'],
      ['Ingress: default', 'below', 'configured'],
      ['Kubelet', 'unknown', 'none'],
    ]);
  });

  it('a live handshake overrides the configured value in both directions', () => {
    const s = deriveTlsFloor(
      [comp({}), ingress('TLS1.2'), kubelet('TLS1.3')],
      [
        hit('default', 'kubernetes', 443, true), // configured 1.3, still accepts 1.2
        hit('openshift-ingress', 'router-internal-default', 443, false),
        hit('kube-system', 'kubelet', 10250, false),
      ],
    );
    expect(s.map((x) => [x.state, x.source])).toEqual([
      ['below', 'observed'],
      ['tls13', 'observed'],
      ['tls13', 'observed'],
    ]);
  });

  it('an unreachable endpoint is no evidence: falls back to configuration', () => {
    const s = deriveTlsFloor([comp({})], [hit('default', 'kubernetes', 443, false, false)]);
    expect(s[0]).toMatchObject({ state: 'tls13', source: 'configured' });
  });

  it('ignores etcd and other rows', () => {
    expect(deriveTlsFloor([comp({ name: 'etcd', component: 'etcd' })], null)).toEqual([]);
  });
});

describe('summarizeTlsFloor', () => {
  it('allTls13 needs all three surface kinds present and at TLS 1.3', () => {
    const all = deriveTlsFloor([comp({}), ingress('TLS1.3'), kubelet('TLS1.3')], null);
    expect(summarizeTlsFloor(all).allTls13).toBe(true);
    const noKubelet = deriveTlsFloor([comp({}), ingress('TLS1.3')], null);
    expect(summarizeTlsFloor(noKubelet).allTls13).toBe(false);
    const below = deriveTlsFloor([comp({}), ingress('TLS1.2'), kubelet('TLS1.3')], null);
    expect(summarizeTlsFloor(below)).toMatchObject({ allTls13: false });
    expect(summarizeTlsFloor(below).below.map((s) => s.name)).toEqual(['Ingress: default']);
  });
});
