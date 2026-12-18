/**
 * Recommendation-derivation tests: findings become action items with
 * honest remediation, and each rule only fires on data that actually
 * supports it (no probe data -> no TLS-1.2 recommendation, etc.).
 */

import { describe, expect, it } from 'vitest';
import type {
  CertificateInfo,
  ComponentCryptoStatus,
  CryptoDashboardState,
  NodeCryptoPolicy,
  TlsProbeTarget,
} from '@/models/types';
import type { ProbeSummary } from '../tlsProbe';
import { deriveRecommendations } from '../recommendations';

const NOW = new Date('2026-12-10T00:00:00.000Z').getTime();
const DAY = 24 * 60 * 60 * 1000;
const at = (days: number) => new Date(NOW + days * DAY).toISOString();

const cert = (over: Partial<CertificateInfo> = {}): CertificateInfo => ({
  secretRef: { namespace: 'ns', name: 's' },
  subject: 'CN=x',
  issuer: 'CN=ca',
  signatureAlgorithm: 'ECDSA',
  signatureAlgorithmOid: '',
  publicKeyAlgorithm: 'ECDSA',
  notBefore: at(-100),
  notAfter: at(400),
  isPqSignature: false,
  isPqKeyAlgorithm: false,
  ...over,
});

const node = (over: Partial<NodeCryptoPolicy> = {}): NodeCryptoPolicy => ({
  nodeName: 'n1',
  policyLevel: 'DEFAULT (assumed)',
  roles: [],
  pqKemStatus: 'yes',
  pqKemReason: 'RHCOS 9.8',
  pqEnabled: true,
  ...over,
});

const state = (over: Partial<CryptoDashboardState> = {}): CryptoDashboardState => ({
  components: [],
  certificates: [],
  nodePolicies: [],
  tlsReadiness: 'ready',
  mlKemReadiness: 'ready',
  mlDsaReadiness: 'not-ready',
  loaded: true,
  ...over,
});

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
type Min = ComponentCryptoStatus['tlsMinVersion'];
const api = (min: Min) => comp({ tlsMinVersion: min });
const ingress = (min: Min) =>
  comp({
    name: 'Ingress: default',
    component: 'ingress',
    tlsMinVersion: min,
    resourceRef: { kind: 'IngressController', name: 'default', apiVersion: 'v1' },
  });
const kubelet = (min: Min) => comp({ name: 'Kubelet', component: 'kubelet', tlsMinVersion: min });
const floor13 = () => [api('TLS1.3'), ingress('TLS1.3'), kubelet('TLS1.3')];

const probe = (legacy: number): ProbeSummary => ({
  total: 100,
  pqReady: 88,
  modernTls13: 0,
  legacyTls12: legacy,
  unreachable: 0,
  hasLegacy: legacy > 0,
});

describe('deriveRecommendations', () => {
  it('settings unreadable + TLS-1.2 endpoints -> generic advice that says it is generic', () => {
    const recs = deriveRecommendations(state(), probe(12), NOW);
    const tls = recs.find((r) => r.title.includes('still accept TLS 1.2'));
    expect(tls?.severity).toBe('warning');
    expect(tls?.title).toBe('12 endpoint(s) still accept TLS 1.2');
    expect(tls?.body).toContain('could not all be read');
    expect(tls?.body).toContain('spec.tlsAdherence: StrictAllComponents');
    expect(tls?.body).toContain('Edit TLS profile');
  });

  it('floor at TLS 1.3, adherence not set -> only the adherence step is advised', () => {
    const recs = deriveRecommendations(
      state({ components: floor13(), tlsAdherence: null }),
      probe(20),
      NOW,
    );
    expect(recs.find((r) => r.title.startsWith('TLS 1.3 is not enforced'))).toBeUndefined();
    const tls = recs.find((r) => r.title === '20 endpoint(s) still accept TLS 1.2');
    expect(tls?.body).toContain('already enforced on the API server, ingress and kubelet');
    expect(tls?.body).toContain('tlsAdherence is not set (platform default LegacyAdheringComponentsOnly)');
    expect(tls?.body).toContain('spec.tlsAdherence: StrictAllComponents');
    // Already applied — must not be advised again.
    expect(tls?.body).not.toContain('Modern');
  });

  it('floor at TLS 1.3 and StrictAllComponents -> no setting is advised again', () => {
    const recs = deriveRecommendations(
      state({ components: floor13(), tlsAdherence: 'StrictAllComponents' }),
      probe(4),
      NOW,
    );
    const tls = recs.find((r) => r.title === '4 endpoint(s) still accept TLS 1.2');
    expect(tls?.body).toContain('nothing is left to change in the cluster TLS settings');
    expect(tls?.body).not.toContain('Setting spec.tlsAdherence');
    expect(tls?.body).not.toContain('Modern');
    expect(tls?.body).not.toContain('Edit TLS profile');
  });

  it('a surface below TLS 1.3 is named with its own remediation', () => {
    const recs = deriveRecommendations(
      state({
        components: [api('TLS1.2'), ingress('TLS1.3'), kubelet('TLS1.2')],
        tlsAdherence: null,
      }),
      probe(65),
      NOW,
    );
    const floorRec = recs.find((r) => r.title.startsWith('TLS 1.3 is not enforced'));
    expect(floorRec?.title).toBe('TLS 1.3 is not enforced on: API Server, Kubelet');
    expect(floorRec?.body).toContain('set APIServer spec.tlsSecurityProfile to Modern');
    expect(floorRec?.body).toContain('it inherits the APIServer profile');
    expect(floorRec?.body).not.toContain('IngressController');
    const tls = recs.find((r) => r.title === '65 endpoint(s) still accept TLS 1.2');
    expect(tls?.body).toContain('Raise the TLS floor on API Server, Kubelet first');
  });

  it('the live handshake beats the configured value', () => {
    const results: TlsProbeTarget[] = [
      {
        id: 'k', kind: 'Service', namespace: 'default', name: 'kubernetes',
        host: 'kubernetes.default.svc', port: 443, verdict: 'legacy-tls12',
        tls12Accepted: true, tls13Accepted: true,
      },
    ];
    const recs = deriveRecommendations(
      state({ components: floor13(), tlsAdherence: 'StrictAllComponents' }),
      probe(1),
      NOW,
      results,
    );
    const floorRec = recs.find((r) => r.title === 'TLS 1.3 is not enforced on: API Server');
    expect(floorRec?.body).toContain('configured for TLS 1.3 but the live scan still completed');
  });

  it('floor below TLS 1.3 is reported even before any scan', () => {
    const recs = deriveRecommendations(
      state({ components: [api('TLS1.2'), ingress('TLS1.3'), kubelet('TLS1.2')] }),
      null,
      NOW,
    );
    expect(recs.find((r) => r.title.startsWith('TLS 1.3 is not enforced'))).toBeDefined();
    expect(recs.find((r) => r.title.includes('still accept TLS 1.2'))).toBeUndefined();
  });

  it('no scan, floor at TLS 1.3, adherence not strict -> info, not a warning', () => {
    const recs = deriveRecommendations(
      state({ components: floor13(), tlsAdherence: null }),
      null,
      NOW,
    );
    const info = recs.find((r) => r.title === 'tlsAdherence is not set');
    expect(info?.severity).toBe('info');
  });

  it('clean scan with everything enforced -> no TLS recommendation at all', () => {
    const recs = deriveRecommendations(
      state({ components: floor13(), tlsAdherence: 'StrictAllComponents' }),
      probe(0),
      NOW,
    );
    expect(recs.filter((r) => /TLS|tlsAdherence/.test(r.title))).toEqual([]);
  });

  it('no probe data -> no TLS-1.2 recommendation', () => {
    const recs = deriveRecommendations(state(), null, NOW);
    expect(recs.find((r) => r.title.includes('TLS 1.2'))).toBeUndefined();
  });

  it('expired + far-future certs -> warning counts only the <=30d (incl. expired)', () => {
    const recs = deriveRecommendations(
      state({ certificates: [cert({ notAfter: at(-2) }), cert({ notAfter: at(400) })] }),
      null,
      NOW,
    );
    const exp = recs.find((r) => r.title.includes('expiring within 30 days'));
    expect(exp?.title).toBe('1 certificate(s) expired or expiring within 30 days');
    expect(exp?.severity).toBe('warning');
  });

  it('classical certs -> info ML-DSA migration item with data-derived counts', () => {
    const recs = deriveRecommendations(
      state({
        certificates: [
          cert(),
          cert({ isPqSignature: true, signatureAlgorithm: 'ML-DSA-65' }),
        ],
      }),
      null,
      NOW,
    );
    const mig = recs.find((r) => r.title.includes('ML-DSA migration'));
    expect(mig?.title).toBe(
      'ML-DSA migration: 1 of 2 certificates use post-quantum signatures',
    );
    expect(mig?.body).toContain('OCPSTRAT-3881');
  });

  it('all PQ certs -> acknowledging info instead of migration-gap item', () => {
    const recs = deriveRecommendations(
      state({
        certificates: [
          cert({ isPqSignature: true, signatureAlgorithm: 'ML-DSA-65' }),
        ],
      }),
      null,
      NOW,
    );
    expect(recs.find((r) => r.title.includes('ML-DSA migration:'))).toBeUndefined();
    expect(recs.find((r) => r.title.includes('All 1 certificates'))).toBeDefined();
  });

  it('nodes below OpenSSL 3.5 -> upgrade warning', () => {
    const recs = deriveRecommendations(
      state({
        nodePolicies: [
          node(),
          node({ nodeName: 'n2', pqKemStatus: 'no', pqKemReason: 'too old' }),
        ],
      }),
      null,
      NOW,
    );
    const nodes = recs.find((r) => r.title.includes('below OpenSSL 3.5'));
    expect(nodes?.title).toBe('Upgrade 1 node(s) below OpenSSL 3.5');
    expect(nodes?.severity).toBe('warning');
  });

  it('healthy empty cluster with no scan -> no recommendations', () => {
    expect(deriveRecommendations(state(), null, NOW)).toEqual([]);
  });
});
