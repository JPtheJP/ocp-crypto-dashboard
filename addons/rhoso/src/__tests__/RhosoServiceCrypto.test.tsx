/**
 * Service-level crypto: per-component PQC readiness, findings, and the
 * rendered block.
 */

import { afterEach, describe, expect, it } from 'vitest';
import { cleanup, render, screen } from '@testing-library/react';
import type {
  RhosoEndpoint,
  RhosoLibraryImage,
  RhosoServiceCrypto as ServiceCrypto,
  RhosoStatus,
} from '../types';
import {
  deriveRhosoFindings,
  groupHttpdTls,
  pqReadinessByComponent,
} from '../utils/rhoso';
import { RhosoServiceCrypto } from '../components/RhosoServiceCrypto';

afterEach(cleanup);

const NOW = Date.UTC(2026, 11, 15);

const endpoint = (over: Partial<RhosoEndpoint>): RhosoEndpoint => ({
  id: `rhoso/openstack/${over.name}:${over.port}`,
  namespace: 'openstack',
  name: 'svc',
  host: 'svc.openstack.svc',
  port: 1,
  component: 'Keystone',
  role: 'api',
  protocol: 'HTTP API',
  declared: true,
  verdict: 'legacy-tls12',
  unreachableReason: null,
  tls12Accepted: true,
  tls13Accepted: true,
  tls12Cipher: 'ECDHE-RSA-AES256-GCM-SHA384',
  tls13Cipher: 'TLS_AES_256_GCM_SHA384',
  keyExchange: 'X25519',
  negotiatedGroup: null,
  certKey: 'RSA 2048',
  certSignature: 'sha384WithRSAEncryption',
  certNotAfter: null,
  certIssuer: 'CN=rootca-internal',
  error: null,
  ...over,
});

const image = (over: Partial<RhosoLibraryImage>): RhosoLibraryImage => ({
  image: 'reg.io/rhoso/x@sha256:a',
  workloads: ['keystone'],
  components: ['Keystone'],
  openssl: '3.0.7',
  pythonCryptography: '36.0.1',
  mlKemCapable: false,
  ...over,
});

const serviceCrypto = (over: Partial<ServiceCrypto> = {}): ServiceCrypto => ({
  collected: NOW / 1000,
  inputCount: 38,
  httpd: [
    {
      service: 'keystone',
      component: 'Keystone',
      protocols: ['TLSv1.2', 'TLSv1.3'],
      cipherSuite: 'ECDHE+AESGCM:DHE+AESGCM',
      honorCipherOrder: true,
      groups: null,
    },
    {
      service: 'nova-api',
      component: 'Nova',
      protocols: ['TLSv1.2', 'TLSv1.3'],
      cipherSuite: 'ECDHE+AESGCM:DHE+AESGCM',
      honorCipherOrder: true,
      groups: null,
    },
  ],
  databaseClients: [
    { service: 'keystone', component: 'Keystone', tls: true, caSet: true, verifyServerCert: null },
    { service: 'nova-api', component: 'Nova', tls: true, caSet: true, verifyServerCert: null },
  ],
  keystone: {
    tokenProvider: { value: 'fernet', source: 'default' },
    credentialProvider: { value: 'fernet', source: 'default' },
    passwordHash: { value: 'bcrypt', source: 'default' },
    tokenExpirationSeconds: null,
  },
  galera: [
    {
      service: 'openstack',
      clientCipher: 'kEECDH:kRSA',
      sstSslMode: 'REQUIRED',
      requireSecureTransport: null,
      tlsVersions: null,
      replicationTls: true,
      replicationCipher: null,
      replicationCipherSetAtRuntime: true,
    },
  ],
  rabbitmq: [
    {
      service: 'rabbitmq',
      versions: ['TLSv1.2', 'TLSv1.3'],
      verifyPeer: false,
      requireClientCert: false,
      ciphersPinned: false,
      interNodeTls: true,
      interNode: {
        versions: ['TLSv1.2', 'TLSv1.3'],
        verifyPeer: false,
        requireClientCert: false,
        ciphersPinned: false,
      },
    },
  ],
  memcached: [
    {
      service: 'memcached',
      tlsEnabled: true,
      plaintextListener: true,
      minVersionPinned: false,
      ciphersPinned: false,
    },
  ],
  sshKeys: [{ source: 'nova-migration-ssh-key', type: 'ssh-ed25519' }],
  libraries: {
    collected: NOW / 1000,
    staleImages: 0,
    images: [
      image({}),
      image({
        image: 'reg.io/rhoso/httpd@sha256:b',
        workloads: ['ceilometer'],
        components: ['Telemetry'],
        openssl: '3.5.5',
        mlKemCapable: true,
      }),
    ],
  },
  ...over,
});

const status = (over: Partial<RhosoStatus> = {}): RhosoStatus => ({
  present: true,
  detection: 'ok',
  controlPlanes: [],
  nodeSets: [],
  certificates: [],
  certificatesState: 'ok',
  barbican: [
    {
      namespace: 'openstack',
      name: 'barbican',
      ready: true,
      defaultSecretStore: 'simple_crypto',
      enabledSecretStores: ['simple_crypto'],
      hsmConfigured: false,
    },
  ],
  keystoneApi: [
    { namespace: 'openstack', name: 'keystone', fernetRotationDays: 1, fernetMaxActiveKeys: 5 },
  ],
  serviceCrypto: serviceCrypto(),
  serviceCryptoState: 'ok',
  scan: {
    status: 'complete',
    targetCount: 3,
    openssl: 'x',
    results: [
      endpoint({ name: 'keystone-internal', port: 5000 }),
      endpoint({ name: 'ceilometer-internal', port: 3000, component: 'Telemetry' }),
      endpoint({
        name: 'memcached',
        port: 11211,
        component: 'Memcached',
        verdict: 'not-tls',
        tls12Accepted: false,
        tls13Accepted: false,
      }),
    ],
  },
  ...over,
});

describe('pqReadinessByComponent', () => {
  it('separates "blocked by image" from "capable, not negotiated"', () => {
    const rows = pqReadinessByComponent(status());
    expect(rows.map((r) => [r.component, r.state, r.library])).toEqual([
      ['Keystone', 'blocked-by-image', 'incapable'],
      ['Memcached', 'no-tls', 'unknown'],
      ['Telemetry', 'capable-not-negotiated', 'capable'],
    ]);
    expect(rows[0].opensslVersions).toEqual(['3.0.7']);
    expect(rows[0].keyExchanges).toEqual(['X25519']);
  });

  it('reports post-quantum and partial from the handshakes alone', () => {
    const pq = { negotiatedGroup: 'X25519MLKEM768' };
    const rows = pqReadinessByComponent(
      status({
        serviceCrypto: null,
        scan: {
          status: 'complete',
          targetCount: 3,
          openssl: 'x',
          results: [
            endpoint({ name: 'a', port: 1, component: 'Nova', ...pq }),
            endpoint({ name: 'b', port: 2, component: 'Glance', ...pq }),
            endpoint({ name: 'c', port: 3, component: 'Glance' }),
          ],
        },
      }),
    );
    expect(rows.map((r) => [r.component, r.state])).toEqual([
      ['Glance', 'partial'],
      ['Nova', 'post-quantum'],
    ]);
    expect(rows[0].keyExchanges).toEqual(['X25519', 'X25519MLKEM768']);
  });

  it('is "classical" without a library inventory, and "mixed" stays classical', () => {
    expect(pqReadinessByComponent(status({ serviceCrypto: null }))[0].state).toBe('classical');
    const mixed = serviceCrypto();
    mixed.libraries?.images.push(image({ image: 'reg.io/k2@sha256:c', mlKemCapable: true }));
    const row = pqReadinessByComponent(status({ serviceCrypto: mixed }))[0];
    expect([row.library, row.state]).toEqual(['mixed', 'classical']);
  });
});

describe('groupHttpdTls', () => {
  it('groups identical settings', () => {
    const groups = groupHttpdTls(serviceCrypto().httpd);
    expect(groups).toHaveLength(1);
    expect(groups[0].services).toEqual(['keystone', 'nova-api']);
  });

  it('keeps a differing service apart', () => {
    const httpd = serviceCrypto().httpd;
    httpd[1] = { ...httpd[1], groups: 'X25519MLKEM768:X25519' };
    expect(groupHttpdTls(httpd).map((g) => g.services)).toEqual([['keystone'], ['nova-api']]);
  });
});

describe('service-level findings', () => {
  const ids = (s: RhosoStatus) => deriveRhosoFindings(s, NOW).map((f) => f.id);

  it('reports images that cannot do ML-KEM, with the OpenSSL version', () => {
    const f = deriveRhosoFindings(status(), NOW).find((x) => x.id === 'images-without-ml-kem');
    expect(f?.title).toBe('1 of 2 service images cannot negotiate ML-KEM');
    expect(f?.detail).toContain('OpenSSL 3.0.7');
    expect(f?.severity).toBe('warning');
  });

  it('reports the software key store, Fernet key size and SSH keys as info', () => {
    const found = ids(status());
    expect(found).toContain('barbican-software-store-openstack-barbican');
    expect(found).toContain('keystone-fernet-aes128');
    expect(found).toContain('ssh-classical-keys');
  });

  it('flags a stale inventory and a missing one', () => {
    const stale = serviceCrypto();
    if (stale.libraries) stale.libraries.staleImages = 3;
    expect(ids(status({ serviceCrypto: stale }))).toContain('libraries-stale');
    expect(ids(status({ serviceCrypto: serviceCrypto({ libraries: null }) }))).toContain(
      'libraries-missing',
    );
  });

  it('reports failed inspections, and stays quiet while inspection runs', () => {
    const base = { source: 'inspected' as const, collected: null, staleImages: 0, pending: 0 };
    expect(
      ids(status({ libraries: { ...base, state: 'complete', failed: 2, images: [image({})] } })),
    ).toContain('libraries-inspection-failed');
    expect(
      ids(status({ libraries: { ...base, state: 'complete', failed: 2, images: [] } })),
    ).toContain('libraries-inspection-failed');
    const running = ids(
      status({ libraries: { ...base, state: 'inspecting', failed: 0, pending: 5, images: [] } }),
    );
    expect(running).not.toContain('libraries-missing');
  });

  it('names enabled services the agent does not cover', () => {
    const gap = serviceCrypto({ uncoveredServices: ['heat', 'manila'] });
    const f = deriveRhosoFindings(status({ serviceCrypto: gap }), NOW).find(
      (x) => x.id === 'agent-coverage-gap',
    );
    expect(f?.severity).toBe('warning');
    expect(f?.title).toBe('2 enabled service(s) are not covered by the service-crypto agent');
    expect(f?.detail).toContain('heat, manila');
    expect(ids(status())).not.toContain('agent-coverage-gap');
  });

  it('adds nothing service-level when the agent is absent and Barbican uses an HSM', () => {
    const found = ids(
      status({
        serviceCrypto: null,
        serviceCryptoState: 'absent',
        barbican: [
          {
            namespace: 'openstack',
            name: 'barbican',
            ready: true,
            defaultSecretStore: 'pkcs11',
            enabledSecretStores: ['pkcs11'],
            hsmConfigured: true,
          },
        ],
      }),
    );
    for (const id of [
      'images-without-ml-kem',
      'libraries-missing',
      'keystone-fernet-aes128',
      'ssh-classical-keys',
    ]) {
      expect(found).not.toContain(id);
    }
    expect(found.some((i) => i.startsWith('barbican-software-store'))).toBe(false);
  });
});

describe('service-level crypto block', () => {
  it('shows readiness per component with the library reason', () => {
    render(<RhosoServiceCrypto data={status()} />);

    expect(screen.getByText('Blocked by image')).toBeTruthy();
    expect(screen.getByText('Capable, not negotiated')).toBeTruthy();
    expect(screen.getByText('No TLS port')).toBeTruthy();
    expect(screen.getByText('OpenSSL 3.0.7 — cannot negotiate ML-KEM')).toBeTruthy();
    expect(screen.getByText('OpenSSL 3.5.5 — can negotiate ML-KEM')).toBeTruthy();
    expect(screen.getAllByText('X25519 — ML-KEM on 0 of 1 ports')).toHaveLength(2);
  });

  it('shows the configured settings', () => {
    render(<RhosoServiceCrypto data={status()} />);

    expect(screen.getByText('API front ends (2)')).toBeTruthy();
    expect(
      screen.getByText(/TLSv1.2, TLSv1.3; TLS 1.2 ciphers ECDHE\+AESGCM:DHE\+AESGCM; key-exchange groups not pinned/),
    ).toBeTruthy();
    expect(screen.getByText(/2 of 2 service configurations require TLS/)).toBeTruthy();
    expect(
      screen.getByText(/fernet \(service default\) — AES-128-CBC with HMAC-SHA256; keys rotated every 1 day\(s\), 5 kept/),
    ).toBeTruthy();
    expect(screen.getByText('bcrypt (service default)')).toBeTruthy();
    expect(screen.getByText(/simple_crypto \(software key store\); no HSM configured/)).toBeTruthy();
    expect(screen.getByText(/replication cipher chosen by a start-up script/)).toBeTruthy();
    expect(screen.getByText(/client certificates not verified; inter-node TLS on/)).toBeTruthy();
    expect(screen.getByText(/TLS on; plaintext listener also on/)).toBeTruthy();
    expect(screen.getByText('nova-migration-ssh-key: ssh-ed25519')).toBeTruthy();
    expect(screen.getByText(/2 service images, 1 cannot negotiate\s+ML-KEM; collected 2026-12-15/)).toBeTruthy();
    expect(screen.getByText(/agent with no API access\s+\(38 selected files\)/)).toBeTruthy();
  });

  it('shows services the agent does not cover', () => {
    render(
      <RhosoServiceCrypto
        data={status({ serviceCrypto: serviceCrypto({ uncoveredServices: ['heat'] }) })}
      />,
    );
    expect(screen.getByText('not covered')).toBeTruthy();
    expect(screen.getByText(/heat — enabled after the agent/)).toBeTruthy();
  });

  it('marks a stale inventory', () => {
    const stale = serviceCrypto();
    if (stale.libraries) stale.libraries.staleImages = 2;
    render(<RhosoServiceCrypto data={status({ serviceCrypto: stale })} />);
    expect(screen.getByText('out of date')).toBeTruthy();
  });

  it('prefers the sandbox-inspected inventory and shows its progress', () => {
    const inspected = {
      source: 'inspected' as const,
      state: 'inspecting' as const,
      collected: null,
      staleImages: 0,
      pending: 3,
      failed: 0,
      images: [image({ mlKemCapable: true, openssl: '3.5.5' })],
    };
    render(<RhosoServiceCrypto data={status({ libraries: inspected })} />);
    expect(screen.getByText('inspecting 3 more')).toBeTruthy();
    expect(screen.getByText(/each image is run once, alone/)).toBeTruthy();
  });

  it('shows the inspected inventory without the agent (level 3 without level 2)', () => {
    render(
      <RhosoServiceCrypto
        data={status({
          serviceCrypto: null,
          serviceCryptoState: 'absent',
          libraries: {
            source: 'inspected',
            state: 'complete',
            collected: null,
            staleImages: 0,
            pending: 0,
            failed: 0,
            images: [image({ mlKemCapable: false })],
          },
        })}
      />,
    );
    expect(screen.getByText(/1 service images, 1 cannot/)).toBeTruthy();
  });

  it('without the agent: says so, still shows custom-resource facts', () => {
    render(
      <RhosoServiceCrypto data={status({ serviceCrypto: null, serviceCryptoState: 'absent' })} />,
    );

    expect(screen.getByText(/service-crypto agent is not deployed/)).toBeTruthy();
    expect(screen.getByText(/simple_crypto \(software key store\)/)).toBeTruthy();
    expect(screen.getByText('Keystone key rotation')).toBeTruthy();
    expect(screen.getByText(/every 1 day\(s\), 5 keys kept/)).toBeTruthy();
    expect(screen.queryByText('Keystone passwords')).toBeNull();
    expect(screen.getAllByText('Classical only').length).toBe(2);
    expect(screen.getAllByText('not collected').length).toBeGreaterThan(0);
  });

  it('reports an agent that answered badly', () => {
    render(
      <RhosoServiceCrypto
        data={status({ serviceCrypto: null, serviceCryptoState: 'unreachable' })}
      />,
    );
    expect(screen.getByText(/did not give a usable answer \(unreachable\)/)).toBeTruthy();
  });
});
