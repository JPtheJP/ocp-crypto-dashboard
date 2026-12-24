/**
 * Types of the RHOSO add-on: the JSON answered by its backend at
 * GET /probe/rhoso. The verdict vocabulary is the core plugin's, repeated
 * here because an add-on cannot import source from another plugin.
 */

/** Verdict of a live TLS handshake probe against one endpoint. */
export type TlsProbeVerdict =
  | 'pq-ready' // TLS 1.3 + ML-KEM hybrid group negotiated
  | 'modern-tls13' // TLS 1.2 rejected, TLS 1.3 accepted, no ML-KEM
  | 'legacy-tls12' // still accepts TLS 1.2 (component ships its own stack)
  | 'tls12-only' // accepts TLS 1.2 but not 1.3 (severely outdated)
  | 'not-tls' // endpoint answered but is not speaking TLS
  | 'unreachable';

/** One probed port of a Service in an OpenStack control plane namespace. */
export interface RhosoEndpoint {
  id: string;
  namespace: string;
  /** Service name. */
  name: string;
  host: string;
  port: number;
  /** OpenStack component the Service belongs to (Keystone, Galera, …). */
  component: string;
  /** What the port is for: api | database | messaging | replication | … */
  role: string;
  /** Protocol label for display (AMQPS, MySQL, OVN northbound DB, …). */
  protocol: string;
  /** False for a port probed although the Service does not declare it. */
  declared: boolean;
  /** 'not-tls' here means: the port answered and completed no handshake. */
  verdict: TlsProbeVerdict;
  unreachableReason?: 'refused' | 'filtered' | 'dns' | null;
  tls12Accepted: boolean;
  tls13Accepted: boolean;
  /** Cipher suite the server chose for a TLS 1.2 handshake. */
  tls12Cipher: string | null;
  tls13Cipher: string | null;
  /** Key-exchange group of the default handshake (e.g. X25519). */
  keyExchange: string | null;
  /** ML-KEM hybrid group, when the server negotiates it. */
  negotiatedGroup: string | null;
  /** Leaf certificate key, e.g. "RSA 2048". */
  certKey: string | null;
  certSignature: string | null;
  /** Leaf certificate expiry (epoch seconds). */
  certNotAfter: number | null;
  certIssuer: string | null;
  error?: string | null;
}

/** TLS-everywhere facts of one OpenStackControlPlane. */
export interface RhosoControlPlane {
  namespace: string;
  name: string;
  ready: boolean | null;
  version?: string | null;
  /** spec.tls.ingress.enabled; null when the CR does not say. */
  ingressTls: boolean | null;
  /** spec.tls.podLevel.enabled; null when the CR does not say. */
  podLevelTls: boolean | null;
  enabledServices: string[];
  certificateAuthorities: Array<{ name: string; expires?: string | null }>;
}

/** Dataplane TLS facts of one OpenStackDataPlaneNodeSet. */
export interface RhosoNodeSet {
  namespace: string;
  name: string;
  ready: boolean | null;
  tlsEnabled: boolean | null;
  nodeCount: number;
}

/** One cert-manager Certificate of the control plane namespace. */
export interface RhosoCertificate {
  namespace: string;
  name: string;
  issuer?: string | null;
  isCA: boolean;
  keyAlgorithm: string;
  keySize: number | null;
  /** True when the key is cert-manager's default, not chosen in the CR. */
  keyDefaulted: boolean;
  duration?: string | null;
  /** RFC 3339 expiry from the Certificate status. */
  notAfter?: string | null;
  ready: boolean | null;
}

export interface RhosoScan {
  status: 'idle' | 'running' | 'complete';
  started?: number | null;
  finished?: number | null;
  error?: string | null;
  targetCount: number;
  pendingRerun?: boolean;
  openssl: string;
  results: RhosoEndpoint[];
}

/** A setting with where its value comes from. */
export interface RhosoChoice {
  /** Null when the configured value is not one the agent recognises. */
  value: string | null;
  /** 'default' = not set in the service config; the service default applies. */
  source: 'default' | 'configured' | null;
}

export interface RhosoHttpdTls {
  service: string;
  component: string;
  /** TLS versions the Apache front end enables; null = not parseable. */
  protocols: string[] | null;
  /** TLS 1.2 cipher list. */
  cipherSuite: string | null;
  honorCipherOrder: boolean | null;
  /** Key-exchange groups, when pinned; null = OpenSSL defaults. */
  groups: string | null;
}

export interface RhosoDatabaseClient {
  service: string;
  component: string;
  tls: boolean | null;
  caSet: boolean | null;
  verifyServerCert: boolean | null;
}

export interface RhosoGaleraTls {
  service: string;
  clientCipher: string | null;
  sstSslMode: string | null;
  requireSecureTransport: boolean | null;
  tlsVersions: string[] | null;
  replicationTls: boolean | null;
  replicationCipher: string | null;
  /** True when a start-up script fills in the cipher: config cannot say. */
  replicationCipherSetAtRuntime: boolean | null;
}

export interface RhosoRabbitTls {
  versions: string[] | null;
  verifyPeer: boolean | null;
  requireClientCert: boolean | null;
  ciphersPinned: boolean | null;
}

export interface RhosoRabbitMq extends RhosoRabbitTls {
  service: string;
  interNodeTls: boolean | null;
  interNode: RhosoRabbitTls | null;
}

export interface RhosoMemcached {
  service: string;
  tlsEnabled: boolean | null;
  plaintextListener: boolean | null;
  minVersionPinned: boolean | null;
  ciphersPinned: boolean | null;
}

/** One service image and the crypto libraries it ships. */
export interface RhosoLibraryImage {
  image: string;
  workloads: string[];
  components: string[];
  openssl: string | null;
  pythonCryptography: string | null;
  /** Can this OpenSSL negotiate ML-KEM at all? Null = unknown. */
  mlKemCapable: boolean | null;
}

/** Crypto-library inventory of the service images. */
export interface RhosoLibraries {
  /**
   * 'inspected' = the backend ran each image once in its sandbox namespace
   * (detection level 3); 'admin' = collected by an administrator with
   * collect-libraries.py and relayed by the agent.
   */
  source?: 'inspected' | 'admin';
  /** 'inspecting' while sandbox pods are still running. */
  state?: 'inspecting' | 'complete';
  collected: number | null;
  images: RhosoLibraryImage[];
  /** Inventoried images the control plane has since replaced (admin only). */
  staleImages: number;
  /** Images not inspected yet. */
  pending?: number;
  /** Images whose inspection failed (pull error, timeout). */
  failed?: number;
}

/**
 * How the OpenStack services are configured to use cryptography, read by
 * the agent inside the control plane namespace and re-validated by the
 * prober. No field carries free text from a config file.
 */
export interface RhosoServiceCrypto {
  collected: number | null;
  inputCount: number;
  httpd: RhosoHttpdTls[];
  databaseClients: RhosoDatabaseClient[];
  keystone: {
    tokenProvider: RhosoChoice | null;
    credentialProvider: RhosoChoice | null;
    passwordHash: RhosoChoice | null;
    tokenExpirationSeconds: number | null;
  } | null;
  galera: RhosoGaleraTls[];
  rabbitmq: RhosoRabbitMq[];
  memcached: RhosoMemcached[];
  sshKeys: Array<{ source: string; type: string | null }>;
  /** The admin-collected inventory, when the agent mounts one. */
  libraries: RhosoLibraries | null;
  /**
   * Enabled control plane services the agent reports nothing about: a
   * service enabled after the agent's mount list was generated.
   */
  uncoveredServices?: string[];
}

/** Secret-store facts from the Barbican custom resource. */
export interface RhosoBarbican {
  namespace: string;
  name: string;
  ready: boolean | null;
  defaultSecretStore: string | null;
  enabledSecretStores: string[];
  hsmConfigured: boolean;
}

/** Key-rotation facts from the KeystoneAPI custom resource. */
export interface RhosoKeystoneApi {
  namespace: string;
  name: string;
  fernetRotationDays: number | null;
  fernetMaxActiveKeys: number | null;
}

/**
 * Sidecar answer for GET /probe/rhoso.
 *
 * `present` gates the whole section: true only when an
 * OpenStackControlPlane exists. false = not installed; null = the
 * sidecar could not tell (e.g. it may not list the resource). Everything
 * else is only sent when present is true.
 */
export interface RhosoStatus {
  present: boolean | null;
  detection: 'ok' | 'absent' | 'denied' | 'error';
  controlPlanes?: RhosoControlPlane[];
  nodeSets?: RhosoNodeSet[];
  certificates?: RhosoCertificate[];
  certificatesState?: 'ok' | 'absent' | 'denied' | 'error';
  barbican?: RhosoBarbican[];
  keystoneApi?: RhosoKeystoneApi[];
  /** Null when the in-namespace agent is not deployed or did not answer. */
  serviceCrypto?: RhosoServiceCrypto | null;
  serviceCryptoState?: 'ok' | 'absent' | 'unreachable' | 'invalid';
  /**
   * The library inventory to show: sandbox-inspected when level 3 is
   * enabled, else the admin one as a fallback, else null.
   */
  libraries?: RhosoLibraries | null;
  scan?: RhosoScan;
}

