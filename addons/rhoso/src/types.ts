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
  scan?: RhosoScan;
}

