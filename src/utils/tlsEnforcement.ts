/**
 * Pure derivation of the cluster TLS enforcement state.
 *
 * Answers two questions the recommendations and the enforcement summary
 * both need, from data the dashboard already holds:
 *
 *   1. Is TLS 1.3 actually the floor on the three centrally configured
 *      surfaces — API server, ingress controllers, kubelet?
 *   2. What is APIServer spec.tlsAdherence, i.e. are the remaining
 *      components required to follow that profile?
 *
 * "Actually" means: the live scan wins when it has graded the surface's
 * own endpoint (a handshake is ground truth, and it also catches a
 * roll-out that has not finished); otherwise the configured value is used
 * and labelled as such. Nothing is guessed — a surface with neither
 * signal is 'unknown'.
 */

import type {
  ComponentCryptoStatus,
  TlsProbeTarget,
  TlsVersion,
} from '@/models/types';

/** Documented platform default when spec.tlsAdherence is omitted. */
export const DEFAULT_TLS_ADHERENCE = 'LegacyAdheringComponentsOnly';
export const STRICT_TLS_ADHERENCE = 'StrictAllComponents';

export interface TlsAdherenceStatus {
  /**
   * 'set'     = spec.tlsAdherence carries a value
   * 'unset'   = APIServer readable, field omitted (platform default applies)
   * 'unknown' = APIServer not readable — say nothing rather than assert
   */
  state: 'set' | 'unset' | 'unknown';
  /** Raw configured value; undefined unless state === 'set'. */
  configured?: string;
  /** Value in effect (the platform default when unset). */
  effective?: string;
  /** True only when StrictAllComponents is in effect. */
  strict: boolean;
  /** One-line human label for the entry. */
  label: string;
}

/**
 * `raw` follows CryptoDashboardState.tlsAdherence:
 * string = configured value, null = field omitted, undefined = unreadable.
 */
export function deriveTlsAdherence(raw: string | null | undefined): TlsAdherenceStatus {
  if (raw === undefined) {
    return { state: 'unknown', strict: false, label: 'Unknown (APIServer not readable)' };
  }
  if (raw === null || raw === '') {
    return {
      state: 'unset',
      effective: DEFAULT_TLS_ADHERENCE,
      strict: false,
      label: `Not set (platform default: ${DEFAULT_TLS_ADHERENCE})`,
    };
  }
  return {
    state: 'set',
    configured: raw,
    effective: raw,
    strict: raw === STRICT_TLS_ADHERENCE,
    label: raw,
  };
}

export type TlsFloorState = 'tls13' | 'below' | 'unknown';

export interface TlsFloorSurface {
  surface: 'apiserver' | 'ingress' | 'kubelet';
  /** Component row name, e.g. "API Server", "Ingress: default", "Kubelet". */
  name: string;
  /** Minimum TLS version according to the cluster configuration. */
  configuredMin: TlsVersion;
  /**
   * Live-scan answer for this surface's own endpoint: true = TLS 1.2
   * handshake accepted, false = rejected with TLS 1.3 accepted,
   * undefined = not graded (no scan yet, or endpoint unreachable).
   */
  observedTls12Accepted?: boolean;
  /** Where `state` comes from. */
  source: 'observed' | 'configured' | 'none';
  state: TlsFloorState;
}

/** The Service the live scan grades for each surface. */
function probeKey(c: ComponentCryptoStatus): { namespace: string; name: string; port: number } | undefined {
  switch (c.component) {
    case 'apiserver':
      return { namespace: 'default', name: 'kubernetes', port: 443 };
    case 'kubelet':
      return { namespace: 'kube-system', name: 'kubelet', port: 10250 };
    case 'ingress': {
      const ic = c.resourceRef?.name;
      return ic
        ? { namespace: 'openshift-ingress', name: `router-internal-${ic}`, port: 443 }
        : undefined;
    }
    default:
      return undefined;
  }
}

function observe(
  c: ComponentCryptoStatus,
  results: TlsProbeTarget[],
): boolean | undefined {
  const key = probeKey(c);
  if (!key) return undefined;
  const hit = results.find(
    (r) =>
      r.kind === 'Service' &&
      r.namespace === key.namespace &&
      r.name === key.name &&
      r.port === key.port,
  );
  if (!hit) return undefined;
  if (hit.tls12Accepted) return true;
  if (hit.tls13Accepted) return false;
  return undefined; // unreachable / not TLS — no evidence either way
}

/**
 * One entry per API server / ingress controller / kubelet row of the
 * component table, with its TLS 1.3 enforcement state.
 */
export function deriveTlsFloor(
  components: ComponentCryptoStatus[],
  probeResults?: TlsProbeTarget[] | null,
): TlsFloorSurface[] {
  const results = probeResults ?? [];
  return components
    .filter(
      (c) =>
        c.component === 'apiserver' ||
        c.component === 'ingress' ||
        c.component === 'kubelet',
    )
    .map((c) => {
      const observedTls12Accepted = observe(c, results);
      let state: TlsFloorState;
      let source: TlsFloorSurface['source'];
      if (observedTls12Accepted !== undefined) {
        state = observedTls12Accepted ? 'below' : 'tls13';
        source = 'observed';
      } else if (c.tlsMinVersion === 'Unknown') {
        state = 'unknown';
        source = 'none';
      } else {
        state = c.tlsMinVersion === 'TLS1.3' ? 'tls13' : 'below';
        source = 'configured';
      }
      return {
        surface: c.component as TlsFloorSurface['surface'],
        name: c.name,
        configuredMin: c.tlsMinVersion,
        observedTls12Accepted,
        source,
        state,
      };
    });
}

/** Rollup used by the recommendations. */
export function summarizeTlsFloor(surfaces: TlsFloorSurface[]): {
  below: TlsFloorSurface[];
  unknown: TlsFloorSurface[];
  /** True when every one of the three surface kinds is present and at TLS 1.3. */
  allTls13: boolean;
} {
  const below = surfaces.filter((s) => s.state === 'below');
  const unknown = surfaces.filter((s) => s.state === 'unknown');
  const kinds = new Set(surfaces.map((s) => s.surface));
  const complete = kinds.has('apiserver') && kinds.has('ingress') && kinds.has('kubelet');
  return {
    below,
    unknown,
    allTls13: complete && below.length === 0 && unknown.length === 0,
  };
}
