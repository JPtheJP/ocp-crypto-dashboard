/**
 * Pure derivation of the actionable recommendations list.
 *
 * The winning mockup's Recommendations section: findings surfaced as
 * action items with their remediation, instead of silent table reds.
 * Derived only from data the dashboards already hold (probe results,
 * TLS profiles and tlsAdherence, certificate expiry, node policies) —
 * no new watchers.
 */

import type { CryptoDashboardState } from '@/models/types';
import type { ProbeSummary } from './tlsProbe';
import type { TlsProbeTarget } from '@/models/types';
import { certificatesWithExpiry, classifyExpiry } from './certExpiry';
import {
  deriveTlsAdherence,
  deriveTlsFloor,
  summarizeTlsFloor,
  STRICT_TLS_ADHERENCE,
} from './tlsEnforcement';
import type { TlsAdherenceStatus, TlsFloorSurface } from './tlsEnforcement';

export interface Recommendation {
  severity: 'warning' | 'info';
  title: string;
  body: string;
}

/** The Edit TLS profile deep link — rendered as an anchor by the UI. */
export const EDIT_TLS_PROFILE_HREF = '/k8s/cluster/config.openshift.io~v1~APIServer/cluster/yaml';

/** How to raise one surface that is below TLS 1.3 (pure). */
function floorRemediation(s: TlsFloorSurface): string {
  // Configured for TLS 1.3 but a TLS 1.2 handshake still succeeds: the
  // setting is right, the roll-out is not (or the component ignores it).
  if (s.source === 'observed' && s.configuredMin === 'TLS1.3') {
    return (
      `${s.name} is configured for TLS 1.3 but the live scan still completed a ` +
      'TLS 1.2 handshake: a roll-out may be in progress, rescan when the cluster ' +
      'operators have settled.'
    );
  }
  const now =
    s.configuredMin === 'Unknown' ? 'accepts TLS 1.2' : `minimum is ${s.configuredMin}`;
  switch (s.surface) {
    case 'apiserver':
      return `${s.name} (${now}): set APIServer spec.tlsSecurityProfile to Modern.`;
    case 'ingress':
      return (
        `${s.name} (${now}): set spec.tlsSecurityProfile to Modern on that ` +
        'IngressController (an unset controller inherits the APIServer profile).'
      );
    default:
      return s.name === 'Kubelet'
        ? `${s.name} (${now}): it inherits the APIServer profile, so it follows that change.`
        : `${s.name} (${now}): set spec.tlsSecurityProfile to Modern in that KubeletConfig, or remove it there to inherit the APIServer profile.`;
  }
}

/** What changing tlsAdherence would do, given its current value (pure). */
function adherenceAdvice(a: TlsAdherenceStatus): string {
  const current =
    a.state === 'unset'
      ? `tlsAdherence is not set (platform default ${a.effective})`
      : a.state === 'set'
        ? `tlsAdherence is ${a.configured}`
        : 'tlsAdherence could not be read';
  return (
    `${current}: only components that already follow the cluster TLS profile ` +
    `are bound by it. Setting spec.tlsAdherence: ${STRICT_TLS_ADHERENCE} on the ` +
    'APIServer makes every component honor it (the field can be changed later ' +
    'but not removed once set).'
  );
}

export function deriveRecommendations(
  state: CryptoDashboardState,
  probeSummary: ProbeSummary | null,
  nowMs?: number,
  /** Raw live-scan results, used to read the floor on the API server,
   *  ingress and kubelet endpoints themselves. */
  probeResults?: TlsProbeTarget[] | null,
): Recommendation[] {
  const recommendations: Recommendation[] = [];
  const now = nowMs ?? Date.now();

  // 1. TLS floor. Driven by the cluster's actual settings, not by the
  //    scan count alone: what is still to do depends on whether TLS 1.3
  //    is already enforced on the API server, ingress and kubelet, and on
  //    spec.tlsAdherence. Advice already applied is never repeated.
  const surfaces = deriveTlsFloor(state.components, probeResults);
  const floor = summarizeTlsFloor(surfaces);
  const adherence = deriveTlsAdherence(state.tlsAdherence);
  const legacy = probeSummary ? probeSummary.legacyTls12 : 0;

  // 1a. A centrally configured surface is below TLS 1.3.
  if (floor.below.length > 0) {
    recommendations.push({
      severity: 'warning',
      title: `TLS 1.3 is not enforced on: ${floor.below.map((s) => s.name).join(', ')}`,
      body: `${floor.below.map(floorRemediation).join(' ')} Edit TLS profile to apply.`,
    });
  }

  // 1b. Endpoints the live scan saw accepting TLS 1.2.
  if (legacy > 0) {
    let body: string;
    if (floor.below.length > 0) {
      body =
        `Raise the TLS floor on ${floor.below.map((s) => s.name).join(', ')} first ` +
        '(see above): most platform endpoints follow the cluster TLS profile. ' +
        (adherence.strict
          ? `tlsAdherence is already ${STRICT_TLS_ADHERENCE}. `
          : adherenceAdvice(adherence) + ' ') +
        'Rescan afterward.';
    } else if (!floor.allTls13) {
      // Settings unreadable or incomplete — generic, and says so.
      body =
        'The TLS settings of the API server, ingress and kubelet could not all be ' +
        'read, so this advice is generic: the APIServer tlsSecurityProfile Modern ' +
        `enforces TLS 1.3, and spec.tlsAdherence: ${STRICT_TLS_ADHERENCE} makes ` +
        'components with their own TLS stack follow it. Edit TLS profile to check.';
    } else if (adherence.strict) {
      body =
        'TLS 1.3 is already enforced on the API server, ingress and kubelet, and ' +
        `tlsAdherence is ${STRICT_TLS_ADHERENCE}: nothing is left to change in the ` +
        'cluster TLS settings. These endpoints do not honor the cluster profile ' +
        '(own TLS stack or a component-specific TLS setting). Identify them in the ' +
        'liveness scan and raise them with the owning component or operator.';
    } else {
      body =
        'TLS 1.3 is already enforced on the API server, ingress and kubelet, so ' +
        'these endpoints belong to components that do not follow the cluster TLS ' +
        `profile on their own. ${adherenceAdvice(adherence)} Rescan afterward. ` +
        'Edit TLS profile to apply.';
    }
    recommendations.push({
      severity: 'warning',
      title: `${legacy} endpoint(s) still accept TLS 1.2`,
      body,
    });
  }

  // 1c. No scan evidence yet, floor at TLS 1.3, adherence not strict:
  //     worth knowing, not a finding.
  if (!probeSummary && floor.allTls13 && adherence.state !== 'unknown' && !adherence.strict) {
    recommendations.push({
      severity: 'info',
      title: `tlsAdherence is ${adherence.state === 'unset' ? 'not set' : adherence.configured}`,
      body:
        'TLS 1.3 is enforced on the API server, ingress and kubelet. ' +
        `${adherenceAdvice(adherence)} Run the liveness scan to see whether any ` +
        'endpoint still accepts TLS 1.2.',
    });
  }

  // 2. Certificates expired or expiring within 30 days.
  const expiring = certificatesWithExpiry(state.certificates, now).filter(
    (c) =>
      classifyExpiry(c.daysRemaining) === 'expired' ||
      classifyExpiry(c.daysRemaining) === 'expiring',
  ).length;
  if (expiring > 0) {
    recommendations.push({
      severity: 'warning',
      title: `${expiring} certificate(s) expired or expiring within 30 days`,
      body:
        'Rotate these certificates before they expire. Expiry ordering and ' +
        'warnings appear in the Certificate Inventory below.',
    });
  }

  // 3. ML-DSA migration state (info, not actionable — PKI is Tech Preview).
  const pqCerts = state.certificates.filter((c) => c.isPqSignature).length;
  const totalCerts = state.certificates.length;
  if (totalCerts === 0) {
    // no inventory — say nothing rather than assert
  } else if (pqCerts === totalCerts) {
    recommendations.push({
      severity: 'info',
      title: `All ${totalCerts} certificates use ML-DSA signatures`,
      body: 'Authentication is quantum-safe across the inventory.',
    });
  } else {
    recommendations.push({
      severity: 'info',
      title: `ML-DSA migration: ${pqCerts} of ${totalCerts} certificates use post-quantum signatures`,
      body:
        'ML-DSA PKI is Tech Preview (OCPSTRAT-3881), GA targeted for 5.1–5.2. ' +
        'Track certificate re-issuance needs here as the feature matures.',
    });
  }

  // 4. Nodes below the OpenSSL 3.5 baseline — cannot negotiate ML-KEM.
  const nodesBelowOs = state.nodePolicies.filter(
    (n) => n.pqKemStatus !== 'yes',
  ).length;
  if (nodesBelowOs > 0) {
    recommendations.push({
      severity: 'warning',
      title: `Upgrade ${nodesBelowOs} node(s) below OpenSSL 3.5`,
      body:
        'These nodes cannot negotiate ML-KEM hybrid key exchange on TLS 1.3 ' +
        'until upgraded (RHCOS ≥ 9.8 / RHEL ≥ 10). Raising the TLS floor ' +
        'elsewhere does not give them post-quantum key exchange.',
    });
  }

  return recommendations;
}
