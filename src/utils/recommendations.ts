/**
 * Pure derivation of the actionable recommendations list.
 *
 * The winning mockup's Recommendations section: findings surfaced as
 * action items with their remediation, instead of silent table reds.
 * Derived only from data the dashboards already hold (probe summary,
 * certificate expiry, node policies) — no new watchers.
 */

import type { CryptoDashboardState } from '@/models/types';
import type { ProbeSummary } from './tlsProbe';
import { certificatesWithExpiry, classifyExpiry } from './certExpiry';

export interface Recommendation {
  severity: 'warning' | 'info';
  title: string;
  body: string;
}

/** The Edit TLS profile deep link — rendered as an anchor by the UI. */
export const EDIT_TLS_PROFILE_HREF = '/k8s/cluster/config.openshift.io~v1~APIServer/cluster/yaml';

export function deriveRecommendations(
  state: CryptoDashboardState,
  probeSummary: ProbeSummary | null,
  nowMs?: number,
): Recommendation[] {
  const recommendations: Recommendation[] = [];
  const now = nowMs ?? Date.now();

  // 1. Observed TLS-1.2 endpoints from the live scan.
  if (probeSummary && probeSummary.legacyTls12 > 0) {
    recommendations.push({
      severity: 'warning',
      title: `${probeSummary.legacyTls12} endpoint(s) still accept TLS 1.2`,
      body:
        'Raise the TLS floor (APIServer tlsSecurityProfile → Modern enforces TLS 1.3) ' +
        'and consider spec.tlsAdherence: StrictAllComponents to pull own-TLS-stack ' +
        'components up. Enable-on-5.x is feature-gated; verify impact with the ' +
        'liveness scan afterward. Edit TLS profile to apply.',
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
