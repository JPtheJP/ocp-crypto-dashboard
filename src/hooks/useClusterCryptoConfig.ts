/**
 * Top-level hook: aggregates all crypto data sources into a single
 * CryptoDashboardState.
 *
 * This is the single entry point for the dashboard page component.
 */

import { useMemo } from 'react';
import type { CryptoDashboardState } from '@/models/types';
import { useTlsProfiles } from './useTlsProfiles';
import { useCryptoPolicy } from './useCryptoPolicy';
import { useCertificates } from './useCertificates';
import { computePqReadiness } from '@/utils/pqReadiness';
import { applyMlKemInference } from '@/utils/pqDetection';

export function useClusterCryptoConfig(): CryptoDashboardState {
  const {
    components: rawComponents,
    tlsAdherence,
    loaded: tlsLoaded,
    error: tlsError,
  } = useTlsProfiles();

  const {
    nodePolicies,
    loaded: nodeLoaded,
    error: nodeError,
  } = useCryptoPolicy();

  const {
    certificates,
    loaded: certLoaded,
    error: certError,
  } = useCertificates();

  // Finalize per-component ML-KEM availability from node OS facts and TLS
  // capability. The mlKem* fields coming out of useTlsProfiles hold only the
  // raw cipher-suite scan (which cannot see TLS 1.3 named groups); this is
  // where the actual inference happens.
  const components = useMemo(
    () => applyMlKemInference(rawComponents, nodePolicies),
    [rawComponents, nodePolicies],
  );

  const loaded = tlsLoaded && nodeLoaded && certLoaded;
  const errors = [tlsError, nodeError, certError].filter(Boolean);

  const readiness = useMemo(
    () =>
      computePqReadiness({
        components,
        certificates,
        nodePolicies,
      }),
    [components, certificates, nodePolicies],
  );

  return {
    components,
    certificates,
    nodePolicies,
    tlsAdherence,
    tlsReadiness: readiness.tlsReadiness,
    mlKemReadiness: readiness.mlKemReadiness,
    mlDsaReadiness: readiness.mlDsaReadiness,
    loaded,
    error: errors.length > 0 ? errors.join('; ') : undefined,
  };
}
