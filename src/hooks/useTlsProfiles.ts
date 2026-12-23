/**
 * Hook: watch OpenShift TLS security profiles across cluster components.
 *
 * Returns the TLS configuration for the API server, ingress controllers,
 * and kubelet configs as ComponentCryptoStatus entries.
 *
 * NOTE: the mlKem* / pqReadiness fields this hook sets hold only the RAW
 * cipher-suite scan result. That scan cannot see ML-KEM hybrid groups
 * (they are TLS 1.3 named groups, and the tlsSecurityProfile API only
 * exposes cipher suites). The final values are derived from node OS facts
 * by applyMlKemInference() in useClusterCryptoConfig.
 */

import { useK8sWatchResource } from '@openshift-console/dynamic-plugin-sdk';
import type { K8sResourceCommon } from '@openshift-console/dynamic-plugin-sdk';
import type { ComponentCryptoStatus } from '@/models/types';
import {
  APIServerModel,
  IngressControllerModel,
  KubeletConfigModel,
  EtcdModel,
  ClusterVersionModel,
} from '@/models/resources';
import type { APIServerResource, IngressControllerResource } from '@/models/resources';
import {
  resolveTlsVersions,
  parseTlsVersion,
  parseOcpMajor,
  defaultTlsProfileForOcp,
} from '@/utils/tlsProfiles';
import { detectMlKemInCipherConfig } from '@/utils/pqDetection';

interface ClusterVersionResource extends K8sResourceCommon {
  status?: {
    desired?: {
      version?: string;
    };
  };
}

export function useTlsProfiles(): {
  components: ComponentCryptoStatus[];
  /** APIServer spec.tlsAdherence: value, null = omitted, undefined = unreadable. */
  tlsAdherence?: string | null;
  loaded: boolean;
  error?: string;
} {
  // --- Cluster version (drives the platform-default TLS profile) ---
  // Not gating `loaded` on this watch — but when it is unreadable the
  // default resolves to undefined, and unset profiles then show "Unknown"
  // minimums rather than a guessed (and possibly wrong) Intermediate.
  const [clusterversion] =
    useK8sWatchResource<ClusterVersionResource>({
      groupVersionKind: {
        group: ClusterVersionModel.apiGroup,
        version: ClusterVersionModel.apiVersion,
        kind: ClusterVersionModel.kind,
      },
      name: 'version',
    });

  const ocpMajor = parseOcpMajor(clusterversion?.status?.desired?.version);
  const defaultProfile = defaultTlsProfileForOcp(ocpMajor);
  const versionUnknown = defaultProfile === undefined;
  // --- API Server (cluster singleton named "cluster") ---
  const [apiServer, apiLoaded, apiError] = useK8sWatchResource<APIServerResource>({
    groupVersionKind: {
      group: APIServerModel.apiGroup,
      version: APIServerModel.apiVersion,
      kind: APIServerModel.kind,
    },
    name: 'cluster',
  });

  // --- Ingress Controllers ---
  const [ingressControllers, icLoaded, icError] = useK8sWatchResource<
    IngressControllerResource[]
  >({
    groupVersionKind: {
      group: IngressControllerModel.apiGroup,
      version: IngressControllerModel.apiVersion,
      kind: IngressControllerModel.kind,
    },
    namespace: 'openshift-ingress-operator',
    isList: true,
  });

  // --- Kubelet Configs ---
  const [kubeletConfigs, kcLoaded, kcError] = useK8sWatchResource<K8sResourceCommon[]>({
    groupVersionKind: {
      group: KubeletConfigModel.apiGroup,
      version: KubeletConfigModel.apiVersion,
      kind: KubeletConfigModel.kind,
    },
    isList: true,
  });

  // --- Etcd ---
  const [etcd, etcdLoaded, etcdError] = useK8sWatchResource<K8sResourceCommon>({
    groupVersionKind: {
      group: EtcdModel.apiGroup,
      version: EtcdModel.apiVersion,
      kind: EtcdModel.kind,
    },
    name: 'cluster',
  });

  const loaded = apiLoaded && icLoaded && kcLoaded && etcdLoaded;
  const errors = [apiError, icError, kcError, etcdError].filter(Boolean);
  const error = errors.length > 0 ? errors.map(String).join('; ') : undefined;

  const components: ComponentCryptoStatus[] = [];
  let tlsAdherence: string | null | undefined;

  // --- Effective profile for objects that do not set their own ---
  // An IngressController or KubeletConfig without tlsSecurityProfile, and
  // etcd (which has no profile field), follow the cluster APIServer profile
  // when it is set (`oc explain` on 4.22; observed live: etcd rejected
  // TLS 1.2 once the APIServer profile became Modern). Only when the
  // APIServer profile is unset too does the platform default apply.
  const apiProfile = (apiServer as APIServerResource | undefined)?.spec?.tlsSecurityProfile;
  const apiProfileType = apiProfile?.type as ComponentCryptoStatus['tlsProfile'] | undefined;
  const inherited = apiProfileType
    ? {
        ...resolveTlsVersions(apiProfile, defaultProfile),
        tlsProfile: apiProfileType,
        tlsProfileSource: 'apiserver' as const,
        note: `Follows the APIServer profile (${apiProfileType})`,
      }
    : {
        ...resolveTlsVersions(undefined, defaultProfile),
        tlsProfile: undefined,
        tlsProfileSource: 'platform' as const,
        note: versionUnknown
          ? 'Platform default profile unknown (ClusterVersion unreadable)'
          : `Using platform default profile (${defaultProfile})`,
      };

  // --- Build API server status ---
  if (apiServer) {
    const profile = (apiServer as APIServerResource).spec?.tlsSecurityProfile;
    const { minVersion, maxVersion } = resolveTlsVersions(profile, defaultProfile);
    const ciphers = profile?.custom?.ciphers ?? [];
    // TLSGroupPreferences feature gate (5.x): custom profiles may carry
    // TLS 1.3 named groups (e.g. X25519MLKEM768). Shape-guarded — feed
    // the ML-KEM scanner with ciphers AND groups so a configured group
    // strengthens the config-side signal.
    const groups = profile?.custom?.groups ?? [];
    const mlKem = detectMlKemInCipherConfig([...ciphers, ...groups]);

    // tlsAdherence feature gate (5.x): 'LegacyAdheringComponentsOnly' |
    // 'StrictAllComponents'. Absent on most clusters — shape-guarded.
    const adherence = (apiServer as APIServerResource).spec?.tlsAdherence;
    // null = readable but omitted; the summary entry then shows the
    // platform default instead of staying silent.
    tlsAdherence = adherence ? adherence : null;

    const baseNote = profile?.type
      ? `TLS profile: ${profile.type}`
      : versionUnknown
      ? 'Platform default profile unknown (ClusterVersion unreadable)'
      : `Using platform default profile (${defaultProfile})`;

    components.push({
      name: 'API Server',
      component: 'apiserver',
      resourceRef: {
        kind: 'APIServer',
        name: 'cluster',
        apiVersion: 'config.openshift.io/v1',
      },
      tlsMinVersion: minVersion,
      tlsMaxVersion: maxVersion,
      tlsProfile: (profile?.type as ComponentCryptoStatus['tlsProfile']) ?? undefined,
      tlsProfileSource: profile?.type ? 'explicit' : 'platform',
      cipherSuites: ciphers,
      mlKemAvailable: mlKem.available,
      mlKemEnabled: mlKem.enabled,
      mlDsaAvailable: false, // Phase 2: check serving cert
      mlDsaEnabled: false,
      pqReadiness: mlKem.enabled ? 'partial' : 'not-ready',
      notes: adherence
        ? `${baseNote}; tlsAdherence: ${adherence}`
        : baseNote,
    });
  }

  // --- Build ingress controller statuses ---
  if (ingressControllers && Array.isArray(ingressControllers)) {
    for (const ic of ingressControllers) {
      const profile = ic.spec?.tlsSecurityProfile;
      const own = Boolean(profile?.type);
      const resolved = own
        ? resolveTlsVersions(profile, defaultProfile)
        : { minVersion: inherited.minVersion, maxVersion: inherited.maxVersion };
      // status.tlsProfile is what the ingress operator actually applied;
      // prefer it over anything inferred from the spec.
      const effectiveMin = parseTlsVersion(ic.status?.tlsProfile?.minTLSVersion);
      const minVersion = effectiveMin !== 'Unknown' ? effectiveMin : resolved.minVersion;
      const maxVersion =
        effectiveMin !== 'Unknown' && resolved.maxVersion === 'Unknown'
          ? 'TLS1.3'
          : resolved.maxVersion;
      const ciphers = profile?.custom?.ciphers ?? [];
      const mlKem = detectMlKemInCipherConfig(ciphers);
      const name = ic.metadata?.name ?? 'unknown';

      components.push({
        name: `Ingress: ${name}`,
        component: 'ingress',
        resourceRef: {
          kind: 'IngressController',
          namespace: 'openshift-ingress-operator',
          name,
          apiVersion: 'operator.openshift.io/v1',
        },
        tlsMinVersion: minVersion,
        tlsMaxVersion: maxVersion,
        tlsProfile: own
          ? (profile?.type as ComponentCryptoStatus['tlsProfile'])
          : inherited.tlsProfile,
        tlsProfileSource: own ? 'explicit' : inherited.tlsProfileSource,
        cipherSuites: ciphers,
        mlKemAvailable: mlKem.available,
        mlKemEnabled: mlKem.enabled,
        mlDsaAvailable: false,
        mlDsaEnabled: false,
        pqReadiness: mlKem.enabled ? 'partial' : 'not-ready',
        notes: own ? `TLS profile: ${profile?.type}` : inherited.note,
      });
    }
  }

  // --- Build kubelet config statuses ---
  let kubeletProfileSet = false;
  if (kubeletConfigs && Array.isArray(kubeletConfigs)) {
    for (const kc of kubeletConfigs) {
      const spec = (kc as Record<string, unknown>).spec as
        | { tlsSecurityProfile?: { type?: string; custom?: { ciphers?: string[]; minTLSVersion?: string } } }
        | undefined;
      // A KubeletConfig without its own tlsSecurityProfile does not
      // change kubelet TLS; it is covered by the inherited row below.
      if (!spec?.tlsSecurityProfile?.type) continue;
      kubeletProfileSet = true;
      const profile = spec?.tlsSecurityProfile;
      const { minVersion, maxVersion } = resolveTlsVersions(profile, defaultProfile);
      const ciphers = profile?.custom?.ciphers ?? [];
      const mlKem = detectMlKemInCipherConfig(ciphers);
      const name = kc.metadata?.name ?? 'unknown';

      components.push({
        name: `Kubelet: ${name}`,
        component: 'kubelet',
        resourceRef: {
          kind: 'KubeletConfig',
          name,
          apiVersion: 'machineconfiguration.openshift.io/v1',
        },
        tlsMinVersion: minVersion,
        tlsMaxVersion: maxVersion,
        tlsProfile: profile?.type as ComponentCryptoStatus['tlsProfile'],
        tlsProfileSource: 'explicit',
        cipherSuites: ciphers,
        mlKemAvailable: mlKem.available,
        mlKemEnabled: mlKem.enabled,
        mlDsaAvailable: false,
        mlDsaEnabled: false,
        pqReadiness: mlKem.enabled ? 'partial' : 'not-ready',
      });
    }
  }

  // Kubelet without a KubeletConfig TLS profile: it falls back to the
  // APIServer profile (KubeletConfig.spec.tlsSecurityProfile: "when
  // omitted ... defaults to apiservers.config.openshift.io/cluster").
  // Without this row the kubelet — a centrally configured TLS surface —
  // would be invisible on most clusters.
  if (apiServer && !kubeletProfileSet) {
    components.push({
      name: 'Kubelet',
      component: 'kubelet',
      resourceRef: {
        kind: 'APIServer',
        name: 'cluster',
        apiVersion: 'config.openshift.io/v1',
      },
      tlsMinVersion: inherited.minVersion,
      tlsMaxVersion: inherited.maxVersion,
      tlsProfile: inherited.tlsProfile,
      tlsProfileSource: inherited.tlsProfileSource,
      cipherSuites: apiProfile?.custom?.ciphers ?? [],
      mlKemAvailable: false,
      mlKemEnabled: false,
      mlDsaAvailable: false,
      mlDsaEnabled: false,
      pqReadiness: 'not-ready',
      notes: 'No KubeletConfig sets a TLS profile; kubelet inherits the API server profile',
    });
  }

  // --- Build etcd status ---
  // The etcd operator has no TLS profile field: etcd follows the APIServer
  // profile when it is set, else the platform default for the OCP version.
  // Validated live: on 4.22 etcd rejected TLS 1.2 after the APIServer
  // profile became Modern; on 5.0.3 (unset, Modern default) it rejects
  // TLS 1.2 and negotiates X25519MLKEM768 on TLS 1.3.
  if (etcd) {
    components.push({
      name: 'etcd',
      component: 'etcd',
      resourceRef: {
        kind: 'Etcd',
        name: 'cluster',
        apiVersion: 'operator.openshift.io/v1',
      },
      tlsMinVersion: inherited.minVersion,
      tlsMaxVersion: inherited.maxVersion,
      tlsProfile: inherited.tlsProfile,
      tlsProfileSource: inherited.tlsProfileSource,
      cipherSuites: [],
      mlKemAvailable: false,
      mlKemEnabled: false,
      mlDsaAvailable: false,
      mlDsaEnabled: false,
      pqReadiness: 'not-ready',
      notes: apiProfileType
        ? `etcd TLS is managed by the etcd operator; follows the APIServer profile (${apiProfileType})`
        : versionUnknown
        ? 'etcd TLS is managed by the etcd operator; platform default unknown (ClusterVersion unreadable)'
        : `etcd TLS is managed by the etcd operator; follows the platform default profile (${defaultProfile}) for this OpenShift version`,
    });
  }

  return { components, tlsAdherence, loaded, error };
}
