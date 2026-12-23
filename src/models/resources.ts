/**
 * Kubernetes / OpenShift resource model references for the console SDK.
 *
 * These objects are passed to useK8sWatchResource() to tell the console
 * which resources to watch.
 */

import type { K8sResourceCommon } from '@openshift-console/dynamic-plugin-sdk';

// ---------------------------------------------------------------------------
// Group / Version / Kind constants
// ---------------------------------------------------------------------------

export const APIServerModel = {
  apiGroup: 'config.openshift.io',
  apiVersion: 'v1',
  kind: 'APIServer',
  abbr: 'AS',
  plural: 'apiservers',
  label: 'APIServer',
  labelPlural: 'APIServers',
};

export const IngressControllerModel = {
  apiGroup: 'operator.openshift.io',
  apiVersion: 'v1',
  kind: 'IngressController',
  abbr: 'IC',
  plural: 'ingresscontrollers',
  label: 'IngressController',
  labelPlural: 'IngressControllers',
  namespaced: true,
};

export const KubeletConfigModel = {
  apiGroup: 'machineconfiguration.openshift.io',
  apiVersion: 'v1',
  kind: 'KubeletConfig',
  abbr: 'KC',
  plural: 'kubeletconfigs',
  label: 'KubeletConfig',
  labelPlural: 'KubeletConfigs',
};

export const EtcdModel = {
  apiGroup: 'operator.openshift.io',
  apiVersion: 'v1',
  kind: 'Etcd',
  abbr: 'ETCD',
  plural: 'etcds',
  label: 'Etcd',
  labelPlural: 'Etcds',
};

export const NodeModel = {
  apiGroup: '',
  apiVersion: 'v1',
  kind: 'Node',
  abbr: 'N',
  plural: 'nodes',
  label: 'Node',
  labelPlural: 'Nodes',
};

export const SecretModel = {
  apiGroup: '',
  apiVersion: 'v1',
  kind: 'Secret',
  abbr: 'S',
  plural: 'secrets',
  label: 'Secret',
  labelPlural: 'Secrets',
  namespaced: true,
};

export const RouteModel = {
  apiGroup: 'route.openshift.io',
  apiVersion: 'v1',
  kind: 'Route',
  abbr: 'RT',
  plural: 'routes',
  label: 'Route',
  labelPlural: 'Routes',
  namespaced: true,
};

export const ClusterVersionModel = {
  apiGroup: 'config.openshift.io',
  apiVersion: 'v1',
  kind: 'ClusterVersion',
  abbr: 'CV',
  plural: 'clusterversions',
  label: 'ClusterVersion',
  labelPlural: 'ClusterVersions',
};

export const MachineConfigModel = {
  apiGroup: 'machineconfiguration.openshift.io',
  apiVersion: 'v1',
  kind: 'MachineConfig',
  abbr: 'MC',
  plural: 'machineconfigs',
  label: 'MachineConfig',
  labelPlural: 'MachineConfigs',
};

// ---------------------------------------------------------------------------
// Typed resource interfaces (extend K8sResourceCommon)
// ---------------------------------------------------------------------------

export interface APIServerResource extends K8sResourceCommon {
  spec?: {
    tlsSecurityProfile?: {
      type?: string;
      modern?: Record<string, never>;
      intermediate?: Record<string, never>;
      old?: Record<string, never>;
      custom?: {
        ciphers?: string[];
        /** TLS 1.3 named groups (TLSGroupPreferences feature gate). */
        groups?: string[];
        minTLSVersion?: string;
      };
    };
    /**
     * tlsAdherence (feature-gated, TLSAdherence): whether cluster
     * components must honor the configured TLS profile.
     * 'LegacyAdheringComponentsOnly' | 'StrictAllComponents'. Absent on
     * most clusters — read shape-guarded, never assumed.
     */
    tlsAdherence?: string;
  };
}

export interface IngressControllerResource extends K8sResourceCommon {
  spec?: {
    tlsSecurityProfile?: {
      type?: string;
      custom?: {
        ciphers?: string[];
        minTLSVersion?: string;
      };
    };
  };
  status?: {
    /**
     * The TLS settings the ingress operator has resolved and put in
     * effect for this controller — the actual floor, whatever the spec
     * (set, unset, or inherited from the APIServer) says.
     */
    tlsProfile?: {
      ciphers?: string[];
      minTLSVersion?: string;
    };
  };
}
