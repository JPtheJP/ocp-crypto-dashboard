/**
 * The add-on's detection levels: what is collected, what each level needs
 * an administrator to grant, and whether it is active on this cluster.
 * Pure, derived from the backend's answer.
 *
 * Each level is a separate, reviewable grant. The add-on never raises its
 * own level: enabling one is an administrator's action.
 */

import type { RhosoStatus } from '../types';

export type DetectionLevelState = 'active' | 'not-enabled' | 'problem';

export interface DetectionLevel {
  level: 1 | 2 | 3;
  title: string;
  /** What this level adds to the page. */
  shows: string;
  /** What an administrator grants to enable it. */
  grants: string;
  state: DetectionLevelState;
  /** Why it is in that state, when that needs saying. */
  detail?: string;
  /** How to enable or repair it. */
  action?: string;
}

export function detectionLevels(status: RhosoStatus | null): DetectionLevel[] {
  const present = status?.present === true;
  const namespace = status?.controlPlanes?.[0]?.namespace || 'openstack';
  const agent = status?.serviceCryptoState;

  const one: DetectionLevel = {
    level: 1,
    title: 'Port scan and OpenStack resources',
    shows:
      'Every Service port probed by TLS handshake, the TLS-everywhere settings, and a summary of the cert-manager certificates.',
    grants:
      'Read-only access to the OpenStack control plane and node set resources, cert-manager certificates and Services. No Secrets.',
    state: present ? 'active' : 'problem',
    detail: present
      ? undefined
      : status?.present === false
        ? 'No OpenStackControlPlane exists.'
        : 'The backend could not list OpenStackControlPlane resources.',
    action: present || status?.present === false ? undefined : 'oc apply -f addons/rhoso/deploy/rbac.yaml',
  };

  const two: DetectionLevel = {
    level: 2,
    title: 'Service-level crypto',
    shows:
      'How the services are configured: TLS versions and ciphers in their configuration, Keystone token and password crypto, SSH key types.',
    grants:
      'One pod in the OpenStack namespace with no API access, reading selected keys of selected Secrets and ConfigMaps (no credential-bearing files). The generated manifest lists every one of them.',
    state: 'not-enabled',
  };
  if (agent === 'ok') {
    two.state = 'active';
  } else if (agent === 'unreachable' || agent === 'invalid') {
    two.state = 'problem';
    two.detail =
      agent === 'unreachable'
        ? 'The agent is deployed but did not answer.'
        : 'The agent answered, but not with a report this version accepts.';
    two.action = `oc -n ${namespace} get pods -l app=crypto-dashboard-rhoso-agent`;
  } else {
    two.detail = 'The agent is not deployed.';
    two.action = `python3 addons/rhoso/scripts/agent-manifest.py -n ${namespace} > rhoso-agent.yaml   # review it, then: oc apply -f rhoso-agent.yaml`;
  }

  const three: DetectionLevel = {
    level: 3,
    title: 'Image library inspection',
    shows:
      'Which OpenSSL each service image ships, so the page can tell whether a service could negotiate post-quantum key exchange at all.',
    grants:
      'A closed sandbox namespace (no network, restricted pods, no API token, a quota) in which the add-on may run each service image once with a fixed command. Nothing is granted in the OpenStack namespace.',
    state: 'not-enabled',
  };
  const libraries = status?.libraries ?? null;
  if (libraries?.source === 'inspected') {
    const failed = libraries.failed ?? 0;
    const pending = libraries.pending ?? 0;
    three.state = failed > 0 ? 'problem' : 'active';
    if (failed > 0) {
      three.detail = `${failed} image(s) could not be inspected (image pull or timeout). Rescan OpenStack tries them again.`;
      three.action = 'oc -n crypto-dashboard-rhoso-inspect get events';
    } else if (libraries.state === 'inspecting') {
      three.detail = `Inspecting ${pending} image(s).`;
    } else if (pending > 0) {
      three.detail = `${pending} image(s) not inspected yet; Rescan OpenStack inspects them.`;
    }
  } else {
    three.detail =
      libraries?.source === 'admin'
        ? 'The sandbox is not installed. Library versions come from the inventory an administrator collected.'
        : 'The sandbox is not installed.';
    three.action =
      'oc apply -f addons/rhoso/deploy/sandbox.yaml   # review it first; then Rescan OpenStack';
  }

  return [one, two, three];
}
