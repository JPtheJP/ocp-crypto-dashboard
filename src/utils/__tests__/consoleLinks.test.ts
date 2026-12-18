/**
 * Console resource links use the group~version~Kind reference. The
 * plural.group form these links used before renders the console 404 page
 * (verified on the 4.22 console).
 */
import { describe, expect, it } from 'vitest';
import { consoleReference, consoleYamlHref } from '../consoleLinks';
import { EDIT_TLS_PROFILE_HREF } from '../recommendations';

describe('consoleYamlHref', () => {
  it('builds cluster-scoped links for every component row kind', () => {
    expect(consoleYamlHref({ kind: 'APIServer', name: 'cluster', apiVersion: 'config.openshift.io/v1' }))
      .toBe('/k8s/cluster/config.openshift.io~v1~APIServer/cluster/yaml');
    expect(consoleYamlHref({ kind: 'KubeletConfig', name: 'pool-kc', apiVersion: 'machineconfiguration.openshift.io/v1' }))
      .toBe('/k8s/cluster/machineconfiguration.openshift.io~v1~KubeletConfig/pool-kc/yaml');
    expect(consoleYamlHref({ kind: 'Etcd', name: 'cluster', apiVersion: 'operator.openshift.io/v1' }))
      .toBe('/k8s/cluster/operator.openshift.io~v1~Etcd/cluster/yaml');
  });

  it('builds namespaced links', () => {
    expect(consoleYamlHref({
      kind: 'IngressController', name: 'default', namespace: 'openshift-ingress-operator', apiVersion: 'operator.openshift.io/v1',
    })).toBe('/k8s/ns/openshift-ingress-operator/operator.openshift.io~v1~IngressController/default/yaml');
  });

  it('never emits the plural.group form', () => {
    const href = consoleYamlHref({ kind: 'APIServer', name: 'cluster', apiVersion: 'config.openshift.io/v1' });
    expect(href).not.toContain('apiservers.config.openshift.io');
    expect(EDIT_TLS_PROFILE_HREF).toBe('/k8s/cluster/config.openshift.io~v1~APIServer/cluster/yaml');
  });

  it('returns undefined when no link can be built', () => {
    expect(consoleYamlHref(undefined)).toBeUndefined();
    expect(consoleYamlHref({ kind: 'Pod', name: 'x', apiVersion: 'v1' })).toBeUndefined();
    expect(consoleReference('config.openshift.io/v1', '')).toBeUndefined();
  });

  it('encodes names', () => {
    expect(consoleYamlHref({ kind: 'KubeletConfig', name: 'a b', apiVersion: 'machineconfiguration.openshift.io/v1' }))
      .toBe('/k8s/cluster/machineconfiguration.openshift.io~v1~KubeletConfig/a%20b/yaml');
  });
});
