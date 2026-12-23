/**
 * Links into the OpenShift console for Kubernetes resources.
 *
 * The console addresses resources by a reference of the form
 * `group~version~Kind` (e.g. `config.openshift.io~v1~APIServer`).
 * A `plural.group` path such as `apiservers.config.openshift.io` renders
 * the console's 404 page. Verified on the 4.22 console.
 */

export interface ConsoleResourceRef {
  kind: string;
  name: string;
  apiVersion: string;
  namespace?: string;
}

/** `group~version~Kind` for a grouped API version; undefined for the core group. */
export function consoleReference(apiVersion: string, kind: string): string | undefined {
  const slash = apiVersion.indexOf('/');
  if (slash <= 0) return undefined;
  const group = apiVersion.slice(0, slash);
  const version = apiVersion.slice(slash + 1);
  if (!group || !version || !kind) return undefined;
  return `${group}~${version}~${kind}`;
}

/** Console URL of a resource's YAML tab, or undefined when it cannot be built. */
export function consoleYamlHref(ref: ConsoleResourceRef | undefined): string | undefined {
  if (!ref?.name) return undefined;
  const reference = consoleReference(ref.apiVersion, ref.kind);
  if (!reference) return undefined;
  const name = encodeURIComponent(ref.name);
  return ref.namespace
    ? `/k8s/ns/${encodeURIComponent(ref.namespace)}/${reference}/${name}/yaml`
    : `/k8s/cluster/${reference}/${name}/yaml`;
}
