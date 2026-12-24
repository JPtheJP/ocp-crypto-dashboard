# RHOSO add-on for the Cryptography dashboard

A separate console plugin, `crypto-dashboard-rhoso`, that adds an
**OpenStack (RHOSO) Cryptography** tab to the Cryptography page on clusters
that host Red Hat OpenStack Services on OpenShift. It has no navigation
entry of its own; it plugs into the core plugin through the
`crypto-dashboard.detail-tab` extension type
([docs/EXTENDING.md](../../docs/EXTENDING.md)).

A cluster that does not install this add-on carries none of its code,
images, service account or rights.

## What the tab shows

- **Every TCP port of every Service** in the control plane's namespace,
  probed by TLS handshake: TLS 1.2 / 1.3 acceptance, chosen cipher,
  key-exchange group, ML-KEM offer, and the served leaf certificate.
  Galera 3306 is probed with MySQL STARTTLS; Galera replication 4567 is
  probed although no Service declares it.
- **The TLS-everywhere settings** of the `OpenStackControlPlane` and
  `OpenStackDataPlaneNodeSet` resources.
- **A summary of the cert-manager `Certificate` objects** of the
  namespace. Secrets are never read.
- **Findings**: plaintext ports, weak TLS 1.2 ciphers, TLS 1.2 still
  accepted, no ML-KEM.

## When the tab appears

The tab is shown when the `OpenStackControlPlane` resource type exists on
the cluster (a console feature flag). If the type exists but no control
plane does, or the add-on's backend may not read it, the tab says so.

## Parts

| Path | What |
|---|---|
| `plugin.json`, `console-extensions.json` | plugin metadata and the contributed tab |
| `src/` | frontend: tab body, tab title, shared state store, the section and its helpers |
| `backend/rhoso_prober.py` | backend: inventory and scan, using the core `prober/prober.py` as a library |
| `deploy/rbac.yaml` | the add-on's own ServiceAccount and read-only ClusterRole |
| `deploy/deployment.yaml`, `deploy/consoleplugin.yaml` | Deployment, Service and ConsolePlugin |
| `Containerfile`, `backend/Containerfile` | the two images (not published yet) |

## Access

Read-only `get`/`list` on `openstackcontrolplanes`,
`openstackdataplanenodesets`, cert-manager `certificates` and `services`.
No Secrets, no write verbs, no `pods/exec`, and nothing is created in the
OpenStack namespace. See the comments in `deploy/rbac.yaml` for how to
narrow the cluster-wide rules.

## Build and test

From the repository root:

```bash
npm run build:addon:rhoso                              # frontend -> addons/rhoso/dist
python3 addons/rhoso/backend/rhoso_prober.py --selftest
npm test                                               # includes the add-on's tests
```

## Install

```bash
oc apply -f addons/rhoso/deploy/rbac.yaml
oc apply -f addons/rhoso/deploy/deployment.yaml        # after setting the two image references
oc apply -f addons/rhoso/deploy/consoleplugin.yaml
oc patch console.operator cluster --type json \
  -p '[{"op":"add","path":"/spec/plugins/-","value":"crypto-dashboard-rhoso"}]'
```

## Not covered yet

- Service-level crypto (configured TLS versions and ciphers, Keystone
  crypto, SSH key types, library versions): planned as further, separately
  enabled detection levels.
- Data plane nodes: they are not reachable from the pod network; only the
  configured `tlsEnabled` is shown.
