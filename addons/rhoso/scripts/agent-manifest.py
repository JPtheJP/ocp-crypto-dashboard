#!/usr/bin/env python3
"""Generate the RHOSO service-crypto agent manifest for one namespace.

Run by an administrator (uses `oc` with your own login). It looks at which
Secrets and ConfigMaps exist in the OpenStack namespace and writes a
manifest whose pod mounts ONLY the keys named in the catalogue below. That
mount list is the agent's complete access: it has no API token and no RBAC.

  python3 addons/rhoso/scripts/agent-manifest.py [-n openstack] > rhoso-agent.yaml
  oc apply -f rhoso-agent.yaml

A review table is printed on stderr: every mounted key, and how many lines
of it look like a credential (a count from a pattern match; no content is
printed). Read it before applying the manifest.

The agent runs from the add-on's backend image, which ships it next to
the RHOSO prober; by default the reference is taken from
addons/rhoso/deploy/deployment.yaml so both stay on one release (--image
overrides it). Run it again after enabling a new OpenStack service: the
dashboard names services the agent does not cover, but cannot widen the
agent's access itself.

  --embed-script  for a cluster that cannot pull the add-on's backend
                  image: carry the agent script in a ConfigMap and run it
                  with the python3 of whatever image --image names

  --example   render for a built-in sample selection, without a cluster
              (used by the manifest test suite)
"""

import argparse
import base64
import json
import os
import re
import subprocess
import sys

DASHBOARD_NAMESPACE = "crypto-dashboard"
AGENT = "crypto-dashboard-rhoso-agent"
LIBRARIES_CONFIGMAP = "crypto-dashboard-rhoso-libraries"
PORT = 8446
HERE = os.path.dirname(os.path.abspath(__file__))
DEPLOYMENT = os.path.join(HERE, "..", "deploy", "deployment.yaml")
AGENT_SCRIPT = os.path.join(HERE, "..", "agent", "rhoso_agent.py")
# The pods allowed to call the agent: the add-on's own backend.
CALLER_APP = "crypto-dashboard-rhoso"
_RE_PROBER_IMAGE = re.compile(r"^\s*image:\s*(\S+-rhoso-prober[:@]\S+)\s*$", re.M)

# What --example renders: one of each kind, so the suite sees both volume
# shapes without needing a cluster.
EXAMPLE_SELECTION = (
    ("configmap", "memcached-config-data", ["memcached"], {"memcached": 0}),
    ("secret", "keystone-config-data", ["custom.conf", "my.cnf", "ssl.conf"],
     {"custom.conf": 0, "my.cnf": 0, "ssl.conf": 0}),
)


def prober_image():
    """The backend image reference of the add-on's deploy/deployment.yaml."""
    with open(DEPLOYMENT) as handle:
        match = _RE_PROBER_IMAGE.search(handle.read())
    if not match:
        sys.exit("no rhoso-prober image found in deploy/deployment.yaml; pass --image")
    if match.group(1).startswith("REGISTRY/"):
        sys.exit("deploy/deployment.yaml still holds the placeholder image; pass --image")
    return match.group(1)


# --- The catalogue: what may be mounted -------------------------------------
#
# (kind, name pattern, keys). A key is mounted only if the object has it.
# Chosen so that NO mounted file carries credentials by design:
#   ssl.conf     Apache TLS directives
#   my.cnf       database CLIENT TLS options
#   custom.conf  Keystone's operator override snippet (customServiceConfig)
# Deliberately NOT here: the services' main config files (database and
# message-bus passwords), anything of Barbican (its config holds the
# master key; Barbican is reported from its custom resource instead),
# private keys, and TLS key Secrets.
CATALOGUE = (
    ("secret", r".+-config-data$", ("ssl.conf", "my.cnf")),
    ("secret", r".+-httpd-config$", ("ssl.conf",)),
    ("secret", r"neutron-config$", ("my.cnf",)),
    ("secret", r"keystone-config-data$", ("custom.conf",)),
    ("secret", r"nova-migration-ssh-key$", ("ssh-publickey",)),
    ("secret", r"dataplane-ansible-ssh-private-key-secret$", ("ssh-publickey",)),
    ("configmap", r"openstack(-.+)?-config-data$", ("galera.cnf.in", "galera_tls.cnf.in", "zzz_galera_custom.cnf.in")),
    ("configmap", r"rabbitmq(-.+)?-server-conf$", ("advanced.config",)),
    ("configmap", r"rabbitmq(-.+)?-config-data$", ("inter_node_tls.config",)),
    ("configmap", r"memcached(-.+)?-config-data$", ("memcached",)),
    ("configmap", r"horizon-config-data$", ("ssl.conf",)),
)
EXCLUDE = (r"^barbican",)

CREDENTIAL_LINE = re.compile(
    r"(password|passwd|secret|token|kek|private[ _-]?key|://[^/\s:@]+:[^@\s]+@)", re.I
)


def oc_json(args):
    out = subprocess.run(["oc"] + args + ["-o", "json"], check=True, capture_output=True)
    return json.loads(out.stdout)


def select(namespace):
    """[(kind, name, [keys], {key: credential-looking line count})]"""
    chosen = {}
    for kind, resource in (("secret", "secrets"), ("configmap", "configmaps")):
        for item in oc_json(["-n", namespace, "get", resource])["items"]:
            name = item["metadata"]["name"]
            if any(re.search(p, name) for p in EXCLUDE):
                continue
            data = item.get("data") or {}
            for cat_kind, pattern, keys in CATALOGUE:
                if cat_kind != kind or not re.match(pattern, name):
                    continue
                for key in keys:
                    if key not in data:
                        continue
                    text = data[key]
                    if kind == "secret":
                        text = base64.b64decode(text).decode(errors="replace")
                    hits = sum(
                        1
                        for line in text.splitlines()
                        if line.strip()
                        and not line.strip().startswith(("#", ";", "%"))
                        and CREDENTIAL_LINE.search(line)
                    )
                    chosen.setdefault((kind, name), {})[key] = hits
    return [(k, n, sorted(v), v) for (k, n), v in sorted(chosen.items())]


def volume_name(kind, index):
    return f"{'s' if kind == 'secret' else 'c'}{index:02d}"


def render(namespace, selection, image, embed_script=False):
    mounts = []
    volumes = []
    for index, (kind, name, keys, _) in enumerate(selection):
        vol = volume_name(kind, index)
        mounts.append(
            f"            - name: {vol}\n"
            f"              mountPath: /inputs/{kind}/{name}\n"
            f"              readOnly: true"
        )
        items = "\n".join(f"              - key: {k}\n                path: {k}" for k in keys)
        if kind == "secret":
            volumes.append(
                f"        - name: {vol}\n          secret:\n            secretName: {name}\n"
                f"            optional: true\n            defaultMode: 0440\n            items:\n{items}"
            )
        else:
            volumes.append(
                f"        - name: {vol}\n          configMap:\n            name: {name}\n"
                f"            optional: true\n            items:\n{items}"
            )
    access = "\n".join(
        f"#   {kind:9s} {name}: {', '.join(keys)}" for kind, name, keys, _ in selection
    )
    script_path = "/opt/agent/rhoso_agent.py" if embed_script else "/opt/prober/rhoso_agent.py"
    script_configmap = ""
    if embed_script:
        with open(AGENT_SCRIPT) as handle:
            body = "\n".join("    " + line if line else "" for line in handle.read().split("\n"))
        script_configmap = f"""---
# The agent program itself (--embed-script): not an input, no secrets.
apiVersion: v1
kind: ConfigMap
metadata:
  name: {AGENT}-script
  namespace: {namespace}
  labels:
    app.kubernetes.io/part-of: crypto-dashboard
data:
  rhoso_agent.py: |
{body}
"""
        mounts.append(
            "            - name: agent-script\n"
            "              mountPath: /opt/agent\n"
            "              readOnly: true"
        )
        volumes.append(
            f"        - name: agent-script\n          configMap:\n            name: {AGENT}-script"
        )
    return f"""# GENERATED by addons/rhoso/scripts/agent-manifest.py for namespace "{namespace}".
# Regenerate instead of editing (a new OpenStack service needs a new run).
#
# The crypto-dashboard RHOSO add-on's service-crypto agent (not part of
# RHOSO): one unprivileged pod that reads the files listed below and
# answers a fixed-schema report to the add-on's backend.
#
# COMPLETE ACCESS LIST - the pod has no API token and no RBAC; these
# read-only mounts are everything it can see:
{access}
#   configmap {LIBRARIES_CONFIGMAP}: libraries.json (optional, admin-written)
#
# Network: ingress only from the add-on's backend pod, no egress at all.
apiVersion: v1
kind: ServiceAccount
metadata:
  name: {AGENT}
  namespace: {namespace}
  labels:
    app.kubernetes.io/part-of: crypto-dashboard
automountServiceAccountToken: false
{script_configmap}---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: {AGENT}
  namespace: {namespace}
  labels:
    app: {AGENT}
    app.kubernetes.io/part-of: crypto-dashboard
spec:
  replicas: 1
  selector:
    matchLabels:
      app: {AGENT}
  template:
    metadata:
      labels:
        app: {AGENT}
        app.kubernetes.io/part-of: crypto-dashboard
    spec:
      serviceAccountName: {AGENT}
      automountServiceAccountToken: false
      enableServiceLinks: false
      securityContext:
        runAsNonRoot: true
        seccompProfile:
          type: RuntimeDefault
      containers:
        - name: agent
          # The add-on's backend image, which ships the agent next to the
          # RHOSO prober; keep it on the same release as the add-on.
          image: {image}
          imagePullPolicy: IfNotPresent
          command: ["python3", "{script_path}"]
          ports:
            - name: https
              containerPort: {PORT}
              protocol: TCP
          readinessProbe:
            httpGet:
              path: /healthz
              port: {PORT}
              scheme: HTTPS
            periodSeconds: 30
          resources:
            requests:
              cpu: 5m
              memory: 32Mi
            limits:
              cpu: 100m
              memory: 96Mi
          securityContext:
            allowPrivilegeEscalation: false
            readOnlyRootFilesystem: true
            capabilities:
              drop: ["ALL"]
          volumeMounts:
            - name: serving-cert
              mountPath: /var/serving-cert
              readOnly: true
            - name: libraries
              mountPath: /inputs/configmap/{LIBRARIES_CONFIGMAP}
              readOnly: true
{chr(10).join(mounts)}
      volumes:
        - name: serving-cert
          secret:
            secretName: {AGENT}-serving-cert
            defaultMode: 0440
        - name: libraries
          configMap:
            name: {LIBRARIES_CONFIGMAP}
            optional: true
            items:
              - key: libraries.json
                path: libraries.json
{chr(10).join(volumes)}
---
apiVersion: v1
kind: Service
metadata:
  name: {AGENT}
  namespace: {namespace}
  labels:
    app: {AGENT}
    app.kubernetes.io/part-of: crypto-dashboard
  annotations:
    service.beta.openshift.io/serving-cert-secret-name: {AGENT}-serving-cert
spec:
  ports:
    - name: https
      port: {PORT}
      targetPort: {PORT}
      protocol: TCP
  selector:
    app: {AGENT}
---
# Selects ONLY the agent pod; no other workload in the namespace is affected.
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: {AGENT}
  namespace: {namespace}
  labels:
    app.kubernetes.io/part-of: crypto-dashboard
spec:
  podSelector:
    matchLabels:
      app: {AGENT}
  policyTypes: ["Ingress", "Egress"]
  ingress:
    - from:
        - namespaceSelector:
            matchLabels:
              kubernetes.io/metadata.name: {DASHBOARD_NAMESPACE}
          podSelector:
            matchLabels:
              app: {CALLER_APP}
      ports:
        - protocol: TCP
          port: {PORT}
  egress: []
"""


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("-n", "--namespace", default="openstack")
    parser.add_argument("--image", help="agent image (default: the backend image of addons/rhoso/deploy/deployment.yaml)")
    parser.add_argument("--embed-script", action="store_true", help="carry the agent script in a ConfigMap instead of the image")
    parser.add_argument("--example", action="store_true", help="render a built-in sample, without a cluster")
    args = parser.parse_args()

    selection = list(EXAMPLE_SELECTION) if args.example else select(args.namespace)
    if not selection:
        sys.exit(f"nothing to mount found in namespace {args.namespace}")
    print(render(args.namespace, selection, args.image or prober_image(), args.embed_script), end="")

    err = sys.stderr
    err.write(f"\nMounts for namespace {args.namespace} (credential-looking lines per key):\n")
    flagged = 0
    for kind, name, keys, hits in selection:
        for key in keys:
            mark = "" if hits[key] == 0 else "   <-- REVIEW"
            flagged += 1 if hits[key] else 0
            err.write(f"  {kind:9s} {name:48s} {key:28s} {hits[key]}{mark}\n")
    err.write(
        f"{sum(len(k) for _, _, k, _ in selection)} keys from {len(selection)} objects; "
        f"{flagged} key(s) flagged for review.\n"
    )


if __name__ == "__main__":
    main()
