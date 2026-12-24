#!/usr/bin/env python3
"""
RHOSO backend for the crypto-dashboard RHOSO add-on plugin.

A second, RHOSO-only TLS scan, kept out of the core prober so that a
cluster without OpenStack runs none of this code and grants none of its
rights. It runs as its own pod, under its own ServiceAccount.

It reuses the core prober (prober/prober.py, shipped next to this file in
the add-on's image) as a library for the handshake primitives, so both
scans grade endpoints the same way.

Endpoints (behind the add-on's nginx at /probe/):
  GET /healthz          liveness
  GET /rhoso            state; the first call starts a scan
  GET /rhoso/refresh    request a rescan (path-based: some console
                        releases drop query strings in the plugin proxy)

Self-test (no network, no cluster):  python3 rhoso_prober.py --selftest
"""

import hashlib
import http.server
import json
import os
import re
import socket
import ssl
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor

# The core prober is a single module. Looked for, in order: next to this
# file, in the directory named by CRYPTO_PROBER_DIR, in /opt/prober (where
# the prober images put it), and in the source tree under prober/.
_HERE = os.path.dirname(os.path.abspath(__file__))
for _candidate in (
    _HERE,
    os.environ.get("CRYPTO_PROBER_DIR", ""),
    "/opt/prober",
    os.path.join(_HERE, "..", "..", "..", "prober"),
):
    if _candidate and os.path.isfile(os.path.join(_candidate, "prober.py")):
        sys.path.insert(0, _candidate)
        break

from prober import (  # noqa: E402 — after the path setup above
    MIN_RESCAN_COOLDOWN_S,
    SA_DIR,
    ML_KEM_GROUP,
    SCAN_CONCURRENCY,
    STATE,
    _run_s_client,
    classify_scan_error,
    group_from_output,
    http_response_body,
    k8s_get,
    node_agent_client_context,
    openssl_has_ml_kem,
    parse_negotiated_group,
    probe_verdict,
    s_client_accepted,
    tcp_unreachable_reason,
    unreachable_error,
)

PORT = int(os.environ.get("RHOSO_PROBER_PORT", "8080"))

# ---------------------------------------------------------------------------
# RHOSO (Red Hat OpenStack Services on OpenShift)
# ---------------------------------------------------------------------------
#
# The generic scan above selects ports that LOOK like TLS (443, 8443, names
# containing "https"/"tls"). OpenStack services do not follow that
# convention: Keystone is 5000, AMQPS 5671, Galera 3306 behind STARTTLS,
# the OVN databases 6641/6642 ... so on a cluster hosting RHOSO almost none
# of the control plane is graded. This section is a second, RHOSO-only
# scan:
#
#   - present only when an OpenStackControlPlane exists (the page hides the
#     whole section otherwise; a cluster without the CRD answers 404 and
#     that is "not present", not an error)
#   - probes EVERY TCP port of EVERY Service in the control plane's
#     namespace, so plaintext ports are reported instead of skipped
#   - records what was negotiated (cipher, key-exchange group) and the
#     served leaf certificate (key, signature, issuer, expiry)
#   - reads the TLS-everywhere settings from the control plane and
#     dataplane CRs and the cert-manager Certificate objects
#
# Targets still come only from the Kubernetes API. No Secret is read.

RHOSO_CP_PATH = "/apis/core.openstack.org/v1beta1/openstackcontrolplanes"
RHOSO_NODESET_PATH = "/apis/dataplane.openstack.org/v1beta1/openstackdataplanenodesets"
RHOSO_AGENT_SERVICE = "crypto-dashboard-rhoso-agent"
RHOSO_AGENT_PORT = 8446
RHOSO_AGENT_TIMEOUT_S = 4
RHOSO_AGENT_MAX_BODY = 512 * 1024
MAX_RHOSO_TARGETS = 300
MAX_RHOSO_CERTIFICATES = 500
# Seconds the presence/config answer is reused between dashboard polls.
RHOSO_INVENTORY_CACHE_S = 60

# Service-name prefix -> component, first match wins (longest first where
# prefixes overlap). Galera's Services are literally named "openstack" /
# "openstack-<cell>", so that prefix is the fallback for the namespace.
RHOSO_COMPONENTS = (
    ("keystone", "Keystone"),
    ("nova", "Nova"),
    ("neutron", "Neutron"),
    ("cinder", "Cinder"),
    ("glance", "Glance"),
    ("placement", "Placement"),
    ("barbican", "Barbican"),
    ("horizon", "Horizon"),
    ("swift", "Swift"),
    ("heat", "Heat"),
    ("ironic", "Ironic"),
    ("octavia", "Octavia"),
    ("designate", "Designate"),
    ("manila", "Manila"),
    ("aodh", "Telemetry"),
    ("ceilometer", "Telemetry"),
    ("kube-state-metrics", "Telemetry"),
    ("metric-storage", "Telemetry"),
    ("prometheus", "Telemetry"),
    ("alertmanager", "Telemetry"),
    ("rabbitmq", "RabbitMQ"),
    ("ovsdbserver", "OVN"),
    ("ovn", "OVN"),
    ("memcached", "Memcached"),
    ("dnsmasq", "DNS"),
    ("openstack", "Galera"),
)

# Port -> (role, protocol label, openssl -starttls mode or None).
RHOSO_PORT_ROLES = {
    3306: ("database", "MySQL", "mysql"),
    4567: ("replication", "Galera replication", None),
    5671: ("messaging", "AMQPS", None),
    5672: ("messaging", "AMQP", None),
    15671: ("management", "RabbitMQ management", None),
    15691: ("metrics", "RabbitMQ metrics", None),
    4369: ("clustering", "Erlang port mapper", None),
    25672: ("clustering", "Erlang distribution", None),
    6641: ("database", "OVN northbound DB", None),
    6642: ("database", "OVN southbound DB", None),
    6643: ("replication", "OVN northbound raft", None),
    6644: ("replication", "OVN southbound raft", None),
    11211: ("cache", "memcached", None),
    11212: ("cache", "memcached TLS", None),
    1981: ("metrics", "metrics", None),
    3000: ("metrics", "Ceilometer exporter", None),
    53: ("dns", "DNS over TCP", None),
    443: ("dashboard", "HTTPS", None),
    6080: ("console", "noVNC proxy", None),
}

# Ports a component listens on that its Service does not declare, keyed by
# Service-name suffix. Galera's group replication runs pod-to-pod on 4567.
RHOSO_EXTRA_PORTS = (("-galera", 4567),)


def rhoso_component(service_name):
    """Component a Service belongs to, from its name (pure)."""
    name = (service_name or "").lower()
    for prefix, component in RHOSO_COMPONENTS:
        if name.startswith(prefix):
            return component
    return "Other"


def rhoso_port_role(port, port_name=""):
    """(role, protocol label, starttls mode) for a Service port (pure)."""
    if port in RHOSO_PORT_ROLES:
        return RHOSO_PORT_ROLES[port]
    name = (port_name or "").lower()
    if "metrics" in name or "telemetry" in name:
        return ("metrics", "metrics", None)
    return ("api", "HTTP API", None)


def rhoso_service_targets(services, namespace):
    """Probe targets for the Services of one RHOSO namespace (pure).

    Every TCP port is a target — the point of this scan is to observe the
    plaintext ports too, not to guess which ones speak TLS.
    """
    targets = []
    for svc in services or []:
        name = (svc.get("metadata") or {}).get("name", "")
        if not name:
            continue
        # The dashboard's own agent lives in this namespace; it is not an
        # OpenStack service and must not count toward OpenStack's posture.
        labels = (svc.get("metadata") or {}).get("labels") or {}
        if labels.get("app.kubernetes.io/part-of") == "crypto-dashboard":
            continue
        dns = f"{name}.{namespace}.svc"
        ports = []
        for p in (svc.get("spec") or {}).get("ports") or []:
            if (p.get("protocol") or "TCP") != "TCP":
                continue
            if isinstance(p.get("port"), int):
                ports.append((p["port"], p.get("name") or "", True))
        declared = {p[0] for p in ports}
        for suffix, extra in RHOSO_EXTRA_PORTS:
            if name.endswith(suffix) and extra not in declared:
                ports.append((extra, "", False))
        for port, port_name, in_service in sorted(set(ports)):
            role, protocol, starttls = rhoso_port_role(port, port_name)
            targets.append(
                {
                    "id": f"rhoso/{namespace}/{name}:{port}",
                    "namespace": namespace,
                    "name": name,
                    "host": dns,
                    "sni": dns,
                    "port": port,
                    "component": rhoso_component(name),
                    "role": role,
                    "protocol": protocol,
                    "starttls": starttls,
                    "declared": in_service,
                }
            )
    targets.sort(key=lambda t: (t["component"], t["id"]))
    return targets


_RE_CIPHER = re.compile(r"^New, (TLSv[0-9.]+), Cipher is (\S+)", re.M)
_RE_TEMP_KEY = re.compile(r"^(?:Peer|Server) Temp Key: (.+)$", re.M)
_RE_SIG_TYPE = re.compile(r"^Peer signature type: (\S+)", re.M)
_RE_PKEY = re.compile(r"^\s*a:PKEY: ([^;]+); sigalg: (\S+)", re.M)
_RE_VALIDITY = re.compile(r"^\s*v:NotBefore: [^;]+; NotAfter: (.+)$", re.M)
_RE_ISSUER = re.compile(r"^issuer=(.*)$", re.M)


def parse_handshake_details(output):
    """What a COMPLETED full-mode s_client handshake negotiated, and the
    leaf certificate the server presented (pure).

    s_client prints the chain leaf-first, so the first PKEY / validity
    line is the leaf's. Every field is None when absent; nothing here is
    evidence of success on its own — callers gate on s_client_accepted.
    """
    text = output or ""
    details = {
        "cipher": None,
        "keyExchange": None,
        "signatureType": None,
        "certKey": None,
        "certSignature": None,
        "certNotAfter": None,
        "certIssuer": None,
    }
    m = _RE_CIPHER.search(text)
    if m and m.group(2) != "(NONE)":
        details["cipher"] = m.group(2)
    group = parse_negotiated_group(text)
    m = _RE_TEMP_KEY.search(text)
    if group and group != "<NULL>":
        details["keyExchange"] = group
    elif m:
        details["keyExchange"] = m.group(1).split(",")[0].strip()
    m = _RE_SIG_TYPE.search(text)
    if m:
        details["signatureType"] = m.group(1)
    m = _RE_PKEY.search(text)
    if m:
        details["certKey"] = (
            m.group(1).replace("(bit)", "").replace(",", "").strip()
        )
        details["certSignature"] = m.group(2)
    m = _RE_VALIDITY.search(text)
    if m:
        try:
            details["certNotAfter"] = ssl.cert_time_to_seconds(m.group(1).strip())
        except ValueError:
            pass
    m = _RE_ISSUER.search(text)
    if m and m.group(1).strip():
        details["certIssuer"] = m.group(1).strip()[:200]
    return details


def rhoso_verdict(tls12_accepted, tls13_accepted, pq_group):
    """Verdict for a target whose TCP port ANSWERED (pure).

    Same vocabulary as the generic scan, except that an open port which
    completes no TLS handshake is 'not-tls' whatever the failure looked
    like: here every port is probed, so 'the port is open and does not
    speak TLS' is the finding, not a parsing edge case.
    """
    if not tls12_accepted and not tls13_accepted:
        return "not-tls"
    return probe_verdict(tls12_accepted, tls13_accepted, pq_group)


def rhoso_probe_target(target):
    """Probe one RHOSO target: versions, negotiated parameters, leaf cert."""
    result = {k: v for k, v in target.items() if k not in ("sni", "starttls")}
    result.update(
        {
            "verdict": "unreachable",
            "unreachableReason": None,
            "tls12Accepted": False,
            "tls13Accepted": False,
            "tls12Cipher": None,
            "tls13Cipher": None,
            "keyExchange": None,
            "negotiatedGroup": None,
            "certKey": None,
            "certSignature": None,
            "certNotAfter": None,
            "certIssuer": None,
            "error": None,
        }
    )
    host, port, sni = target["host"], target["port"], target["sni"]

    result["unreachableReason"] = tcp_unreachable_reason(host, port)
    if result["unreachableReason"]:
        result["error"] = unreachable_error(result["unreachableReason"])
        return result

    starttls = ["-starttls", target["starttls"]] if target.get("starttls") else []
    out12 = _run_s_client(host, port, sni, ["-tls1_2"] + starttls, brief=False)
    out13 = _run_s_client(host, port, sni, ["-tls1_3"] + starttls, brief=False)
    t12 = s_client_accepted(out12)
    t13 = s_client_accepted(out13)
    d12 = parse_handshake_details((out12 or b"").decode(errors="replace")) if t12 else {}
    d13 = parse_handshake_details((out13 or b"").decode(errors="replace")) if t13 else {}

    pq_group = None
    if t13 and openssl_has_ml_kem():
        outg = _run_s_client(
            host, port, sni, ["-groups", ML_KEM_GROUP] + starttls, brief=False
        )
        pq_group = group_from_output((outg or b"").decode(errors="replace"))

    best = d13 or d12
    result["verdict"] = rhoso_verdict(t12, t13, pq_group is not None)
    result["tls12Accepted"] = t12
    result["tls13Accepted"] = t13
    result["tls12Cipher"] = d12.get("cipher")
    result["tls13Cipher"] = d13.get("cipher")
    result["keyExchange"] = best.get("keyExchange")
    result["negotiatedGroup"] = pq_group
    for key in ("certKey", "certSignature", "certNotAfter", "certIssuer"):
        result[key] = best.get(key)
    return result


def _condition_true(obj, cond_type="Ready"):
    for cond in (obj.get("status") or {}).get("conditions") or []:
        if cond.get("type") == cond_type:
            return cond.get("status") == "True"
    return None


def rhoso_control_plane_summary(cp):
    """TLS-everywhere facts of one OpenStackControlPlane (pure)."""
    meta = cp.get("metadata") or {}
    spec = cp.get("spec") or {}
    status = cp.get("status") or {}
    tls = spec.get("tls") or {}
    ingress = tls.get("ingress") or {}
    pod_level = tls.get("podLevel") or {}
    services = sorted(
        key
        for key, value in spec.items()
        if isinstance(value, dict) and value.get("enabled") is True
    )
    cas = []
    for ca in ((status.get("tls") or {}).get("caList") or [])[:20]:
        if isinstance(ca, dict) and isinstance(ca.get("name"), str):
            cas.append({"name": ca["name"][:253], "expires": ca.get("expires")})
    return {
        "namespace": meta.get("namespace", ""),
        "name": meta.get("name", ""),
        "ready": _condition_true(cp),
        "version": status.get("deployedVersion"),
        # Both default to enabled in the operator when the block is absent
        # from the CR; only an explicit value is reported, None otherwise.
        "ingressTls": ingress.get("enabled"),
        "podLevelTls": pod_level.get("enabled"),
        "enabledServices": services,
        "certificateAuthorities": cas,
    }


def rhoso_nodeset_summary(nodeset):
    """Dataplane TLS facts of one OpenStackDataPlaneNodeSet (pure)."""
    meta = nodeset.get("metadata") or {}
    spec = nodeset.get("spec") or {}
    return {
        "namespace": meta.get("namespace", ""),
        "name": meta.get("name", ""),
        "ready": _condition_true(nodeset),
        "tlsEnabled": spec.get("tlsEnabled"),
        "nodeCount": len(spec.get("nodes") or {}),
    }


def rhoso_certificate_summary(cert):
    """One cert-manager Certificate, reduced to its crypto facts (pure)."""
    meta = cert.get("metadata") or {}
    spec = cert.get("spec") or {}
    status = cert.get("status") or {}
    key = spec.get("privateKey") or {}
    # cert-manager's documented defaults when privateKey is not set.
    algorithm = key.get("algorithm") or "RSA"
    size = key.get("size")
    if size is None:
        size = {"RSA": 2048, "ECDSA": 256}.get(algorithm)
    return {
        "namespace": meta.get("namespace", ""),
        "name": meta.get("name", ""),
        "issuer": (spec.get("issuerRef") or {}).get("name"),
        "isCA": bool(spec.get("isCA")),
        "keyAlgorithm": algorithm,
        "keySize": size,
        "keyDefaulted": "algorithm" not in key and "size" not in key,
        "duration": spec.get("duration"),
        "notAfter": status.get("notAfter"),
        "ready": _condition_true(cert),
    }


def _k8s_list(path):
    """(items, state) for a list call: state is 'ok', 'absent' (the API or
    resource does not exist — 404), 'denied' (401/403) or 'error'."""
    import urllib.error

    try:
        return k8s_get(path).get("items") or [], "ok"
    except urllib.error.HTTPError as exc:
        if exc.code == 404:
            return [], "absent"
        if exc.code in (401, 403):
            return [], "denied"
        sys.stderr.write(f"[rhoso-prober] {path}: HTTP {exc.code}\n")
        return [], "error"
    except Exception as exc:  # noqa: BLE001 — degrade, never 500 the dashboard
        sys.stderr.write(f"[rhoso-prober] {path}: {type(exc).__name__}: {exc}\n")
        return [], "error"


def rhoso_presence(control_planes, state):
    """Tri-state presence (pure): True / False, or None when the listing
    could not be answered — unknown must never read as 'not installed'."""
    if state == "ok":
        return len(control_planes) > 0
    if state == "absent":
        return False
    return None


def collect_rhoso_inventory():
    """Presence + configuration facts. Cheap (a few list calls); no probes."""
    cps, state = _k8s_list(RHOSO_CP_PATH)
    present = rhoso_presence(cps, state)
    inventory = {
        "present": present,
        "detection": state,
        "controlPlanes": [],
        "nodeSets": [],
        "certificates": [],
        "certificatesState": "absent",
        "barbican": [],
        "keystoneApi": [],
        "serviceCrypto": None,
        "serviceCryptoState": "absent",
        "inspectImages": {},
        "collected": time.time(),
    }
    if not present:
        return inventory
    inventory["controlPlanes"] = [rhoso_control_plane_summary(cp) for cp in cps]
    namespaces = sorted({cp["namespace"] for cp in inventory["controlPlanes"] if cp["namespace"]})

    nodesets, _ = _k8s_list(RHOSO_NODESET_PATH)
    inventory["nodeSets"] = [rhoso_nodeset_summary(n) for n in nodesets]

    certs = []
    cert_state = "ok"
    for ns in namespaces:
        items, st = _k8s_list(f"/apis/cert-manager.io/v1/namespaces/{ns}/certificates")
        if st != "ok":
            cert_state = st
        certs.extend(rhoso_certificate_summary(c) for c in items)
    certs.sort(key=lambda c: (c["namespace"], c["name"]))
    inventory["certificates"] = certs[:MAX_RHOSO_CERTIFICATES]
    inventory["certificatesState"] = cert_state

    wanted = {}
    for cp in cps:
        for image, components in inspectable_images(cp).items():
            wanted[image] = sorted(set(wanted.get(image, [])) | set(components))
    inventory["inspectImages"] = wanted
    current_images = [image for cp in cps for image in control_plane_images(cp)]
    for ns in namespaces:
        items, _ = _k8s_list(f"/apis/barbican.openstack.org/v1beta1/namespaces/{ns}/barbicans")
        inventory["barbican"].extend(rhoso_barbican_summary(b) for b in items)
        items, _ = _k8s_list(f"/apis/keystone.openstack.org/v1beta1/namespaces/{ns}/keystoneapis")
        inventory["keystoneApi"].extend(rhoso_keystone_summary(k) for k in items)
        # One agent per control plane namespace; the first that answers
        # is shown (a second control plane on one cluster is unusual).
        if inventory["serviceCrypto"] is None:
            report, state = fetch_rhoso_agent(ns)
            inventory["serviceCryptoState"] = state
            if report is not None:
                if report["libraries"] is not None:
                    report["libraries"]["staleImages"] = stale_library_images(
                        report["libraries"], current_images
                    )
                report["uncoveredServices"] = rhoso_agent_coverage(
                    inventory["controlPlanes"], report
                )
                inventory["serviceCrypto"] = report
    return inventory


# --- RHOSO service-level crypto: the in-namespace agent -----------------------
#
# How the services are CONFIGURED to use cryptography lives in Secrets and
# ConfigMaps of the OpenStack namespace. This prober is deliberately given
# no access there. An optional agent pod in that namespace (no API token,
# no egress, read-only mounts of selected keys) reads them and answers a
# fixed-schema report; the prober only relays it — after reducing it again
# to the known fields, types and vocabularies, so that nothing the agent
# sends reaches the browser unchecked. Barbican and Keystone key rotation
# are read from their custom resources (no Secret involved).

_AG_TLS_VERSIONS = ("SSLv3", "TLSv1", "TLSv1.1", "TLSv1.2", "TLSv1.3")
_AG_SSH_TYPES = (
    "ssh-ed25519", "ssh-rsa", "ssh-dss", "ecdsa-sha2-nistp256",
    "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521",
    "sk-ssh-ed25519@openssh.com", "sk-ecdsa-sha2-nistp256@openssh.com",
)
_AG_TOKEN_PROVIDERS = ("fernet", "jws")
_AG_PASSWORD_HASHES = ("bcrypt", "bcrypt_sha256", "scrypt", "pbkdf2_sha512", "sha512_crypt")
_AG_SSL_MODES = ("DISABLED", "PREFERRED", "REQUIRED", "VERIFY_CA", "VERIFY_IDENTITY")
_AG_SECRET_STORES = ("simple_crypto", "pkcs11", "vault", "kmip", "dogtag")
_RE_AG_CIPHERS = re.compile(r"^[A-Za-z0-9:+!@_=.\-]{1,400}$")
_RE_AG_NAME = re.compile(r"^[a-z0-9]([a-z0-9.\-]{0,251}[a-z0-9])?$")
_RE_AG_VERSION = re.compile(r"^[0-9][0-9A-Za-z.\-_+~]{0,63}$")
_RE_AG_IMAGE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._\-/:@]{0,400}$")


def _v_bool(value):
    return value if isinstance(value, bool) else None


def _v_match(value, pattern):
    return value if isinstance(value, str) and pattern.match(value) else None


def _v_member(value, vocabulary):
    return value if isinstance(value, str) and value in vocabulary else None


def _v_versions(value):
    if not isinstance(value, list) or len(value) > len(_AG_TLS_VERSIONS):
        return None
    if not all(isinstance(v, str) and v in _AG_TLS_VERSIONS for v in value):
        return None
    return value


def _v_list(value, limit=200):
    return [v for v in value[:limit] if isinstance(v, dict)] if isinstance(value, list) else []


def _v_choice(value, vocabulary):
    """{'value': <vocabulary member or None>, 'source': default|configured}"""
    if not isinstance(value, dict):
        return None
    return {
        "value": _v_member(value.get("value"), vocabulary),
        "source": _v_member(value.get("source"), ("default", "configured")),
    }


def _v_rabbit_tls(entry):
    return {
        "versions": _v_versions(entry.get("versions")),
        "verifyPeer": _v_bool(entry.get("verifyPeer")),
        "requireClientCert": _v_bool(entry.get("requireClientCert")),
        "ciphersPinned": _v_bool(entry.get("ciphersPinned")),
    }


def image_repository(image):
    """Image reference without its digest or tag (pure)."""
    image = image or ""
    if "@" in image:
        return image.split("@", 1)[0]
    head, sep, tail = image.rpartition(":")
    return head if sep and "/" not in tail else image


def validated_service_crypto(report):
    """Reduce an agent report to the known schema (pure).

    Every field is re-typed here; unknown fields are dropped and a value
    outside its vocabulary or pattern becomes None. Returns None when the
    answer is not a report at all.
    """
    if not isinstance(report, dict) or report.get("schema") != 1:
        return None
    collected = report.get("collected")
    out = {
        "collected": collected if isinstance(collected, (int, float)) else None,
        "inputCount": len(_v_list(report.get("inputs"), 1000)),
        "httpd": [],
        "databaseClients": [],
        "keystone": None,
        "galera": [],
        "rabbitmq": [],
        "memcached": [],
        "sshKeys": [],
        "libraries": None,
    }
    for e in _v_list(report.get("httpd")):
        service = _v_match(e.get("service"), _RE_AG_NAME)
        if service:
            out["httpd"].append({
                "service": service,
                "component": rhoso_component(service),
                "protocols": _v_versions(e.get("protocols")),
                "cipherSuite": _v_match(e.get("cipherSuite"), _RE_AG_CIPHERS),
                "honorCipherOrder": _v_bool(e.get("honorCipherOrder")),
                "groups": _v_match(e.get("groups"), _RE_AG_CIPHERS),
            })
    for e in _v_list(report.get("databaseClients")):
        service = _v_match(e.get("service"), _RE_AG_NAME)
        if service:
            out["databaseClients"].append({
                "service": service,
                "component": rhoso_component(service),
                "tls": _v_bool(e.get("tls")),
                "caSet": _v_bool(e.get("caSet")),
                "verifyServerCert": _v_bool(e.get("verifyServerCert")),
            })
    k = report.get("keystone")
    if isinstance(k, dict):
        expiration = k.get("tokenExpirationSeconds")
        out["keystone"] = {
            "tokenProvider": _v_choice(k.get("tokenProvider"), _AG_TOKEN_PROVIDERS),
            "credentialProvider": _v_choice(k.get("credentialProvider"), ("fernet",)),
            "passwordHash": _v_choice(k.get("passwordHash"), _AG_PASSWORD_HASHES),
            "tokenExpirationSeconds": (
                expiration if isinstance(expiration, int) and not isinstance(expiration, bool)
                and 0 < expiration < 10**8 else None
            ),
        }
    for e in _v_list(report.get("galera")):
        service = _v_match(e.get("service"), _RE_AG_NAME)
        if service:
            out["galera"].append({
                "service": service,
                "clientCipher": _v_match(e.get("clientCipher"), _RE_AG_CIPHERS),
                "sstSslMode": _v_member(e.get("sstSslMode"), _AG_SSL_MODES),
                "requireSecureTransport": _v_bool(e.get("requireSecureTransport")),
                "tlsVersions": _v_versions(e.get("tlsVersions")),
                "replicationTls": _v_bool(e.get("replicationTls")),
                "replicationCipher": _v_match(e.get("replicationCipher"), _RE_AG_CIPHERS),
                "replicationCipherSetAtRuntime": _v_bool(e.get("replicationCipherSetAtRuntime")),
            })
    for e in _v_list(report.get("rabbitmq")):
        service = _v_match(e.get("service"), _RE_AG_NAME)
        if service:
            entry = dict(_v_rabbit_tls(e), service=service,
                         interNodeTls=_v_bool(e.get("interNodeTls")), interNode=None)
            if isinstance(e.get("interNode"), dict):
                entry["interNode"] = _v_rabbit_tls(e["interNode"])
            out["rabbitmq"].append(entry)
    for e in _v_list(report.get("memcached")):
        service = _v_match(e.get("service"), _RE_AG_NAME)
        if service:
            out["memcached"].append({
                "service": service,
                "tlsEnabled": _v_bool(e.get("tlsEnabled")),
                "plaintextListener": _v_bool(e.get("plaintextListener")),
                "minVersionPinned": _v_bool(e.get("minVersionPinned")),
                "ciphersPinned": _v_bool(e.get("ciphersPinned")),
            })
    for e in _v_list(report.get("sshKeys"), 20):
        source = _v_match(e.get("source"), _RE_AG_NAME)
        if source:
            out["sshKeys"].append({"source": source, "type": _v_member(e.get("type"), _AG_SSH_TYPES)})
    libs = report.get("libraries")
    if isinstance(libs, dict):
        images = []
        for e in _v_list(libs.get("images")):
            image = _v_match(e.get("image"), _RE_AG_IMAGE)
            if not image:
                continue
            workloads = [
                w for w in (e.get("workloads") if isinstance(e.get("workloads"), list) else [])[:50]
                if _v_match(w, _RE_AG_NAME)
            ]
            images.append({
                "image": image,
                "workloads": workloads,
                "components": sorted({rhoso_component(w) for w in workloads}),
                "openssl": _v_match(e.get("openssl"), _RE_AG_VERSION),
                "pythonCryptography": _v_match(e.get("pythonCryptography"), _RE_AG_VERSION),
                "mlKemCapable": _v_bool(e.get("mlKemCapable")),
            })
        when = libs.get("collected")
        out["libraries"] = {
            "collected": when if isinstance(when, (int, float)) else None,
            "images": images,
            "staleImages": 0,
        }
    return out


def stale_library_images(libraries, current_images):
    """How many inventoried images were replaced since the inventory was
    taken (pure): same repository as an image the control plane now
    declares, different reference."""
    current = {i for i in current_images if isinstance(i, str)}
    repositories = {image_repository(i) for i in current}
    return sum(
        1
        for entry in (libraries or {}).get("images", [])
        if image_repository(entry["image"]) in repositories and entry["image"] not in current
    )


def control_plane_images(cp):
    """Every image reference a control plane's status declares (pure)."""
    images = []
    for value in ((cp.get("status") or {}).get("containerImages") or {}).values():
        if isinstance(value, str):
            images.append(value)
        elif isinstance(value, dict):
            images.extend(v for v in value.values() if isinstance(v, str))
    return images


# Control plane service key -> component, where the name-prefix rule does
# not apply.
_CP_SERVICE_COMPONENTS = {"galera": "Galera", "dns": "DNS", "telemetry": "Telemetry"}
# Components the agent is not expected to cover: OVN and DNS have no
# config file in its catalogue, and Barbican is deliberately excluded
# (reported from its custom resource).
_AGENT_NOT_EXPECTED = ("OVN", "DNS", "Barbican")


def rhoso_agent_coverage(control_planes, service_crypto):
    """Enabled control plane services the agent reports nothing about
    (pure) — the sign that a service was enabled after the agent's mount
    list was generated. The agent cannot widen its own mounts and nothing
    in the dashboard may do it for it, so this is detected, not fixed."""
    covered = set()
    for key in ("httpd", "databaseClients"):
        covered |= {e["component"] for e in service_crypto.get(key, [])}
    if service_crypto.get("galera"):
        covered.add("Galera")
    if service_crypto.get("rabbitmq"):
        covered.add("RabbitMQ")
    if service_crypto.get("memcached"):
        covered.add("Memcached")
    uncovered = []
    for cp in control_planes:
        for service in cp.get("enabledServices", []):
            component = _CP_SERVICE_COMPONENTS.get(service) or rhoso_component(service)
            if component in _AGENT_NOT_EXPECTED or component in covered:
                continue
            if _RE_AG_NAME.match(service) and service not in uncovered:
                uncovered.append(service)
    return sorted(uncovered)


def rhoso_agent_host(namespace):
    return f"{RHOSO_AGENT_SERVICE}.{namespace}.svc"


def fetch_rhoso_agent(namespace):
    """(validated report or None, state) — state is 'ok', 'absent' (the
    agent is optional: its Service name does not resolve), 'unreachable'
    or 'invalid'. The host is built from a namespace the Kubernetes API
    returned, never from a request."""
    host = rhoso_agent_host(namespace)
    try:
        socket.getaddrinfo(host, RHOSO_AGENT_PORT, type=socket.SOCK_STREAM)
    except OSError:
        return None, "absent"
    try:
        ctx = node_agent_client_context()  # TLS 1.3, service CA only
        with socket.create_connection((host, RHOSO_AGENT_PORT), timeout=RHOSO_AGENT_TIMEOUT_S) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as tls:
                tls.sendall(
                    f"GET /report HTTP/1.0\r\nHost: {host}\r\nAccept: application/json\r\n\r\n".encode()
                )
                raw = b""
                while len(raw) <= RHOSO_AGENT_MAX_BODY:
                    chunk = tls.recv(65536)
                    if not chunk:
                        break
                    raw += chunk
    except (OSError, ssl.SSLError) as exc:
        sys.stderr.write(f"[rhoso-prober] agent {host}: {type(exc).__name__}: {exc}\n")
        return None, "unreachable"
    try:
        report = validated_service_crypto(json.loads(http_response_body(raw) or b""))
    except ValueError:
        report = None
    return (report, "ok") if report is not None else (None, "invalid")


def rhoso_barbican_summary(barbican):
    """Secret-store facts of one Barbican custom resource (pure). Only
    store TYPES are read; the names of the Secrets holding keys are not
    relayed."""
    meta = barbican.get("metadata") or {}
    spec = barbican.get("spec") or {}
    enabled = spec.get("enabledSecretStores")
    stores = [s for s in enabled if s in _AG_SECRET_STORES] if isinstance(enabled, list) else []
    default = _v_member(spec.get("globalDefaultSecretStore"), _AG_SECRET_STORES)
    return {
        "namespace": meta.get("namespace", ""),
        "name": meta.get("name", ""),
        "ready": _condition_true(barbican),
        "defaultSecretStore": default,
        "enabledSecretStores": stores or ([default] if default else []),
        "hsmConfigured": isinstance(spec.get("pkcs11"), dict) and bool(spec.get("pkcs11")),
    }


def rhoso_keystone_summary(keystone):
    """Key-rotation facts of one KeystoneAPI custom resource (pure)."""
    meta = keystone.get("metadata") or {}
    spec = keystone.get("spec") or {}

    def number(value):
        return value if isinstance(value, int) and not isinstance(value, bool) and 0 < value < 10**6 else None

    return {
        "namespace": meta.get("namespace", ""),
        "name": meta.get("name", ""),
        "fernetRotationDays": number(spec.get("fernetRotationDays")),
        "fernetMaxActiveKeys": number(spec.get("fernetMaxActiveKeys")),
    }


# --- RHOSO image inspection (sandbox namespace) ------------------------------
#
# "Did not negotiate ML-KEM" is observed by handshake; WHY needs the
# OpenSSL version inside each service image. Exec into the service pods
# would answer it and is far too much power. Instead each image the
# control plane declares is run ONCE, on its own, in a dedicated empty
# namespace (no Secrets, no token, no network, restricted pods, a quota)
# with a fixed command, and the two lines it prints are recorded by image
# reference. Images are pinned by digest, so a result never goes stale:
# after a RHOSO update only the new digests are inspected.
#
# This is detection level 3. The backend's extra rights are a Role in that
# namespace only (deploy/sandbox.yaml). Without the namespace this whole
# part is off; the add-on cannot create it for itself.

INSPECT_NAMESPACE = os.environ.get("INSPECT_NAMESPACE", "crypto-dashboard-rhoso-inspect")
INSPECT_CONFIGMAP = "image-libraries"
INSPECT_CONCURRENCY = 2
INSPECT_TIMEOUT_S = 300  # includes pulling an image the node does not hold
INSPECT_POLL_S = 2
MAX_INSPECT_IMAGES = 80
INSPECT_COMMAND = (
    "openssl version 2>/dev/null | head -1; echo ---; "
    "python3 -c 'import cryptography; print(cryptography.__version__)' 2>/dev/null | head -1"
)
_RE_OPENSSL_LINE = re.compile(r"^OpenSSL\s+([0-9][0-9A-Za-z.\-]{0,31})")

# Image keys of the control plane status that never run on this cluster
# (they are deployed to the dataplane nodes) — not worth a pull here.
_DATAPLANE_IMAGE_KEYS = ("novacompute", "ceilometercompute", "ceilometeripmi")
# The admin client pod is not a service (and its name would otherwise
# match Galera's "openstack" prefix).
_NON_SERVICE_IMAGE_KEYS = ("openstackclient",)
# Image key prefix -> component, where the name-prefix rule does not apply.
_IMAGE_KEY_COMPONENTS = (
    ("mariadb", "Galera"),
    ("inframemcached", "Memcached"),
    ("infradnsmasq", "DNS"),
    ("ksm", "Telemetry"),
    ("openstacknetworkexporter", "OVN"),
)


def openssl_ml_kem_capable(version):
    """Can this OpenSSL negotiate ML-KEM hybrid groups? (pure) — they
    arrived in 3.5. None when the version is unknown."""
    match = re.match(r"^(\d+)\.(\d+)", version or "")
    if not match:
        return None
    return (int(match.group(1)), int(match.group(2))) >= (3, 5)


def _sub_service_enabled(spec, key):
    """Is the sub-service an image key belongs to switched on? (pure)
    Only the cases where the control plane declares an image for something
    that is commonly off; anything else counts as enabled."""
    telemetry = ((spec.get("telemetry") or {}).get("template")) or {}

    def flag(name):
        value = telemetry.get(name)
        return bool(value.get("enabled")) if isinstance(value, dict) else bool(value)

    if key.startswith("aodh"):
        return flag("autoscaling")
    if key.startswith("cloudkitty"):
        return flag("cloudkitty")
    if key.startswith("ceilometer") or key.startswith("ksm"):
        return flag("ceilometer")
    if key.startswith("cinderbackup"):
        backup = (((spec.get("cinder") or {}).get("template")) or {}).get("cinderBackup") or {}
        return backup.get("replicas", 1) != 0
    return True


def inspectable_images(cp):
    """{image: sorted components} for the images of ENABLED services that
    run on this cluster (pure). Keyed by the control plane's own image
    list, so no pod or Secret has to be looked at to know what to
    inspect."""
    spec = cp.get("spec") or {}
    enabled = set()
    for key, value in spec.items():
        if isinstance(value, dict) and value.get("enabled") is True:
            enabled.add(_CP_SERVICE_COMPONENTS.get(key) or rhoso_component(key))
    images = {}
    for raw_key, value in ((cp.get("status") or {}).get("containerImages") or {}).items():
        key = re.sub(r"images?$", "", raw_key.lower())
        if key.startswith(_DATAPLANE_IMAGE_KEYS + _NON_SERVICE_IMAGE_KEYS) or not _sub_service_enabled(spec, key):
            continue
        component = next((c for prefix, c in _IMAGE_KEY_COMPONENTS if key.startswith(prefix)), None)
        component = component or rhoso_component(key)
        if component == "Other" or component not in enabled:
            continue
        refs = [value] if isinstance(value, str) else list((value or {}).values()) if isinstance(value, dict) else []
        for ref in refs:
            if isinstance(ref, str) and _RE_AG_IMAGE.match(ref):
                images.setdefault(ref, set()).add(component)
    return {image: sorted(components) for image, components in sorted(images.items())[:MAX_INSPECT_IMAGES]}


def inspect_pod_name(image):
    """Deterministic pod name for an image reference (pure)."""
    return "inspect-" + hashlib.sha256(image.encode()).hexdigest()[:24]


def inspect_pod_manifest(image):
    """The throwaway pod (pure): one container, fixed command, no token,
    no service links, read-only root, no privileges, small limits."""
    return {
        "apiVersion": "v1",
        "kind": "Pod",
        "metadata": {
            "name": inspect_pod_name(image),
            "namespace": INSPECT_NAMESPACE,
            "labels": {"app": "crypto-dashboard-rhoso-inspect", "app.kubernetes.io/part-of": "crypto-dashboard"},
        },
        "spec": {
            "restartPolicy": "Never",
            "automountServiceAccountToken": False,
            "enableServiceLinks": False,
            "activeDeadlineSeconds": INSPECT_TIMEOUT_S,
            "terminationGracePeriodSeconds": 1,
            "securityContext": {"runAsNonRoot": True, "seccompProfile": {"type": "RuntimeDefault"}},
            "containers": [
                {
                    "name": "inspect",
                    "image": image,
                    "imagePullPolicy": "IfNotPresent",
                    "command": ["/bin/sh", "-c", INSPECT_COMMAND],
                    "resources": {
                        "requests": {"cpu": "10m", "memory": "32Mi"},
                        "limits": {"cpu": "200m", "memory": "192Mi"},
                    },
                    "securityContext": {
                        "allowPrivilegeEscalation": False,
                        "readOnlyRootFilesystem": True,
                        "capabilities": {"drop": ["ALL"]},
                    },
                }
            ],
        },
    }


def parse_inspect_output(text):
    """Library versions from an inspection pod's log (pure). Only version
    strings that match strict patterns are kept."""
    first, _, second = (text or "").partition("---")
    match = _RE_OPENSSL_LINE.match(first.strip())
    lines = second.strip().splitlines()
    crypto = lines[0].strip() if lines else ""
    return {
        "openssl": match.group(1) if match else None,
        "pythonCryptography": crypto if _RE_AG_VERSION.match(crypto) else None,
    }


def validated_inspect_cache(text):
    """{image: {openssl, pythonCryptography}} from the cache ConfigMap,
    re-validated (pure): it is cluster state someone else could edit."""
    try:
        data = json.loads(text or "{}")
    except ValueError:
        return {}
    if not isinstance(data, dict):
        return {}
    cache = {}
    for image, entry in list(data.items())[:MAX_INSPECT_IMAGES * 2]:
        if not (isinstance(image, str) and _RE_AG_IMAGE.match(image) and isinstance(entry, dict)):
            continue
        when = entry.get("inspected")
        cache[image] = {
            "openssl": _v_match(entry.get("openssl"), _RE_AG_VERSION),
            "pythonCryptography": _v_match(entry.get("pythonCryptography"), _RE_AG_VERSION),
            "inspected": when if isinstance(when, (int, float)) else None,
        }
    return cache


class InspectState:
    def __init__(self):
        self.lock = threading.Lock()
        self.available = None  # None = not checked yet
        self.running = False
        self.cache = {}
        self.failed = {}  # image -> short reason, for this prober's lifetime
        self.pending = 0


INSPECT = InspectState()
_INSPECT_BASE = f"/api/v1/namespaces/{INSPECT_NAMESPACE}"


def load_inspect_cache():
    """Read the cache ConfigMap; also the availability test for the whole
    feature (no namespace or no Role -> off)."""
    try:
        cm = k8s_get(f"{_INSPECT_BASE}/configmaps/{INSPECT_CONFIGMAP}")
    except Exception as exc:  # noqa: BLE001 — sandbox is optional
        with INSPECT.lock:
            first = INSPECT.available is None
            INSPECT.available = False
        if first:
            sys.stderr.write(f"[rhoso-prober] image inspection off: {type(exc).__name__}\n")
        return None
    cache = validated_inspect_cache((cm.get("data") or {}).get("libraries.json"))
    with INSPECT.lock:
        INSPECT.available = True
        INSPECT.cache = cache
    return cm


def save_inspect_cache(wanted):
    """Write the cache back, keeping only images still declared."""
    cm = k8s_get(f"{_INSPECT_BASE}/configmaps/{INSPECT_CONFIGMAP}")
    with INSPECT.lock:
        INSPECT.cache = {i: v for i, v in INSPECT.cache.items() if i in wanted}
        payload = json.dumps(INSPECT.cache, indent=1, sort_keys=True)
    cm["data"] = {"libraries.json": payload}
    k8s_call("PUT", f"{_INSPECT_BASE}/configmaps/{INSPECT_CONFIGMAP}", body=cm)


def _delete_inspect_pod(name):
    try:
        k8s_call("DELETE", f"{_INSPECT_BASE}/pods/{name}?gracePeriodSeconds=0")
    except Exception:  # noqa: BLE001 — already gone is fine
        pass


def inspect_image(image):
    """Run one image in the sandbox; (result dict or None, failure reason)."""
    import urllib.error

    name = inspect_pod_name(image)
    pod_path = f"{_INSPECT_BASE}/pods/{name}"
    try:
        try:
            k8s_call("POST", f"{_INSPECT_BASE}/pods", body=inspect_pod_manifest(image))
        except urllib.error.HTTPError as exc:
            if exc.code != 409:
                return None, f"pod rejected (HTTP {exc.code})"
            # A leftover from an interrupted run: remove it and retry once.
            _delete_inspect_pod(name)
            time.sleep(3)
            k8s_call("POST", f"{_INSPECT_BASE}/pods", body=inspect_pod_manifest(image))
        deadline = time.time() + INSPECT_TIMEOUT_S
        while time.time() < deadline:
            time.sleep(INSPECT_POLL_S)
            phase = (k8s_get(pod_path).get("status") or {}).get("phase")
            if phase == "Succeeded":
                log = k8s_call("GET", f"{pod_path}/log?limitBytes=4096", raw=True)
                result = parse_inspect_output(log)
                result["inspected"] = int(time.time())
                return result, None
            if phase == "Failed":
                return None, "inspection pod failed"
        return None, "timed out (image pull?)"
    except Exception as exc:  # noqa: BLE001 — one image must not stop the rest
        sys.stderr.write(f"[rhoso-prober] inspect {name}: {type(exc).__name__}: {exc}\n")
        return None, f"error ({type(exc).__name__})"
    finally:
        _delete_inspect_pod(name)


def run_image_inspection(wanted):
    """Inspect every wanted image that has no cached result. Background
    thread; single-flight."""
    with INSPECT.lock:
        if INSPECT.running:
            return
        INSPECT.running = True
    try:
        if load_inspect_cache() is None:
            return
        with INSPECT.lock:
            todo = [i for i in wanted if i not in INSPECT.cache]
            INSPECT.pending = len(todo)
            stale = [i for i in INSPECT.cache if i not in wanted]

        def one(image):
            result, reason = inspect_image(image)
            with INSPECT.lock:
                if result is not None:
                    INSPECT.cache[image] = result
                    INSPECT.failed.pop(image, None)
                else:
                    INSPECT.failed[image] = reason
                INSPECT.pending -= 1

        if todo:
            with ThreadPoolExecutor(max_workers=INSPECT_CONCURRENCY) as pool:
                list(pool.map(one, todo))
        if todo or stale:
            save_inspect_cache(wanted)
    except Exception as exc:  # noqa: BLE001
        sys.stderr.write(f"[rhoso-prober] image inspection failed: {type(exc).__name__}: {exc}\n")
    finally:
        with INSPECT.lock:
            INSPECT.running = False
            INSPECT.pending = 0


def rhoso_libraries(wanted, agent_libraries):
    """The library inventory for the page: inspected in the sandbox when
    that is available, else the admin-collected one the agent relays."""
    with INSPECT.lock:
        available = INSPECT.available
        cache = dict(INSPECT.cache)
        running = INSPECT.running
        pending = INSPECT.pending
        failed = sum(1 for i in INSPECT.failed if i in wanted and i not in INSPECT.cache)
    if not available:
        if agent_libraries is None:
            return None
        return dict(agent_libraries, source="admin", state="complete", pending=0, failed=0)
    images = []
    for image, components in wanted.items():
        entry = cache.get(image)
        if entry is None:
            continue
        images.append({
            "image": image,
            "workloads": [],
            "components": components,
            "openssl": entry["openssl"],
            "pythonCryptography": entry["pythonCryptography"],
            "mlKemCapable": openssl_ml_kem_capable(entry["openssl"]),
        })
    stamps = [cache[i["image"]]["inspected"] for i in images if cache[i["image"]]["inspected"]]
    return {
        "source": "inspected",
        "state": "inspecting" if running else "complete",
        "collected": max(stamps) if stamps else None,
        "images": images,
        "staleImages": 0,
        "pending": pending if running else max(0, len(wanted) - len(images) - failed),
        "failed": failed,
    }


def k8s_call(method, path, body=None, raw=False, timeout=10):
    """A non-GET (or raw-text) cluster API call with the pod's
    ServiceAccount. Used only by the image inspector, and only against
    its sandbox namespace — paths are built from constants there."""
    import urllib.request

    host = os.environ.get("KUBERNETES_SERVICE_HOST", "kubernetes.default.svc")
    port = os.environ.get("KUBERNETES_SERVICE_PORT", "443")
    token = open(os.path.join(SA_DIR, "token")).read().strip()
    ctx = ssl.create_default_context(cafile=os.path.join(SA_DIR, "ca.crt"))
    headers = {"Authorization": f"Bearer {token}"}
    data = None
    if body is not None:
        data = json.dumps(body).encode()
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(
        f"https://{host}:{port}{path}", data=data, method=method, headers=headers
    )
    with urllib.request.urlopen(req, context=ctx, timeout=timeout) as resp:
        text = resp.read().decode(errors="replace")
    return text if raw else json.loads(text or "{}")


class RhosoState:
    def __init__(self):
        self.lock = threading.Lock()
        self.inventory = None
        self.inventory_at = 0.0
        self.running = False
        self.rerun_requested = False
        self.target_count = 0
        self.results = []
        self.error = None
        self.started = None
        self.finished = None


RHOSO = RhosoState()


def rhoso_inventory(force=False):
    """Cached inventory; refreshed at most every RHOSO_INVENTORY_CACHE_S."""
    with RHOSO.lock:
        fresh = (
            RHOSO.inventory is not None
            and time.time() - RHOSO.inventory_at < RHOSO_INVENTORY_CACHE_S
        )
        if fresh and not force:
            return RHOSO.inventory
    inventory = collect_rhoso_inventory()
    with RHOSO.lock:
        RHOSO.inventory = inventory
        RHOSO.inventory_at = time.time()
    return inventory


def build_rhoso_targets(inventory):
    targets = []
    for ns in sorted({cp["namespace"] for cp in inventory["controlPlanes"] if cp["namespace"]}):
        services = k8s_get(f"/api/v1/namespaces/{ns}/services").get("items") or []
        targets.extend(rhoso_service_targets(services, ns))
    return targets[:MAX_RHOSO_TARGETS]


def run_rhoso_scan():
    with RHOSO.lock:
        if RHOSO.running:
            return
        RHOSO.running = True
        RHOSO.error = None
        RHOSO.started = time.time()
        RHOSO.finished = None
    try:
        inventory = rhoso_inventory(force=True)
        if inventory["present"] and inventory["inspectImages"]:
            # Alongside the port scan: inspect service images not seen yet.
            threading.Thread(
                target=run_image_inspection, args=(inventory["inspectImages"],), daemon=True
            ).start()
        targets = build_rhoso_targets(inventory) if inventory["present"] else []
        with RHOSO.lock:
            RHOSO.target_count = len(targets)
        with ThreadPoolExecutor(max_workers=SCAN_CONCURRENCY) as pool:
            results = list(pool.map(rhoso_probe_target, targets))
        with RHOSO.lock:
            RHOSO.results = results
            RHOSO.finished = time.time()
    except Exception as exc:  # noqa: BLE001 — report any scan failure to clients
        sys.stderr.write(f"[rhoso-prober] scan failed: {type(exc).__name__}: {exc}\n")
        with RHOSO.lock:
            RHOSO.error = classify_scan_error(exc)
            RHOSO.finished = time.time()
    finally:
        rerun = False
        with RHOSO.lock:
            RHOSO.running = False
            if RHOSO.rerun_requested:
                RHOSO.rerun_requested = False
                rerun = True
        if rerun:
            threading.Thread(target=run_rhoso_scan, daemon=True).start()


def rhoso_should_start(refresh, never_scanned, running, finished_age):
    """(start, chain) decision for a /rhoso request (pure) — the same
    rules as /results: self-start once, honour refresh outside the
    cooldown, chain one rescan behind a running scan."""
    if refresh:
        if running:
            return False, True
        if never_scanned or (finished_age is not None and finished_age >= MIN_RESCAN_COOLDOWN_S):
            return True, False
        return False, False
    return never_scanned, False


def rhoso_payload(refresh=False):
    inventory = rhoso_inventory()
    if not inventory["present"]:
        # Nothing to scan and nothing to show: the page hides the section.
        return {
            "present": inventory["present"],
            "detection": inventory["detection"],
        }
    with RHOSO.lock:
        never_scanned = RHOSO.finished is None and not RHOSO.running
        age = None if RHOSO.finished is None else time.time() - RHOSO.finished
        start, chain = rhoso_should_start(refresh, never_scanned, RHOSO.running, age)
        if chain:
            RHOSO.rerun_requested = True
    if start:
        threading.Thread(target=run_rhoso_scan, daemon=True).start()
        time.sleep(0.2)  # let the scan flip the status flag
    with RHOSO.lock:
        scan = {
            "status": "running" if RHOSO.running else ("complete" if RHOSO.finished else "idle"),
            "started": RHOSO.started,
            "finished": RHOSO.finished,
            "error": RHOSO.error,
            "targetCount": RHOSO.target_count,
            "pendingRerun": RHOSO.rerun_requested,
            "openssl": STATE.openssl,
            "results": RHOSO.results,
        }
    return {
        "present": True,
        "detection": inventory["detection"],
        "controlPlanes": inventory["controlPlanes"],
        "nodeSets": inventory["nodeSets"],
        "certificates": inventory["certificates"],
        "certificatesState": inventory["certificatesState"],
        "barbican": inventory["barbican"],
        "keystoneApi": inventory["keystoneApi"],
        "serviceCrypto": inventory["serviceCrypto"],
        "serviceCryptoState": inventory["serviceCryptoState"],
        "libraries": rhoso_libraries(
            inventory["inspectImages"], (inventory["serviceCrypto"] or {}).get("libraries")
        ),
        "scan": scan,
    }

# ---------------------------------------------------------------------------
# HTTP server
# ---------------------------------------------------------------------------

class Handler(http.server.BaseHTTPRequestHandler):
    def _json(self, code, payload):
        body = json.dumps(payload).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):  # noqa: N802 — stdlib naming
        path = self.path.split("?")[0]
        if path == "/healthz":
            self._json(200, {"ok": True})
        elif path in ("/rhoso", "/rhoso/refresh"):
            self._json(200, rhoso_payload(refresh=path.endswith("/refresh")))
        else:
            self._json(404, {"error": "not found"})

    def log_message(self, fmt, *args):  # keep logs compact
        sys.stderr.write("[rhoso-prober] " + (fmt % args) + "\n")


def serve():
    # Loopback only: reachable solely from the add-on's own nginx, which
    # fronts it behind the console's authenticated plugin proxy.
    server = http.server.ThreadingHTTPServer(("127.0.0.1", PORT), Handler)
    server.serve_forever()


# ---------------------------------------------------------------------------
# Self-test (pure logic only; no network, no cluster)
# ---------------------------------------------------------------------------

def selftest():
    failures = 0

    def check(label, actual, expected):
        nonlocal failures
        ok = actual == expected
        if not ok:
            failures += 1
        print(f"  {'PASS' if ok else 'FAIL'}  {label}" + ("" if ok else f": {actual!r} != {expected!r}"))

    print("=== RHOSO: component, role and target selection ===")
    check("keystone service -> Keystone", rhoso_component("keystone-internal"), "Keystone")
    check("galera service named 'openstack' -> Galera", rhoso_component("openstack-cell1"), "Galera")
    check("ovsdbserver -> OVN", rhoso_component("ovsdbserver-nb-0"), "OVN")
    check("unknown service -> Other", rhoso_component("something-else"), "Other")
    check("3306 is MySQL behind STARTTLS", rhoso_port_role(3306), ("database", "MySQL", "mysql"))
    check("unlisted port defaults to an API", rhoso_port_role(8774, "nova-internal"),
          ("api", "HTTP API", None))
    check("port named metrics -> metrics", rhoso_port_role(8080, "http-metrics")[0], "metrics")
    svc_targets = rhoso_service_targets(
        [
            {"metadata": {"name": "keystone-internal"},
             "spec": {"ports": [{"name": "keystone-internal", "port": 5000}]}},
            {"metadata": {"name": "dnsmasq-dns"},
             "spec": {"ports": [{"port": 53, "protocol": "UDP"}, {"port": 53, "protocol": "TCP"}]}},
            {"metadata": {"name": "openstack-galera"},
             "spec": {"ports": [{"name": "mysql", "port": 3306}]}},
            {"metadata": {"name": "crypto-dashboard-rhoso-agent",
                          "labels": {"app.kubernetes.io/part-of": "crypto-dashboard"}},
             "spec": {"ports": [{"name": "https", "port": 8446}]}},
        ],
        "openstack",
    )
    check("every TCP port is a target, UDP skipped, galera gains 4567",
          [(t["name"], t["port"]) for t in svc_targets],
          [("dnsmasq-dns", 53), ("openstack-galera", 3306), ("openstack-galera", 4567),
           ("keystone-internal", 5000)])
    check("the dashboard's own agent Service is not an OpenStack target",
          any(t["name"].startswith("crypto-dashboard") for t in svc_targets), False)
    check("undeclared extra port is marked",
          [t["declared"] for t in svc_targets if t["port"] == 4567], [False])
    check("target host is the in-cluster DNS name",
          svc_targets[-1]["host"], "keystone-internal.openstack.svc")
    check("mysql target carries the starttls mode",
          [t["starttls"] for t in svc_targets if t["port"] == 3306], ["mysql"])

    print("=== RHOSO: handshake detail parsing ===")
    full12 = (
        "Certificate chain\n"
        " 0 s:\n   i:CN=rootca-internal\n"
        "   a:PKEY: RSA, 2048 (bit); sigalg: sha384WithRSAEncryption\n"
        "   v:NotBefore: Nov 27 15:40:03 2025 GMT; NotAfter: Nov 26 15:40:03 2030 GMT\n"
        " 1 s:CN=rootca-internal\n   i:CN=rootca-internal\n"
        "   a:PKEY: RSA, 3072 (bit); sigalg: sha256WithRSAEncryption\n"
        "   v:NotBefore: Nov 27 15:38:34 2025 GMT; NotAfter: Nov 25 15:38:34 2035 GMT\n"
        "subject=\nissuer=CN=rootca-internal\n"
        "Peer signature type: rsa_pss_rsae_sha256\n"
        "Peer Temp Key: X25519, 253 bits\n"
        "New, TLSv1.2, Cipher is ECDHE-RSA-AES256-GCM-SHA384\n"
    )
    d = parse_handshake_details(full12)
    check("cipher", d["cipher"], "ECDHE-RSA-AES256-GCM-SHA384")
    check("key exchange from temp key", d["keyExchange"], "X25519")
    check("leaf key, not the CA's", d["certKey"], "RSA 2048")
    check("leaf signature", d["certSignature"], "sha384WithRSAEncryption")
    check("leaf expiry as epoch", d["certNotAfter"],
          ssl.cert_time_to_seconds("Nov 26 15:40:03 2030 GMT"))
    check("issuer", d["certIssuer"], "CN=rootca-internal")
    check("negotiated group line wins over temp key",
          parse_handshake_details(
              "Negotiated TLS1.3 group: X25519MLKEM768\nPeer Temp Key: X25519, 253 bits\n"
          )["keyExchange"], "X25519MLKEM768")
    check("failed handshake -> no cipher",
          parse_handshake_details("New, (NONE), Cipher is (NONE)\n")["cipher"], None)
    check("empty output -> all None",
          set(parse_handshake_details(None).values()), {None})

    print("=== RHOSO: verdicts, presence, config summaries ===")
    check("open port, no handshake -> not-tls", rhoso_verdict(False, False, None), "not-tls")
    check("both versions -> legacy-tls12", rhoso_verdict(True, True, True), "legacy-tls12")
    check("1.3 + ML-KEM only -> pq-ready", rhoso_verdict(False, True, True), "pq-ready")
    check("control plane listed -> present", rhoso_presence([{}], "ok"), True)
    check("CRD installed, no control plane -> not present", rhoso_presence([], "ok"), False)
    check("CRD missing (404) -> not present", rhoso_presence([], "absent"), False)
    check("RBAC denied -> unknown, never 'not present'", rhoso_presence([], "denied"), None)
    cp = rhoso_control_plane_summary({
        "metadata": {"namespace": "openstack", "name": "cp"},
        "spec": {"tls": {"ingress": {"enabled": True}, "podLevel": {"enabled": False}},
                 "keystone": {"enabled": True}, "heat": {"enabled": False}, "secret": "x"},
        "status": {"deployedVersion": "18.0.1",
                   "conditions": [{"type": "Ready", "status": "True"}],
                   "tls": {"caList": [{"name": "rootca-internal", "expires": "2035-01-01T00:00:00Z"}]}},
    })
    check("control plane TLS flags", (cp["ingressTls"], cp["podLevelTls"]), (True, False))
    check("only enabled services listed", cp["enabledServices"], ["keystone"])
    check("control plane ready + CA list", (cp["ready"], cp["certificateAuthorities"][0]["name"]),
          (True, "rootca-internal"))
    check("absent tls block -> None, not False",
          rhoso_control_plane_summary({})["podLevelTls"], None)
    check("nodeset summary",
          rhoso_nodeset_summary({"metadata": {"name": "edpm"},
                                 "spec": {"tlsEnabled": True, "nodes": {"a": {}, "b": {}}}}),
          {"namespace": "", "name": "edpm", "ready": None, "tlsEnabled": True, "nodeCount": 2})
    cert = rhoso_certificate_summary({"metadata": {"name": "c"},
                                      "spec": {"issuerRef": {"name": "rootca-internal"}},
                                      "status": {"notAfter": "2030-11-26T15:40:03Z"}})
    check("certificate without privateKey -> cert-manager default RSA 2048, flagged",
          (cert["keyAlgorithm"], cert["keySize"], cert["keyDefaulted"]), ("RSA", 2048, True))
    check("explicit key is kept",
          rhoso_certificate_summary({"spec": {"privateKey": {"algorithm": "ECDSA", "size": 384}}})["keySize"],
          384)

    print("=== RHOSO: scan start rules ===")
    check("first plain GET self-starts", rhoso_should_start(False, True, False, None), (True, False))
    check("plain GET after a scan does not rescan", rhoso_should_start(False, False, False, 999), (False, False))
    check("refresh after cooldown starts", rhoso_should_start(True, False, False, 60), (True, False))
    check("refresh inside cooldown ignored", rhoso_should_start(True, False, False, 5), (False, False))
    check("refresh while running chains", rhoso_should_start(True, False, True, None), (False, True))

    print("=== RHOSO: service-crypto agent relay ===")
    agent_report = {
        "schema": 1, "collected": 5.0, "inputs": [{}, {}],
        "httpd": [
            {"service": "keystone", "protocols": ["TLSv1.2", "TLSv1.3"],
             "cipherSuite": "ECDHE+AESGCM:!aNULL", "honorCipherOrder": True, "groups": None,
             "source": "keystone-config-data", "injected": "x"},
            {"service": "Bad Service", "protocols": ["TLSv1.3"]},
            {"service": "nova-api", "protocols": ["TLSv9"], "cipherSuite": "has spaces and://url"},
        ],
        "databaseClients": [{"service": "nova-api", "tls": True, "caSet": True, "verifyServerCert": None}],
        "keystone": {"tokenProvider": {"value": "fernet", "source": "default"},
                     "passwordHash": {"value": "hunter2", "source": "configured"},
                     "credentialProvider": {"value": "fernet", "source": "default"},
                     "tokenExpirationSeconds": 3600},
        "galera": [{"service": "openstack", "replicationTls": True, "replicationCipher": None,
                    "replicationCipherSetAtRuntime": True, "clientCipher": "kEECDH:kRSA", "sstSslMode": "REQUIRED"}],
        "rabbitmq": [{"service": "rabbitmq", "versions": ["TLSv1.2", "TLSv1.3"], "verifyPeer": False,
                      "requireClientCert": False, "ciphersPinned": False, "interNodeTls": True,
                      "interNode": {"versions": ["TLSv1.3"], "verifyPeer": True}}],
        "memcached": [{"service": "memcached", "tlsEnabled": True, "plaintextListener": True}],
        "sshKeys": [{"source": "nova-migration-ssh-key", "type": "ssh-ed25519"},
                    {"source": "other", "type": "-----BEGIN PRIVATE"}],
        "libraries": {"collected": 4.0, "images": [
            {"image": "reg.io/rhoso/keystone@sha256:aaa", "workloads": ["keystone"], "openssl": "3.0.7",
             "pythonCryptography": "36.0.1", "mlKemCapable": False},
            {"image": "reg.io/rhoso/httpd@sha256:bbb", "workloads": ["ceilometer", "BAD NAME"],
             "openssl": "3.5.5; id", "mlKemCapable": "yes"},
        ]},
        "unexpected": {"password": "hunter2"},
    }
    sc = validated_service_crypto(agent_report)
    check("unknown fields and invalid entries dropped",
          [h["service"] for h in sc["httpd"]], ["keystone", "nova-api"])
    check("httpd entry reduced to the known fields, component added", sc["httpd"][0],
          {"service": "keystone", "component": "Keystone", "protocols": ["TLSv1.2", "TLSv1.3"],
           "cipherSuite": "ECDHE+AESGCM:!aNULL", "honorCipherOrder": True, "groups": None})
    check("out-of-vocabulary version list and non-cipher text become None",
          (sc["httpd"][1]["protocols"], sc["httpd"][1]["cipherSuite"]), (None, None))
    check("out-of-vocabulary choice value becomes None",
          sc["keystone"]["passwordHash"], {"value": None, "source": "configured"})
    check("galera runtime-cipher flag relayed",
          (sc["galera"][0]["replicationTls"], sc["galera"][0]["replicationCipherSetAtRuntime"]), (True, True))
    check("rabbitmq inter-node block validated", sc["rabbitmq"][0]["interNode"],
          {"versions": ["TLSv1.3"], "verifyPeer": True, "requireClientCert": None, "ciphersPinned": None})
    check("ssh key outside the vocabulary -> None", [k["type"] for k in sc["sshKeys"]], ["ssh-ed25519", None])
    check("library entry: component mapped, bad workload dropped, bad version and flag nulled",
          (sc["libraries"]["images"][1]["components"], sc["libraries"]["images"][1]["workloads"],
           sc["libraries"]["images"][1]["openssl"], sc["libraries"]["images"][1]["mlKemCapable"]),
          (["Telemetry"], ["ceilometer"], None, None))
    check("nothing injected survives", "hunter2" in json.dumps(sc) or "injected" in json.dumps(sc), False)
    check("input count only, not the input list", sc["inputCount"], 2)
    check("wrong schema -> None", validated_service_crypto({"schema": 2}), None)
    check("non-object -> None", validated_service_crypto(["x"]), None)
    check("image repository: digest", image_repository("reg.io/a/b@sha256:abc"), "reg.io/a/b")
    check("image repository: tag", image_repository("reg.io:5000/a/b:v1"), "reg.io:5000/a/b")
    check("image repository: bare with registry port", image_repository("reg.io:5000/a/b"), "reg.io:5000/a/b")
    check("stale: same repository, new digest",
          stale_library_images(sc["libraries"], ["reg.io/rhoso/keystone@sha256:NEW", "reg.io/rhoso/httpd@sha256:bbb"]), 1)
    check("not stale: unchanged, and images the control plane does not declare are ignored",
          stale_library_images(sc["libraries"], ["reg.io/rhoso/keystone@sha256:aaa"]), 0)
    check("control plane images, including per-backend maps",
          sorted(control_plane_images({"status": {"containerImages": {"a": "i1", "vols": {"nfs": "i2"}, "n": None}}})),
          ["i1", "i2"])
    cps_cov = [{"enabledServices": ["keystone", "nova", "galera", "ovn", "dns", "barbican",
                                    "heat", "telemetry", "rabbitmq", "memcached"]}]
    cov = {"httpd": [{"component": "Keystone"}, {"component": "Telemetry"}],
           "databaseClients": [{"component": "Nova"}], "galera": [{}], "rabbitmq": [{}], "memcached": []}
    check("coverage: a newly enabled service and an unreported one are named; OVN/DNS/Barbican are not",
          rhoso_agent_coverage(cps_cov, cov), ["heat", "memcached"])
    check("coverage: nothing enabled -> nothing uncovered", rhoso_agent_coverage([{}], cov), [])
    check("agent host from the namespace", rhoso_agent_host("openstack"),
          "crypto-dashboard-rhoso-agent.openstack.svc")
    b = rhoso_barbican_summary({"metadata": {"namespace": "openstack", "name": "barbican"},
                                "spec": {"globalDefaultSecretStore": "simple_crypto",
                                         "simpleCryptoBackendSecret": "osp-secret"}})
    check("barbican: software store, no HSM, Secret names not relayed",
          (b["defaultSecretStore"], b["enabledSecretStores"], b["hsmConfigured"], "osp-secret" in json.dumps(b)),
          ("simple_crypto", ["simple_crypto"], False, False))
    check("barbican: pkcs11 store with HSM block",
          rhoso_barbican_summary({"spec": {"enabledSecretStores": ["pkcs11", "bogus"],
                                           "globalDefaultSecretStore": "pkcs11", "pkcs11": {"x": 1}}})
          ["hsmConfigured"], True)
    check("keystone rotation",
          rhoso_keystone_summary({"metadata": {"name": "keystone"},
                                  "spec": {"fernetRotationDays": 1, "fernetMaxActiveKeys": 5}}),
          {"namespace": "", "name": "keystone", "fernetRotationDays": 1, "fernetMaxActiveKeys": 5})

    print("=== image inspection (level 3) ===")
    cp_img = {
        "spec": {"keystone": {"enabled": True}, "nova": {"enabled": True}, "galera": {"enabled": True},
                 "telemetry": {"enabled": True, "template": {"ceilometer": {"enabled": True}, "autoscaling": {"enabled": False}}},
                 "cinder": {"enabled": True, "template": {"cinderBackup": {"replicas": 0}}},
                 "heat": {"enabled": False}},
        "status": {"containerImages": {
            "keystoneAPIImage": "reg.io/k@sha256:1", "novaAPIImage": "reg.io/n@sha256:2",
            "novaComputeImage": "reg.io/nc@sha256:3", "mariadbImage": "reg.io/m@sha256:4",
            "aodhAPIImage": "reg.io/a@sha256:5", "ceilometerCentralImage": "reg.io/c@sha256:6",
            "infraDnsmasqImage": "reg.io/n@sha256:2", "heatAPIImage": "reg.io/h@sha256:7",
            "cinderBackupImage": "reg.io/cb@sha256:8", "cinderVolumeImages": {"default": "reg.io/cv@sha256:9"},
            "openstackClientImage": "reg.io/cl@sha256:10", "ksmImage": "reg.io/ksm:v1@sha256:11",
            "bad": "not an image ref!",
        }},
    }
    check("images of enabled services only; dataplane, disabled and sub-service-off images skipped",
          inspectable_images(cp_img),
          {"reg.io/c@sha256:6": ["Telemetry"], "reg.io/cv@sha256:9": ["Cinder"], "reg.io/k@sha256:1": ["Keystone"],
           "reg.io/ksm:v1@sha256:11": ["Telemetry"], "reg.io/m@sha256:4": ["Galera"], "reg.io/n@sha256:2": ["Nova"]})
    check("no control plane images -> nothing", inspectable_images({}), {})
    name = inspect_pod_name("reg.io/k@sha256:1")
    check("pod name is deterministic and DNS-safe",
          (name == inspect_pod_name("reg.io/k@sha256:1"), bool(re.match(r"^inspect-[0-9a-f]{24}$", name))), (True, True))
    pod = inspect_pod_manifest("reg.io/k@sha256:1")
    c0 = pod["spec"]["containers"][0]
    check("pod: fixed command, the image under inspection, never restarts",
          (c0["command"][:2], c0["image"], pod["spec"]["restartPolicy"]), (["/bin/sh", "-c"], "reg.io/k@sha256:1", "Never"))
    check("pod: no token, no service links, sandbox namespace",
          (pod["spec"]["automountServiceAccountToken"], pod["spec"]["enableServiceLinks"], pod["metadata"]["namespace"]),
          (False, False, INSPECT_NAMESPACE))
    check("pod: restricted security context",
          (c0["securityContext"], pod["spec"]["securityContext"]["runAsNonRoot"]),
          ({"allowPrivilegeEscalation": False, "readOnlyRootFilesystem": True, "capabilities": {"drop": ["ALL"]}}, True))
    check("pod: no volumes, no env", ("volumes" in pod["spec"], "env" in c0), (False, False))
    check("output parsed", parse_inspect_output("OpenSSL 3.0.7 1 Nov 2022 (Library: OpenSSL 3.0.7 1 Nov 2022)\n---\n36.0.1\n"),
          {"openssl": "3.0.7", "pythonCryptography": "36.0.1"})
    check("image without python: only openssl", parse_inspect_output("OpenSSL 3.5.5 1 Jan 2026\n---\n"),
          {"openssl": "3.5.5", "pythonCryptography": None})
    check("hostile output yields nothing", parse_inspect_output("$(rm -rf /)\n---\n<script>\n"),
          {"openssl": None, "pythonCryptography": None})
    check("empty log", parse_inspect_output(""), {"openssl": None, "pythonCryptography": None})
    check("ML-KEM needs OpenSSL 3.5", [openssl_ml_kem_capable(v) for v in ("3.0.7", "3.5.0", "4.0.1", None)],
          [False, True, True, None])
    check("cache re-validated: bad image key and bad version dropped",
          validated_inspect_cache(json.dumps({"reg.io/k@sha256:1": {"openssl": "3.0.7", "pythonCryptography": "x y", "inspected": 5},
                                              "bad key!": {"openssl": "3.0.7"}, "reg.io/z:1": "nope"})),
          {"reg.io/k@sha256:1": {"openssl": "3.0.7", "pythonCryptography": None, "inspected": 5}})
    check("garbage cache -> empty", validated_inspect_cache("{not json"), {})
    INSPECT.available, INSPECT.cache, INSPECT.failed = False, {}, {}
    check("sandbox off, no admin inventory -> None", rhoso_libraries({"i": ["Nova"]}, None), None)
    check("sandbox off -> admin inventory, labelled",
          rhoso_libraries({}, {"collected": 1, "images": [], "staleImages": 2})["source"], "admin")
    INSPECT.available = True
    INSPECT.cache = {"reg.io/k@sha256:1": {"openssl": "3.0.7", "pythonCryptography": "36.0.1", "inspected": 9}}
    INSPECT.failed = {"reg.io/n@sha256:2": "timed out"}
    libs = rhoso_libraries({"reg.io/k@sha256:1": ["Keystone"], "reg.io/n@sha256:2": ["Nova"], "reg.io/m@sha256:4": ["Galera"]},
                           {"collected": 1, "images": [], "staleImages": 2})
    check("sandbox on -> inspected results win, components from the control plane",
          (libs["source"], libs["images"][0]["components"], libs["images"][0]["mlKemCapable"], libs["collected"]),
          ("inspected", ["Keystone"], False, 9))
    check("failed and not-yet-inspected images are counted, never stale",
          (libs["failed"], libs["pending"], libs["staleImages"], libs["state"]), (1, 1, 0, "complete"))
    INSPECT.available, INSPECT.cache, INSPECT.failed = None, {}, {}

    print("")
    if failures:
        print(f"{failures} RHOSO self-test check(s) FAILED")
        sys.exit(1)
    print("All RHOSO prober self-test checks passed.")


if __name__ == "__main__":
    if "--selftest" in sys.argv:
        selftest()
    else:
        serve()
