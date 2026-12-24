#!/usr/bin/env python3
"""Record which crypto libraries the RHOSO service images ship.

ADMIN-RUN, with your own `oc` login. The service-crypto agent must not be
able to exec into pods, so this is the one fact it cannot learn itself:
whether a service's OpenSSL can negotiate post-quantum (ML-KEM) key
exchange at all. Run it after installing and after every RHOSO update.

  python3 addons/rhoso/scripts/collect-libraries.py [-n openstack]            print only
  python3 addons/rhoso/scripts/collect-libraries.py [-n openstack] --apply    also write the
        ConfigMap crypto-dashboard-rhoso-libraries that the agent mounts

For one running container per distinct image it runs two read-only
commands (`openssl version`, `rpm -q python3-cryptography`) and keeps only
the version numbers. Nothing else is read from the containers.
"""

import argparse
import json
import re
import subprocess
import sys
import time

CONFIGMAP = "crypto-dashboard-rhoso-libraries"
SKIP_PODS = re.compile(r"^crypto-dashboard-")
PROBE = (
    "openssl version 2>/dev/null | head -1; echo ---; "
    "rpm -q --qf '%{VERSION}\\n' python3-cryptography 2>/dev/null | head -1"
)
RE_OPENSSL = re.compile(r"^OpenSSL\s+([0-9][0-9A-Za-z.\-]*)")
RE_VERSION = re.compile(r"^[0-9][0-9A-Za-z.\-_+~]{0,63}$")


def oc(args, check=True, timeout=30):
    return subprocess.run(["oc"] + args, check=check, capture_output=True, timeout=timeout)


def workload_of(pod):
    """A stable name for what the pod is: its owner, minus hash suffixes."""
    owners = pod["metadata"].get("ownerReferences") or []
    name = owners[0]["name"] if owners else pod["metadata"]["name"]
    if owners and owners[0].get("kind") == "ReplicaSet":
        name = re.sub(r"-[0-9a-f]{6,10}$", "", name)
    return name


def collect(namespace):
    pods = json.loads(oc(["-n", namespace, "get", "pods", "-o", "json"]).stdout)["items"]
    images = {}
    for pod in pods:
        if pod.get("status", {}).get("phase") != "Running":
            continue
        if SKIP_PODS.match(pod["metadata"]["name"]):
            continue
        for container in pod["spec"]["containers"]:
            entry = images.setdefault(
                container["image"], {"workloads": set(), "where": None}
            )
            entry["workloads"].add(workload_of(pod))
            entry["where"] = entry["where"] or (pod["metadata"]["name"], container["name"])
    result = []
    for image, entry in sorted(images.items()):
        pod, container = entry["where"]
        openssl = crypto = None
        try:
            out = oc(
                ["-n", namespace, "exec", pod, "-c", container, "--", "sh", "-c", PROBE],
                check=False,
            ).stdout.decode(errors="replace")
            first, _, second = out.partition("---")
            match = RE_OPENSSL.match(first.strip())
            openssl = match.group(1) if match else None
            second = second.strip().splitlines()[0] if second.strip() else ""
            crypto = second if RE_VERSION.match(second) else None
        except (subprocess.TimeoutExpired, OSError):
            pass
        result.append(
            {
                "image": image,
                "workloads": sorted(entry["workloads"]),
                "openssl": openssl,
                "pythonCryptography": crypto,
            }
        )
    return {"collected": int(time.time()), "namespace": namespace, "images": result}


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("-n", "--namespace", default="openstack")
    parser.add_argument("--apply", action="store_true", help="write the ConfigMap")
    args = parser.parse_args()

    inventory = collect(args.namespace)
    for entry in inventory["images"]:
        short = entry["image"].split("/")[-1].split("@")[0]
        print(
            f"{short:42.42s} openssl={str(entry['openssl']):8s} "
            f"cryptography={str(entry['pythonCryptography']):8s} {', '.join(entry['workloads'])[:60]}"
        )
    print(f"{len(inventory['images'])} distinct images.")

    if not args.apply:
        print("Not written (run again with --apply to store it for the agent).")
        return
    manifest = {
        "apiVersion": "v1",
        "kind": "ConfigMap",
        "metadata": {
            "name": CONFIGMAP,
            "namespace": args.namespace,
            "labels": {"app.kubernetes.io/part-of": "crypto-dashboard"},
        },
        "data": {"libraries.json": json.dumps(inventory, indent=1)},
    }
    done = subprocess.run(
        ["oc", "apply", "-f", "-"], input=json.dumps(manifest).encode(), capture_output=True
    )
    sys.stdout.write(done.stdout.decode() + done.stderr.decode())
    sys.exit(done.returncode)


if __name__ == "__main__":
    main()
