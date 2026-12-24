#!/usr/bin/env python3
"""Show what the agent WOULD report, without deploying it.

ADMIN-RUN. Reads exactly the keys the generated manifest mounts (same
catalogue), in memory, and prints the agent's report. Use it to review the
agent's output before applying the generated manifest, or to debug a parser.

  python3 addons/rhoso/scripts/agent-dry-run.py [-n openstack] [--libraries]

--libraries also runs collect-libraries.py (print mode) and feeds its
result in, as the mounted ConfigMap would.
"""

import argparse
import base64
import importlib.util
import json
import os
import re
import subprocess

HERE = os.path.dirname(os.path.abspath(__file__))


def load(filename, name):
    spec = importlib.util.spec_from_file_location(name, os.path.join(HERE, filename))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("-n", "--namespace", default="openstack")
    parser.add_argument("--libraries", action="store_true")
    args = parser.parse_args()

    agent = load(os.path.join("..", "agent", "rhoso_agent.py"), "agent")
    gen = load("agent-manifest.py", "gen")
    files = []
    for kind, name, keys, _ in gen.select(args.namespace):
        resource = "secret" if kind == "secret" else "configmap"
        item = json.loads(
            subprocess.run(
                ["oc", "-n", args.namespace, "get", resource, name, "-o", "json"],
                check=True,
                capture_output=True,
            ).stdout
        )
        for key in keys:
            text = item["data"][key]
            if kind == "secret":
                text = base64.b64decode(text).decode(errors="replace")
            files.append((kind, name, key, text))
    if args.libraries:
        libs = load("collect-libraries.py", "libs")
        files.append(
            ("configmap", gen.LIBRARIES_CONFIGMAP, "libraries.json", json.dumps(libs.collect(args.namespace)))
        )
    print(json.dumps(agent.build_report(files), indent=1))


if __name__ == "__main__":
    main()
