#!/usr/bin/env python3
# container-escape-research-notes-poc.py -- offline container privilege-budget
# auditor. LAB-ONLY: audits an embedded pod/inspect-shaped fixture. No runtime
# is contacted, no namespace is entered, nothing escapes anywhere.
#
# Scope:         safe. Print-only findings over fixture JSON.
# What it proves:
#   1. The privilege budget: count capabilities granted vs the 41-capability
#      ceiling and Docker's 14-capability default; classify spend.
#   2. Class assignment: every finding maps to the README's taxonomy --
#      class 1 (runtime CVE, budget accounting), class 2 (misconfiguration,
#      pre-spent budget), class 3 (management-plane socket, no-password account).
#   3. Hardening coverage: which unspent-budget controls (seccomp,
#      read-only rootfs, dropped caps) are present.
# Expected output:
#   SUMMARY: budget 41/41 caps, class2=4 findings, class3=1 findings,
#            hardening 0/5 controls present
# Run: python container-escape-research-notes-poc.py [pod-spec.json]
#      (with no argument, audits the embedded fixture below)

import json
import sys

ALL_CAPS = 41
DOCKER_DEFAULT = 14

POD = json.loads(r"""
{
  "metadata": {"name": "ci-runner", "namespace": "build"},
  "spec": {
    "hostNetwork": true,
    "hostPID": true,
    "containers": [{
      "name": "runner",
      "image": "registry.internal/ci-runner:3",
      "securityContext": {
        "privileged": true,
        "capabilities": {"add": ["CAP_SYS_ADMIN"]},
        "readOnlyRootFilesystem": false
      },
      "volumeMounts": [
        {"name": "docker-sock", "mountPath": "/var/run/docker.sock"},
        {"name": "hostroot", "mountPath": "/host"}
      ]
    }],
    "volumes": [
      {"name": "docker-sock", "hostPath": {"path": "/var/run/docker.sock"}},
      {"name": "hostroot", "hostPath": {"path": "/"}}
    ]
  },
  "status": {
    "runtimeVersion": "runc 1.1.7",
    "seccompProfile": "Unconfined"
  }
}
""")

# which capabilities privileged:true implies: the full set minus none
def granted_caps(pod):
    sc = pod["spec"]["containers"][0]["securityContext"]
    if sc.get("privileged"):
        return ALL_CAPS, "privileged:true grants all %d" % ALL_CAPS
    add = sc.get("capabilities", {}).get("add", [])
    return DOCKER_DEFAULT + len(add), "default %d + %d added" % (
        DOCKER_DEFAULT, len(add))

def audit():
    findings = []   # (class, severity, text)
    spec, sc = POD["spec"], POD["spec"]["containers"][0]["securityContext"]
    caps, why = granted_caps(POD)
    print("[1] privilege budget: %d/%d capabilities granted (%s)"
          % (caps, ALL_CAPS, why))
    print("    Docker default is %d; every cap above default is pre-spent budget"
          % DOCKER_DEFAULT)
    if sc.get("privileged"):
        findings.append((2, "CRITICAL",
            "privileged:true -- /dev exposed, cgroups writable, host disk is "
            "two commands away (release_agent class)"))
    if caps > DOCKER_DEFAULT and not sc.get("privileged"):
        findings.append((2, "HIGH", "capabilities above default set granted"))
    for vol in spec.get("volumes", []):
        if "hostPath" in vol:
            findings.append((2, "HIGH",
                "hostPath %s -- host files reachable without any exploit"
                % vol["hostPath"]["path"]))
    for c in spec["containers"]:
        for m in c.get("volumeMounts", []):
            if "docker.sock" in m["mountPath"] or "containerd.sock" in m["mountPath"]:
                findings.append((3, "CRITICAL",
                    "%s mounted -- runtime API reachable; new container with "
                    "/ mounted is an API call, not an escape" % m["mountPath"]))
    if spec.get("hostPID") or spec.get("hostNetwork"):
        findings.append((2, "MEDIUM",
            "hostPID/hostNetwork share host namespaces -- budget pre-spent"))
    if POD["status"].get("seccompProfile") == "Unconfined":
        findings.append((1, "HIGH",
            "seccomp Unconfined -- full kernel syscall surface reachable from "
            "the container (class-1 kernel bugs have nothing in the way)"))
    # hardening coverage: the unspent-budget controls
    print("[2] hardening coverage (controls that work against all classes)")
    controls = {
        "seccomp RuntimeDefault": POD["status"].get("seccompProfile") not in (None, "Unconfined"),
        "readOnlyRootFilesystem": sc.get("readOnlyRootFilesystem", False),
        "no hostPath volumes": not any("hostPath" in v for v in spec.get("volumes", [])),
        "no socket mounts": not any("sock" in m["mountPath"]
                                    for m in spec["containers"][0].get("volumeMounts", [])),
        "capabilities dropped to needed": sc.get("privileged") is not True,
    }
    for name, ok in controls.items():
        print("    [%s] %s" % ("PASS" if ok else "MISS", name))
    return caps, findings, controls

def main():
    global POD
    if len(sys.argv) > 1:
        with open(sys.argv[1], "r", encoding="utf-8") as fh:
            POD = json.load(fh)
    print("=== container-escape-research-notes-poc -- offline audit, lab-only ===\n")
    print("fixture pod: %s/%s (runtime %s)\n" % (POD["metadata"]["namespace"],
          POD["metadata"]["name"], POD["status"]["runtimeVersion"]))
    caps, findings, controls = audit()
    print("\n[3] findings, classified")
    for cls, sev, text in findings:
        print("    class%d %-8s %s" % (cls, sev, text))
    print("\n--- SUMMARY ---")
    print("SUMMARY: budget %d/41 caps, class2=%d findings, class3=%d findings, "
          "hardening %d/5 controls present"
          % (caps,
             sum(1 for c in findings if c[0] == 2),
             sum(1 for c in findings if c[0] == 3),
             sum(1 for v in controls.values() if v)))

if __name__ == "__main__":
    main()
