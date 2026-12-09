# Container escape research: the boundary reports honestly, the configuration does not

Container escape research is mostly published as CVE write-ups, but the CVEs are symptoms; the disease is that the container boundary was never a security boundary in the first place. runc does not isolate -- it namespaces and cgroups, and both abstractions share kernel state with the host by design. My thesis, after years of testing this from the red side: every container escape worth reading about is either a shared-kernel assumption that broke (CVE-2024-21626, Leaky Vessels), a misconfigured privilege grant (CAP_SYS_ADMIN, hostPath, privileged pods), or an abuse of the runtime's own management surface (the socket). If your research notes do not separate these three classes, they are a CVE list, not a research program.

## Class one: shared kernel state that forgot it was shared

Leaky Vessels (CVE-2024-21626 and companions, February 2024) is the cleanest modern example. A file descriptor leaked through runc's internal handling -- notably via a crafted WORKDIR in the image or a race around process setup -- could leave a containerized process holding a reference into the host filesystem namespace, which converts directly into host file access and, with the right descriptor, host code execution. The technical elegance matters less than the structural fact: the vulnerability lived in the boundary code itself, in the transition between namespaces, exactly where the abstractions overlap. Second-order meaning: the moment of container creation is the highest-risk code path in the runtime, because that is where host state and container state briefly coexist in one process. Research programs that only fuzz workload behavior inside a running container are studying the wrong phase of the lifecycle.

## Class two: the misconfiguration is the exploit

I have lost count of how many "escape findings" required no memory-corruption skill at all. A privileged pod (`privileged: true`) is the host, full stop -- `/dev` is exposed, cgroups are writable, and mounting the host disk is a two-command operation:

```
    # inside a privileged pod, the classic release_agent route
    mkdir /tmp/cgrp && mount -t cgroup -o rdma cgroup /tmp/cgrp
    echo 1 > /tmp/cgrp/notify_on_release
    host_path=$(sed -n 's/.*\perdir=\([^,]*\).*/\1/p' /proc/self/mountinfo)
    echo "$host_path/cmd" > /tmp/cgrp/release_agent
    echo '#!/bin/sh; cat /etc/shadow > '"$host_path"'/out' > /cmd
    chmod a+x /cmd; sh -c "echo trigger" > /tmp/cgrp/c.procs
    # /out now holds the host's shadow file, via the host PID 1 writing it
```

CAP_SYS_ADMIN alone grants mount and namespace manipulation sufficient for well-documented escape techniques without any CVE. CAP_DAC_READ_SEARCH on a pod means host files bypass DAC checks on read. A hostPath volume of `/` or `/var/run/docker.sock` is an escape by configuration, executed by whatever process ends up in the pod. Second-order meaning: the exploit developer's work and the cloud misconfigurer's work converge on the same primitives. This is why I read escape CVEs primarily to learn which configuration makes them trivially chainable -- most public escape PoCs are drastically amplified by a single default-true Helm value.

## Class three: the management plane is the soft target

The Docker socket mounted into a container ("for CI") or a kubelet on 10250 with weak authorization is not an escape technique -- it is an invitation:

```
    curl -sk -X POST "https://node:10250/run/kube-system/monitoring-agent/sh" \
      -d "cmd=id"   # kubelet exec subresource; success means node shell

    docker -H unix:///var/run/docker.sock run -v /:/host --rm -it alpine \
      cat /host/etc/shadow   # socket access = host access, no exploit involved
```

Any process that can talk to the container runtime API can start a new container with the host root filesystem mounted, which is escape via the API rather than around it. The same logic applies to containerd's socket (`/run/containerd/containerd.sock`) and to the Kubernetes API when a service account can create pods in a node-tolerant way. Second-order meaning: attackers do not want to escape your isolation; they want to control the thing doing the isolating. Every socket, API, and DaemonSet that bridges container and host domains is the actual attack surface, and it is administratively granted, not exploited.

## Teardown is the phase nobody watches

Creation and exec get the fuzzers; teardown gets nothing, and that asymmetry is a mistake. Namespace cleanup, cgroup removal, and unmounting during container exit are exactly the kind of reference-counting-heavy, error-handling-heavy code paths where lifetime bugs live -- the same family of descriptor and reference mistakes that Leaky Vessels exposed at creation time. A container that exits under load, in a loop, on a node running mixed workload versions, exercises teardown paths no functional test touches. Second-order meaning: the runtime's quiet moments are unaudited by design, and an attacker who can induce churn -- rapid pod rescheduling, OOM-driven restarts, racing image pulls -- is indirectly fuzzing the boundary code, for you or for themselves. Any node that lets untrusted workloads drive high container churn is running a lifetime-bug farm, and operators usually find out from a kernel oops rather than from a security tool.

## What research notes are actually for

A note that says "CVE-X is patched, upgrade" has zero research value; a note that says "the class of bug here is descriptor lifetime across the namespace transition, here are three other places that pattern appears in the runtime, and here is the configuration that turns it from container-to-host into kernel-level" is research. My notes therefore record four fields: the primitive (what kernel or runtime capability was abused), the boundary phase (creation, exec, teardown, or steady state), the required configuration that made it reachable, and the detection signal that would have caught either the exploit or the configuration. That last item is where defenders undervalue research: an eBPF or auditd rule that fires on a container process touching a host mount namespace is worth more than knowing the CVE number, because it catches the next CVE in the same class before the patch exists.

| Class | Typical artifact on the node | Primary detection | Hardening that removes the class |
|---|---|---|---|
| Kernel/runtime CVE | runc process holding fd outside container ns | eBPF on open_by_handle_at / ns transitions | fast runtime patching, gVisor for untrusted |
| Privilege grant | mount of host fs from container pid | auditd on release_agent writes, mount syscalls | PSA restricted, drop capabilities, seccomp |
| Management plane | docker.sock access, 10250 /run calls | kubelet audit logs, socket access records | no socket mounts, webhook auth on kubelet |
| Teardown churn | kernel oops correlated with container exit | node crash telemetry, kernel log review | version skew control, churn limits |

## The economics favor the misconfigured host

Here is the uncomfortable arithmetic. A novel kernel or runc escape is expensive to develop, fragile across kernel versions, and increasingly caught by LSMs (SELinux, AppArmor, seccomp) -- a serious attacker spends that budget only on high-value targets. A privileged pod behind a public-facing webhook is free. This means the observed distribution of real-world escapes is dominated by classes two and three, with class one reserved for the sophisticated tail. Second-order meaning: hardening budgets should be allocated inversely to exploit development cost. Locking down Pod Security admission, dropping capabilities, shipping seccomp profiles (`runtime/default` at minimum, `localhost/<profile>` where engineering can afford it), and socket hygiene will stop the attacks that actually occur; eBPF detection layers catch the remainder.

A field note from red-team work that keeps me precise about language: I once reported an "escape" that turned out to be a pod with `hostPath: /var/run/docker.sock` and an unauthenticated CI webhook in front of it -- the client's board heard "kernel escape" from a first draft and the remediation conversation briefly headed toward runtime upgrades and node fleets. The actual fix was deleting one line from one Helm value and adding auth to one webhook, done in an afternoon. The difference between "we were escaped through the kernel" and "we left the door listed in our own manifest" changes who gets budget and what gets built, so the classification in the report is not pedantry; it is the remediation roadmap.

## What I would put my name on

The container boundary is a productivity feature with security defaults, not a security feature with productivity costs -- and every escape since 2013 has been the kernel or the runtime honestly reporting that fact. Study escapes to learn which configurations make them unnecessary, then remove those configurations, because an attacker who never needs an exploit is the cheapest attacker to defeat and the most common one you will meet.

---

**Hasan Adibara** -- Pentest Team Lead (MTN Irancell), Red Team Operations, Web & Network Penetration Testing. PTES / OWASP / MITRE ATT&CK.
