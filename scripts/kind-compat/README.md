# kind host-compatibility shims

`scripts/kind-up.sh` applies these **only when it detects the host needs them**.
On GitHub-hosted runners and normal Docker Desktop / Linux hosts none apply.

| Shim | Detected when | What it does |
|------|---------------|--------------|
| `failCgroupV1: false` kubelet patch | host uses cgroup v1 | Kubernetes ≥ 1.35 refuses to start on cgroup v1 by default. |
| `runc-oom-clamp` runc wrapper | the kernel forbids negative `oom_score_adj` (some sandboxed / gVisor-like VMs) | kubelet asks for `oomScoreAdj: -998` on pod sandboxes; the wrapper clamps negative values to `0` before calling the real `runc`. |

Neither shim changes any security policy under test: Kyverno, Pod Security and
image verification behave identically. They only let the cluster boot.
