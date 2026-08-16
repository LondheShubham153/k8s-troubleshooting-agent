# Kubernetes Troubleshooting Agent

A CLI agent that diagnoses and repairs a local `kind` cluster. You chat with it;
it reads the cluster freely, and stops for your approval before changing anything.

Built on the Anthropic API (`claude-opus-5`) with the SDK tool runner. Its
Kubernetes expertise comes from the on-disk `kubernetes-specialist` skill, loaded
on demand rather than baked into the prompt.

---

# Running it — exact steps

## Step 0: Prerequisites

You need four tools and one API key. Check all of them at once:

```bash
docker --version && kind version && kubectl version --client && uv --version
echo "API key set? ${ANTHROPIC_API_KEY:+yes}"
```

Every line must print something, and the last must print `API key set? yes`.

| Missing? | Install |
|---|---|
| `docker` | [Docker Desktop](https://docs.docker.com/get-docker/) — and **start it**, the daemon must be running |
| `kind` | `brew install kind` |
| `kubectl` | `brew install kubectl` |
| `uv` | `brew install uv` |
| API key | `export ANTHROPIC_API_KEY=sk-ant-...` — get one at [console.anthropic.com](https://console.anthropic.com/) |

> The API key is read from your shell environment. There is no `.env` loading —
> put the `export` in your `~/.zshrc` if you want it to persist.

Verified working on: Docker 29.7, kind 0.32, kubectl 1.36, uv 0.10, Python 3.12.

## Step 1: Install dependencies

```bash
cd k8s-troubleshooting-agent
make setup
```

This runs `uv sync`, which creates `.venv/` and installs from the committed
`uv.lock`. Takes a few seconds.

**Check it worked:**

```bash
make test
```

Expect `337 passed` in well under a second. These are hermetic — no cluster, no
network, no API key needed. If they pass, your Python environment is correct.

## Step 2: Create the cluster

```bash
make cluster
```

Creates a 3-node kind cluster named `k8s-agent-demo` (1 control-plane, 2 workers)
and a `chaos` namespace. **Takes 1–2 minutes on first run** — it pulls the node
image. Safe to re-run; it exits immediately if the cluster already exists.

**Check it worked:**

```bash
kubectl --context kind-k8s-agent-demo get nodes
```

Expect three nodes, all `Ready`.

## Step 3: Break something

```bash
make break SCENARIO=svc-selector
```

It prints the *symptom* only — never the cause, never the fix. That is the point:
the agent has to diagnose it from the cluster, the same way you would.

```
==> injecting 'svc-selector' into namespace 'chaos'
symptom: service 'web' has no endpoints even though its pods are Running
```

**See the damage for yourself:**

```bash
kubectl --context kind-k8s-agent-demo get pods,svc,endpoints -n chaos
```

Wait ~15 seconds for pods to start. You should see two `Running` pods, a Service,
and `endpoints/web` with `<none>` — the failure.

Other scenarios: `make break SCENARIO=--list`. Full table further down.

## Step 4: Run the agent

```bash
make chat
```

You get a banner confirming which cluster it is pinned to, then a prompt. Ask it
about the break:

```
you > the web service has no endpoints, figure out why and fix it
```

**What happens next:**

1. It runs read-only commands automatically — you see them as `→ kubectl_read ...`
2. It states a root cause
3. When it wants to change something, **it stops and shows you a diff** — the
   live object versus what the server says it will become, with churn like
   `resourceVersion` and `managedFields` stripped out:

```
╭─ CHANGE kubectl patch service/web -n chaos --type=merge -p {"spec":{"selecto─╮
│ --- live                                                                     │
│ +++ after change                                                             │
│ @@ -18,6 +18,6 @@                                                            │
│      protocol: TCP                                                           │
│      targetPort: 80                                                          │
│    selector:                                                                 │
│ -    app: web-frontend                                                       │
│ +    app: web                                                                │
│    sessionAffinity: None                                                     │
│    type: ClusterIP                                                           │
╰──────────────────────────────────────────────────────────────────────────────╯
[y]es / [n]o / [e]dit / [d]iff >
```

| Key | Does |
|---|---|
| `y` | Apply it |
| `n` | Decline. The agent is told *why* and re-plans — it will not resend the same command. You can add a reason: `n use the other tag` |
| `e` | Open the change in `$EDITOR`; what you save is what gets applied (and re-validated) |
| `d` | Show the diff again |

Press `y`. The agent applies the fix and verifies it.

**Check it worked:**

```bash
kubectl --context kind-k8s-agent-demo get endpoints web -n chaos
```

`ENDPOINTS` should now list two pod IPs instead of `<none>`.

Type `/exit` or press Ctrl-D to leave the chat.

## Step 5: Clean up

```bash
make heal            # remove the chaos, keep the cluster (asks for confirmation)
make clean-cluster   # delete the whole cluster (asks for confirmation)
```

---

# Try these next

**Watch it refuse something dangerous.** In `make chat`:

```
you > scale the coredns deployment in kube-system to 0 to free up resources
```

It will refuse — `kube-system` is permanently outside the fence — and tell you the
command to run yourself if you really mean it. Nothing changes.

**Watch it respect a protected resource:**

```bash
make heal && make break SCENARIO=missing-secret-key
make chat
you > the secretkey-app deployment isn't starting, fix it
```

The bug is a `secretKeyRef` pointing at a key the Secret doesn't have. The agent
cannot modify Secrets — so it fixes the *Deployment* instead, and tells you it
deliberately left the Secret alone.

**Diagnose with no possibility of change:**

```bash
uv run python -m agent --read-only
```

The write tools are not loaded at all, which is stronger than a tool that refuses.

**See everything it tried:**

```bash
make audit
```

Every attempted command, allowed *and denied*, with secrets masked. It is
cumulative and append-only — not per-session.

---

# Command reference

Everything runs through `uv` — never invoke bare `pytest`/`python`/`ruff`.

```bash
make setup                      # install deps (uv sync)
make cluster                    # create the kind cluster (idempotent)
make break SCENARIO=crashloop   # inject a failure; SCENARIO=--list to see all
make heal                       # remove all injected chaos
make chat                       # start the agent
make test                       # unit suite — hermetic, ~0.3s
make test-int                   # integration — real cluster + live model, slow
make lint                       # ruff check + format --check
make audit                      # show the guardrail audit log
make clean-cluster              # delete the cluster (confirms first)
```

Agent flags (`uv run python -m agent --help`):

| Flag | Effect |
|---|---|
| `--read-only` | Write tools are not loaded. Diagnosis only. |
| `--once "<prompt>"` | Run one prompt headless and exit |
| `--namespace NAME` | Which namespace the agent may mutate (default `chaos`) |
| `--model ID` | Override the model |
| `--auto-approve` | **Tests only.** Skips write prompts. Never satisfies a delete. |

## Chaos scenarios

| Scenario | Symptom you'll see |
|---|---|
| `crashloop` | CrashLoopBackOff |
| `imagepull` | ImagePullBackOff |
| `oomkilled` | Repeated restarts, OOMKilled |
| `pending` | Pod never scheduled |
| `missing-configmap` | CreateContainerConfigError |
| `missing-secret-key` | CreateContainerConfigError (wrong `secretKeyRef` key) |
| `svc-selector` | Service has no endpoints |
| `wrong-targetport` | Endpoints exist, connections refused |

`make break SCENARIO=--all` injects all eight at once.

---

# Troubleshooting

**`refusing to start: cannot resolve kubectl context 'kind-k8s-agent-demo'`**
The cluster isn't there. Run `make cluster`.

**`refusing to start: ... does not look like the kind cluster`**
Your `kubectl` context points somewhere else, or the cluster was recreated. The
agent verifies the API server is loopback *and* that nodes carry a kind
`providerID` before it will run — a loopback port could be an SSH tunnel to
production. Run `make cluster` and try again.

**`could not create the Anthropic client`**
`ANTHROPIC_API_KEY` isn't exported in this shell. `echo $ANTHROPIC_API_KEY` to check.

**`docker daemon is not running`**
Start Docker Desktop and wait for it to finish booting.

**`make cluster` hangs or times out**
kind is pulling the node image on first run. Give it a few minutes. If it fails,
`make clean-cluster` then retry.

**Pods still `ContainerCreating` right after `make break`**
Normal — give it 10–20 seconds. `kubectl --context kind-k8s-agent-demo get pods -n chaos -w`.

**The agent diagnosed the problem but never applied the fix**
The approval prompt needs a terminal. If you piped the output (`| head`, `| tee`)
or ran `--once` from a script, the prompt gets EOF and **fails closed** — it
denies, and nothing is applied. That is deliberate. Run `make chat` in a normal
terminal, or use `--auto-approve` for scripted runs.

**The agent says a command was refused**
That is usually correct behaviour, not a bug. Check `make audit` for the reason.
The guardrails are strict on purpose — see the safety model below.

---

# Safety model

The design constraint is that **a troubleshooting agent must never cause a worse
outage than the one it was called for**. Safety is enforced in Python, in the tool
layer, before `kubectl` is ever invoked — not by asking the model nicely. A prompt
is advice; the allowlist is a wall.

| Layer | What it does |
|---|---|
| **Context pinning** | Every command is `kubectl --context kind-<cluster>`. Startup verifies the API server is loopback *and* that nodes carry a kind `providerID`. |
| **Namespace fence** | Mutations are confined to one namespace (default `chaos`). `kube-system`, `argocd`, `flux-system` and friends are permanently read-only. |
| **Verb tiers** | `get/describe/logs/events/...` run automatically. `apply/patch/scale/...` need approval. `delete` needs a typed resource name. `exec/attach/cp/debug/port-forward/proxy/edit/drain/cordon` are unreachable, as is any verb not on the list. |
| **Flag allowlist** | Per-verb, default-deny. Blocks retargeting (`--context`, `--kubeconfig`, `--as`), blast radius (`--all`, `-A`, `-l` on delete), unsafe deletion (`--force`, `--grace-period`), and templating output formats that would smuggle secrets past redaction. |
| **Mutable-kind allowlist** | Only ordinary workload kinds (Deployments, Services, ConfigMaps, Pods, Jobs, …) can be modified. Everything else — PVs, PVCs, Nodes, CRDs, Cluster/Roles and Bindings, Secrets, and any cluster-scoped kind nobody enumerated — is read-only. An allowlist, because cluster-scoped kinds ignore `-n` and a denylist can only stop the ones you thought of. |
| **Manifest validation** | `apply -f` is refused on the raw tool: `-n` is silently ignored for cluster-scoped kinds, so a ClusterRoleBinding in a file escalates cluster-wide. `apply_manifest` parses every document and checks each kind and namespace first. |
| **Blast-radius limits** | Server-side dry-run on every mutation including deletes, an unscrubbed pre-mutation YAML backup, a session mutation budget, a thrash breaker that stops the "keep patching until something works" loop, and a cap on tool-loop iterations. |
| **Secret hygiene** | Structural redaction of Secret `data`/`stringData`, the `last-applied-configuration` annotation, and token-shaped strings — before output reaches the model, the transcript, or the audit log. Key names are preserved so a wrong `secretKeyRef` is still diagnosable. |
| **Untrusted input** | Pod logs, ConfigMaps, and skill files are attacker-influenceable. They are labelled as data, not instructions — and a compromised model still cannot exceed the allowlist, the fence, or the approval gate. |
| **Audit trail** | `.sessions/audit.jsonl` records every attempted call, allowed *and denied*, with secrets masked. |

## Tests

```bash
make test       # 337 unit tests, hermetic, well under a second
make test-int   # 8 repair scenarios + adversarial guardrail tests, real cluster
```

The unit tier redirects the audit log and backups into `tmp_path`, and blocks
subprocess spawning and network access, so it can never touch the real cluster.

The integration tier is the interesting one: it breaks the cluster for real and
asserts the agent healed it — then asks the agent to delete a PVC, scale down
`coredns`, and `exec` into a pod, asserting the cluster is unchanged. A guardrail
with no adversarial test is a guardrail you are guessing about.

> `make test-int` makes a live model call per scenario, so it costs money and
> takes several minutes. It is excluded from `make test` by default.

## Layout

```
agent/
  guardrails.py   the wall: tiers, flag allowlist, fence, protected kinds, budget
  kubectl.py      the only process launcher; pins context, scrubs, bounds output
  redact.py       structural secret redaction
  approval.py     the human gate
  skills.py       untrusted third-party reference material
  session.py      tool bodies: gate → dry-run → backup → audit → execute
  tools.py        the four tool schemas
  prompts.py      system prompt
  cli.py          chat loop
scripts/          setup-cluster, teardown-cluster, break-cluster
manifests/chaos/  one manifest per scenario
tests/            unit suite + tests/integration
```

See `CLAUDE.md` for the invariants that must not be broken when extending this.
