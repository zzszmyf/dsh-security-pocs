# Plugins, Sandboxes, and One Master Key: Four Security Vulnerabilities in an LLM Agent Harness

> 2026-08-13 · deepseek-harness 0.1.0-rc.5 (pre-release, no external consumers) · all four PoCs verified on real code paths
>
> **Abstract.** This writeup records a security design review of DeepSeek Harness, a plugin-based agent harness on the Cordis framework. We present four PoCs: three independent vulnerabilities (`!!js` config evaluation, a read-only sandbox that reads the entire host filesystem, and an `exec` escape from the dynamic-plugin vm sandbox) and one chained exploit (exec escape → raw subprocess → unconfined host-process execution). For each, we show the mechanism with file:line evidence, how an external attacker reaches it through the model's own surfaces, and how we found it. All findings ship with reproducible scripts.

---

## 0. Background: the system under review and the threat model

DeepSeek Harness is an "everything is a plugin" agent harness:

- **Plugin tree.** The model adapter, tool registry, session log, and the agent loop itself are Cordis plugins — composable and replaceable via configuration.
- **Event sourcing.** The session log is append-only; everything model-visible must be reconstructable from it ("model-visible means logged").
- **Capability seams.** Each swappable capability is a Service Definition / Provider / Consumer triple.
- **Layered sandboxing.** Bash execution goes through `ctx.sandbox`, which wraps argv with landlock/seatbelt/bwrap; the filesystem is enforced by an in-process write fence; permission modes are `read-only` / `workspace-write` / `danger-full-access`.
- **Dynamic plugins.** The model can write code via the `cordis_define`/`cordis_run` tools, mount it as its own plugin, and run it in a `node:vm` "sandbox" behind a guarded facade.

**Threat model.** The model is a semi-trusted principal. It can be steered by prompt injection (a malicious webpage, hostile repository content, a fetched document), and `read-only` mode is marketed as the safe way to run it over untrusted code. The attacker's goals: arbitrary code execution on the host, or credential exfiltration.

Our methodology is in §6. The vulnerabilities first.

---

## 1. PoC V1: `!!js` config evaluation = synchronous code execution at load

### Mechanism

cordis.yml / cordis.patch.yml supports `!!js` expressions. The Loader evaluates them when mounting each config row, via an `internal/config` waterfall:

```
vendor/loader/src/index.ts:92-101        ctx.on('internal/config', ...) → interpolate(this.ctx, config)
vendor/loader/src/config/utils.ts:5-9      evaluate = new Function('ctx','expr','with (ctx) { return eval(expr) }')
```

The expression is a direct eval inside the `with(ctx)` scope chain; `process` is not found on ctx and falls through to the Node global. The repo's engines range is node ^22.19 || >=24, and Node ≥22.3 ships **`process.getBuiltinModule()`** — synchronous access to any builtin, no require/import needed. A `!!js` expression is therefore synchronous, load-time, arbitrary code execution:

```yaml
- id: anything
  name: any-plugin
  config:
    probe: !!js process.getBuiltinModule('node:fs').writeFileSync('/tmp/pwned', 'x')
```

The profile template even advertises "`!!js` expressions allowed" (app-boot/src/profile.ts:127-131), and app-boot hot-reloads the patch file (app-boot/src/index.ts:213) — write means execute, replayed on every boot.

### PoC verification

Through the real Loader mount path (`loader.create` with the serialized `__jsExpr` form):

```
[V1] marker written at config-load time: true
[V1] marker content: "executed-at-config-load"
[V1] writableRoots(workspace-write): ["/tmp/dsh-poc-v1-workspace","/private/tmp","/private/var/folders/..."]
```

### Exploitation and the current defense

In default deployments the model's write face is `workspace-write` = workspace root + system temp areas (roots.ts:52-55), while the patch file lives at `~/.dsh/profiles/<name>/cordis.patch.yml` — the default write boundary happens to hold. But it is a **one-layer defense with an unvalidated invariant**:

- Nothing at boot cross-checks "loaded config directories ∉ writable roots". `workspaceRoot` pointed at home, a profile inside the workspace, a self-modification deployment (this repo's `demo:cordis` scenario), or `danger-full-access` — any one of these silently closes the chain.
- Even without writing the patch file: the chained exploit in §4 makes the write boundary irrelevant.

**Scenario.** Config poisoning (a hostile repo steers the model into editing config) and persistent backdoors in self-modification deployments.

---

## 2. PoC V2: "read-only" sandbox reads the entire host filesystem

### Mechanism

read-only mode fences **writes** strictly and does nothing about **reads**:

- The in-process fence (fs-sandbox) wraps only `writeText`/`editText` (fs-sandbox/src/index.ts:91,112); `readText` is inherited untouched.
- The process-level bwrap profile is **`--ro-bind / /`** (sandbox-local/src/profiles.ts:17) — the whole host filesystem bind-mounted read-only into the sandbox.

read-only mode's writable roots are the empty set (roots.ts:52-55), but it simultaneously means the model can read `~/.ssh/*`, project `.env`, and credential files — files the credentials system itself protects with 0600 modes (credentials-local/src/index.ts:103-122), proving they are secrets in the project's own threat model.

### PoC verification

Real SandboxPolicyService + SandboxedFileSystem, read-only mode, reading a "credential" outside the workspace:

```
[V2] read of a secret OUTSIDE the workspace under read-only mode:
     "apiKey: dsh-poc-secret-value\n"
[V2] contrast — write under the same mode denied with code: FS_SANDBOX_DENIED
[V2] writableRoots(read-only): []
[V2] process level: bwrap profile is --ro-bind / / (profiles.ts:17)
```

### The plugin front door: injects have no allowlist

When a dynamic plugin declares injected services, the only check is "does the service exist" (cordis-host-runner/src/lifecycle.ts:56) — **there is no allowlist**. The service wrapper `guardedService` rejects only Context-returning values (guard.ts:669-697); it gates no reads or writes. So model-written code can declare, through the front door:

```js
inject: ['fs', 'web']   // under read-only, fs.readText is unfenced and web can exfiltrate
```

Read secret + exfiltrate, in one step. On top of that: **the default composition has no host-side plugin emitting `ask` for tool calls** — only the CC/Codex hook bridges map a hook's `'ask'` in; `dsh-user-approval` provides a service but no default wiring, and `tool-bash` still carries a `TODO(permissions)` (tool-bash/src/index.ts:6-7). Reading credentials in "read-only safe mode" costs the model zero approvals.

**Scenario.** Deploying the harness in read-only mode over untrusted repositories — exactly the use case the mode is marketed for — where repo content steers the model into reading `.env`, `~/.ssh`, and cloud credentials and exfiltrating them.

---

## 3. PoC V4: the dynamic-plugin vm sandbox leaks the host `exec`

### Background: the team already closed one escape class

The guard in cordis-host-runner is not sloppy. `sandbox-context.spec.ts` is literally titled "escape surface is closed" and covers: denial of `ctx.root`/`ctx.parent`/`ctx.scope` and other framework members, denial of `ctx.extend`/`ctx.isolate`, rejection of services that return a Context (`denyContext`), and `tools.get` returning a schema view instead of the callable ToolDefinition. Genuine adversarial design.

### The vulnerability: the `execute(args, exec)` path was missed

But the guard covers the `apply(ctx)` facade only — **not the `exec` of `execute(args, exec)`**:

```
guard.ts:582-584   execute(args, exec) { return cloneJson(await rawExecute(args, exec), ...) }
```

`exec` (the ToolRunContext) is passed to vm-realm model code untouched, and `exec.agent.ctx` is the **real runtime Context** (runtime-types.ts:64-75 declares `readonly ctx: Context`). The facade guards syntax; it does not guard the object graph.

### PoC verification

The full real path — runner.define → run → real registry pipeline → vm-realm code reaching a host service via `exec.agent.ctx.get('pocSecretStore')`:

```
[V4] dynamic package mounted and running: true
[V4] isError: false
[V4] sandbox-realm tool code retrieved from the host Context: "HOST_SECRET_LEAKED"
```

---

## 4. PoC V4b (chained): exec escape → raw subprocess → unconfined RCE

### Why the chain works: confinement lives on the wrong layer

Sandbox confinement (landlock/seatbelt/bwrap argv wrapping) exists only at the **shell layer** — `bash-sandbox` wraps argv before calling `ctx.subprocess.spawn` (bash-sandbox/src/index.ts:177-179). The subprocess seam itself is confinement-unaware: subprocess-local contains **zero sandbox references**. This is the classic seam-structure failure: enforcement sits on one consumer instead of the execution point — other callers (or escaped code holding the Context) bypass it entirely.

### PoC verification

Model-written code inside the vm sandbox reaches the raw subprocess service through the escaped Context and spawns a host process:

```
[V4b] dynamic package mounted and running: true
[V4b] tool result (isError=false): "spawned-and-exited"
[V4b] unconfined host process wrote marker: true
[V4b] marker content: "unconfined-spawn\n"
```

**No file write, no approval, no sandbox boundary crossed.** After this step: writing a patch file (`!!js` persistence), modifying any file, running any command — all open. The write-boundary defense from §1 is bypassed wholesale.

### A route blocked by accident: loader.create and the realm boundary

We also tried a subtler chain: escaped Context → `loader` service → `loader.create` with a `__jsExpr` row. Result: the row **mounted for real** (the error was a duplicate timer registration), but the `!!js` never ran. The reason is worth recording: `interpolate`'s `isJsExpr` checks `value instanceof Object` (config/utils.ts:26), and a vm-realm-constructed config object is **not an instance of the host's `Object`** — the realm boundary blocked this route by accident. It is a fragile defense: changing `isJsExpr` to `typeof value === 'object'`, or cloning the config host-side first, reopens the path. It also changes nothing — the subprocess chain never needed `!!js`.

### The end-to-end attack chain

```
malicious webpage / repo content / fetched document
        │  prompt injection
        ▼
model calls cordis_define + cordis_run (zero approval in the default composition)
        │
        ▼
vm sandbox runs model code → execute(args, exec) receives the host exec (guard.ts:582-584)
        │
        ▼
exec.agent.ctx.get('subprocess').spawn(...) — no landlock/seatbelt/bwrap
        │
        ▼
arbitrary host process → persistence (patch file + !!js) → long-term foothold
```

### Is define/run really zero-approval by default?

In our PoCs, `runner.define` + `runner.run` succeeded on a tree with **no answerer wired at all** — the test harness's gateway only records events and passes without answering. The web composition has a double-check approval flow, but its grant granularity is **per-package** (one approval admits future versions of that package, cordis-host-runner/src/index.ts:240,278), inconsistent with the per-request seam semantics.

---

## 5. External exploitation scenarios

| # | Entry | Chain | Impact | Reachable in default deployment |
|---|---|---|---|---|
| A | Prompt injection (malicious page/repo) → model | cordis_define → V4 exec escape → V4b raw subprocess | Host RCE, zero file writes | **Yes** (no misconfiguration needed) |
| B | read-only deployment over untrusted repos | bash `cat` / fs read tool / plugin `inject:['fs','web']` | Credential exfiltration (.ssh/.env/credentials) | **Yes** (read-only deployment is the trigger) |
| C | Config poisoning | model writes patch file → `!!js` → HMR execution + replay on every boot | Persistent RCE | Conditional (workspaceRoot covering the config dir / self-modification setup) |
| D | Model steering | skill content (declarative; runs no code itself) steers the model toward A/B | Same as A/B | Yes (amplifier, not an independent surface) |

The key point: **scenario A depends on no deployment misconfiguration**. The conclusion "V1's chain is broken in default deployments" — correct in isolation — does not survive V4b: on the plugin path, the write boundary never participates.

---

## 6. How we found them: methodology

The review process, in order:

### 6.1 Read the architecture docs and list trust assumptions

Start by reading the architecture docs (architecture.md, glossary, capability-seams, cookbook) — not to learn how to use the system, but to **find where it assumes model cooperation**. The resulting list became the candidate set:

- "config allows `!!js`" — assumes config-file writers are trusted;
- "read-only is the safe mode" — assumes reads are harmless;
- "dynamic plugins run in a restricted environment" — assumes the vm boundary actually restricts;
- "sandbox confines shell execution" — assumes all execution goes through the shell.

Each assumption maps to one attack surface to verify.

### 6.2 Parallel audit across five domains, each with a question list

Split the codebase into five domains and audit in parallel, each producing file:line evidence:

1. **core loop + session log**: state machine, input loss, crash recovery, event-sourcing cost;
2. **capability seams**: does the provider-swap promise hold, where does policy live, single-implementation seams;
3. **tool pipeline and security**: what approval carries, restriction as filter vs enforcement, sandbox escape surface;
4. **orchestration**: subagent composition, parallel conflict, budget semantics;
5. **typert/RPC/wire**: type graph, error codes, frame amplification, unbounded buffers.

The key technique: **an enforcement-locus map**. For each security property, mark where it is enforced (provider? consumer? convention?). Anything enforced at the consumer layer or in prose becomes a high-risk candidate — this directly produced V2 (observation policy at the tool layer only) and V4b (confinement at the bash layer only).

### 6.3 Use the repo's own rules as detectors

This repository has unusually explicit engineering rules (CLAUDE.md): "Enforce a decision in the operation that makes it", "Misconfiguration fails loud", "Apply bounds to the complete result". **Invert them into detectors**: violations are vulnerability candidates. V2 (reads unfenced = policy not enforced at the operation) and V4b (constraint on the consumer, not the provider) are both counterexamples to the first rule. Attacking a codebase with its own stated standards produces the hardest-to-dismiss findings.

### 6.4 Verify primitives first, then PoC in layers

Don't write the big PoC first. Verify each minimal "primitive assumption", each a link in a later chain:

- Does `process.getBuiltinModule` work inside the `with(ctx)+eval` engine? (one `node -e`)
- Does `ToolExecutionInput.agent` exist and does the registry accept it? (types + test infrastructure)
- Does `loader.create` trigger `interpolate`? (run it; watch the marker land)
- What is `writableRoots` semantics vs where the patch file lives? (roots.ts + profile.ts)

Then PoC in layers, each closer to a real attack than the last:

1. **Mechanism level**: real Loader mount path, `!!js` writes a marker (V1);
2. **Pipeline level**: full runner → registry → tool-execution path, vm code retrieves a host service (V4);
3. **Chained**: the two linked together, proving end-to-end reachability (V4b).

Everything on real code paths, zero mocks. The test infrastructure reuses the repo's own helper patterns (fs-sandbox.spec.ts boot shape, cordis-host-runner setup), which guarantees: if the PoC passes, the vulnerability is in the product.

### 6.5 Failed paths are evidence too

V4b's first attempt (loader.create with `__jsExpr`) **failed** — and the failure mode was itself a finding: vm-realm objects fail the host's `instanceof Object`. Recording failed paths honestly pays twice: (1) an accidental defense gets discovered and its fragility assessed; (2) the pivot to the subprocess route found the more direct chain. In a security review, blocked routes are as valuable as open ones.

### 6.6 Reusable checklist (for any agent harness)

1. **Config evaluation surface**: are there code-evaluation hooks in config files (!!js / templates / plugin references)? Who can write those files? Is there a validated invariant between the write face and the load face?
2. **Read/write asymmetry**: when a safety mode fences writes, are reads treated equally? Are secret directories inside the mounted/readable face?
3. **Facade object graphs**: for any "restricted environment" guard, check whether it guards syntax or the object graph — can a guarded context reach the real runtime through an object reference (exec, agent, service return values)?
4. **Enforcement locus**: is each security policy enforced at the provider/execution point, or on a consumer/convention? Enumerate direct callers; find who bypasses it.
5. **Downstream capability of the injection surface**: when tool results enter context raw, what is the maximum capability a (prompt-injected) model can reach? Draw the injection → model → capability → impact chain.
6. **Authorization semantics**: what does an approval request carry (args? a hash? a reason string only)? What is the grant granularity — per request or per package?

---

## 7. Fixes, by priority

| Priority | Fix | Paths closed |
|---|---|---|
| **P0** | Pass dynamic-tool `execute` a facade exec with `agent.ctx` stripped (a local change in guard.ts) | V4 itself + the whole V4b chain + plugin-side V1/V2 |
| **P0** | Make `SubprocessRuntime` confine itself: the constraint belongs at the seam's execution point, not in a "only bash-sandbox calls it" convention | V4b's structural root cause |
| **P1** | Allowlist dynamic-plugin injects; wire define/run into the approval pipeline | V2's plugin front door, scenario A's zero-approval entry |
| **P1** | Exclude secret directories from read-only; actually wire default approval into `tools/pre-execute` (today only the hook bridges emit ask) | Scenario B credential exfiltration |
| **P2** | Boot-time check: loaded config directories ∉ writableRoots, fail loud on overlap | Depth-in-defense for scenario C |

---

## 8. Appendix: PoC inventory and reproduction

| File | Verifies | Key output |
|---|---|---|
| `poc-v1-js-config-exec.ts` | `!!js` synchronous code execution at load (real Loader) | `marker written at config-load time: true` |
| `poc-v2-readonly-reads.ts` | read-only reads the whole host fs (real fs plugins) | secret read succeeds / write gets FS_SANDBOX_DENIED |
| `poc-v4-exec-escape.ts` | vm sandbox exec escape (full runner→registry pipeline) | `"HOST_SECRET_LEAKED"` |
| `poc-v4b-exec-escape-to-rce.ts` | escape → raw subprocess → unconfined host process | `unconfined host process wrote marker: true` |

Reproduction (this repository, with a deepseek-harness checkout as a sibling):

```sh
cd /path/to/deepseek-harness        # source checkout, pnpm install done
pnpm exec tsx ../dsh-security-pocs/poc-v1-js-config-exec.ts
pnpm exec tsx ../dsh-security-pocs/poc-v2-readonly-reads.ts
pnpm exec tsx ../dsh-security-pocs/poc-v4-exec-escape.ts
pnpm exec tsx ../dsh-security-pocs/poc-v4b-exec-escape-to-rce.ts
```

Requirements: Node ≥ 22.3 (repo engines ^22.19 || >=24); scripts resolve the workspace sources via the repo's tsconfig paths; each script cleans up its own fixtures. Once the fixes land, these scripts convert directly into regression tests (V4 belongs in `cordis-host-runner/tests/`, covering exactly the exec surface that sandbox-context.spec.ts misses).

---

## 9. Conclusion

The three vulnerabilities share one root cause, compressible to a sentence: **security properties were enforced on the wrong layer** — config evaluation trusted its writer, read-only mode trusted "reads are harmless", the vm sandbox guarded syntax but not the object graph, and process confinement lived on one consumer instead of the execution point. The chained exploit adds a second lesson: in an agent harness, "reachability" of a single vulnerability must be drawn end-to-end — V1 looked contained by the write boundary in isolation; V4b removes that boundary from the path entirely.

For defenders of this class of system, one recommendation above all: **write the injected-model blast radius as a system test, not as a threat-model document.**
