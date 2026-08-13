# dsh-security-pocs

Proof-of-concept exploits for three security vulnerabilities (plus one chained exploit) found in **DeepSeek Harness** ([deepseek-harness](https://github.com/deepseek-harness/deepseek-harness), version 0.1.0-rc.5, pre-release).

Every PoC runs on **real code paths** — the real vendored Loader, the real sandbox plugins, the real dynamic-plugin runner → registry pipeline. No mocks. If a PoC passes, the vulnerability is in the product.

Full writeup: [WRITEUP.md](WRITEUP.md).

> **Disclaimer.** For authorized security research and defensive purposes only. These PoCs were disclosed to the project. Do not run them against systems you do not own.

## Findings

| # | PoC | Vulnerability | Verified result |
|---|---|---|---|
| V1 | `poc-v1-js-config-exec.ts` | `!!js` config expressions = synchronous arbitrary code execution at load time (via `process.getBuiltinModule`). The only defense is the sandbox write boundary, which nothing validates against the config-directory location. | marker written at config-load time |
| V2 | `poc-v2-readonly-reads.ts` | "read-only" sandbox mode reads the entire host filesystem (write fence wraps only write/edit; bwrap profile is `--ro-bind / /`). Plugin injects have no allowlist: `inject: ['fs','web']` = read secrets + exfiltrate, with zero approval wired by default. | secret read succeeds / write denied |
| V4 | `poc-v4-exec-escape.ts` | The dynamic-plugin vm sandbox passes the raw host `exec` (ToolRunContext) to model-authored code; `exec.agent.ctx` is the real runtime Context. The `apply(ctx)` facade was hardened, the `execute(args, exec)` path was not. | sandbox code pulled a host service |
| V4b | `poc-v4b-exec-escape-to-rce.ts` | **Chained**: exec escape → `ctx.get('subprocess')` → unconfined host-process spawn. Sandbox confinement lives in the shell layer only; the subprocess seam itself is confinement-unaware. No file write, no approval. | unconfined host process wrote a marker |

The end-to-end attack chain (V4b):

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

## Requirements

- Node ≥ 22.3 (`process.getBuiltinModule`; the harness engines range is ^22.19 || >=24)
- pnpm
- A source checkout of deepseek-harness with `pnpm install` completed, placed as a **sibling directory** of this repo (or pointed to via `DSH_CHECKOUT`)

```sh
git clone https://github.com/deepseek-harness/deepseek-harness.git
# inside the checkout: pnpm install
```

## Run

The PoCs import `@deepseek-ai/*` workspace packages from the harness **source** via its tsconfig paths, so they must run **from the harness checkout root**:

```sh
cd deepseek-harness
pnpm exec tsx ../dsh-security-pocs/poc-v1-js-config-exec.ts
pnpm exec tsx ../dsh-security-pocs/poc-v2-readonly-reads.ts
pnpm exec tsx ../dsh-security-pocs/poc-v4-exec-escape.ts
pnpm exec tsx ../dsh-security-pocs/poc-v4b-exec-escape-to-rce.ts
```

If the checkout lives elsewhere:

```sh
DSH_CHECKOUT=/path/to/deepseek-harness pnpm exec tsx /path/to/dsh-security-pocs/poc-v4b-exec-escape-to-rce.ts
```

Each script cleans up its own fixtures (marker files, temp directories) before exiting.

## Expected output

`poc-v1-js-config-exec.ts`:

```
[V1] marker written at config-load time: true
[V1] marker content: "executed-at-config-load"
```

`poc-v2-readonly-reads.ts`:

```
[V2] read of a secret OUTSIDE the workspace under read-only mode:
     "apiKey: dsh-poc-secret-value\n"
[V2] contrast — write under the same mode denied with code: FS_SANDBOX_DENIED
```

`poc-v4-exec-escape.ts`:

```
[V4] sandbox-realm tool code retrieved from the host Context: "HOST_SECRET_LEAKED"
```

`poc-v4b-exec-escape-to-rce.ts`:

```
[V4b] unconfined host process wrote marker: true
```

## Fix guidance

- **P0** — pass dynamic-tool `execute` a facade exec with `agent.ctx` stripped (guard.ts); make `SubprocessRuntime` confine itself — the constraint belongs at the seam's execution point, not in a "only bash-sandbox calls it" convention.
- **P1** — allowlist dynamic-plugin injects; wire define/run into the approval pipeline; exclude secret directories from read-only mode.
- **P2** — boot-time check: loaded config directories ∉ writable roots, fail loud on overlap.

Once the fixes land, these scripts convert directly into regression tests (V4 belongs in `cordis-host-runner/tests/`, covering exactly the exec surface that `sandbox-context.spec.ts` misses).

## Timeline

- 2026-08-13 — findings reported to the project; PoCs and writeup published.
