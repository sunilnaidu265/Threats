# ARTEX Codebase — Study Breakdown (for Threat Hunters)

**Repo:** `github.com/BaaRai/ARTEX` · Go · AGPL-3.0 (community continuation of Autumn-27/ARTEX)
**Goal of this doc:** break the codebase into digestible **chunks** so you can study how an autonomous-pentest engine is actually built. Each chunk = one subsystem, with *what it does*, *the key files*, *how it works*, and a **🎯 Hunter's note** on why it matters for detection/defense.
**How I read it:** statically, via the GitHub API — top-level tree + the key source files quoted below. I did not clone, build, or run anything. Line counts and behavior are from the actual source as of this reading.

---

## 0. Big picture first

ARTEX is a **monorepo of several Go binaries** that cooperate, plus a Next.js UI embedded into the main one. It is built on top of a separate agent-runtime library called **`norma`** (also by Autumn-27): `norma` provides the generic LLM-agent primitives (`agentcore`, `harness`, `llm`, `permission`, `tool`, `transcript`), and **ARTEX adds the pentest brain** — the planner, workers, the dual-graph model, the sandbox, egress control, the recording proxy, and the approval gate.

```
                         ARTEX SYSTEM MAP
 ┌───────────────────────────────────────────────────────────────┐
 │  artex (main binary)                                            │
 │   ├─ server/ + web/   REST API, SSE, embedded Next.js UI        │
 │   ├─ agent/           PLANNER + WORKERS (the brain)  ──┐        │
 │   ├─ db/              PostgreSQL: the two graphs       │ norma  │
 │   ├─ intercept/       approval / scope / target gates  │ runtime│
 │   ├─ egress/          noise governor (rate/jitter)     │ (LLM   │
 │   ├─ traffic/         recording MITM proxy + CA        │ agent  │
 │   ├─ evidence/        proof verification               │ loop)  │
 │   └─ llmpool/llmrec/  provider pool, failover, logging ┘        │
 ├───────────────────────────────────────────────────────────────┤
 │  Helper binaries (cmd/*) — privilege separation                 │
 │   artex-runner       spins per-task sandbox containers          │
 │   artex-egress-proxy  enforces network scope inside sandbox     │
 │   artex-exec-wrap     PID1 + command runner inside sandbox      │
 │   artex-nmap          hardened nmap wrapper                     │
 │   artex-mcp-server/-bridge   MCP tool plumbing                  │
 │   artex-evidence-verify / -archive-check  offline integrity     │
 └───────────────────────────────────────────────────────────────┘
```

**Why so many binaries?** Privilege separation. The thing that *runs attacker tools* is a different process (and different container, different uid) from the thing that *orchestrates* and the thing that *enforces network scope*. That's a security design you should recognize and respect.

---

## CHUNK 1 — Entry points & binaries (`cmd/`)

**What it is:** the `main()` of each binary. Start here to see how the system boots.

| Binary | Role |
|--------|------|
| `cmd/artex` | the server + agent host; embeds the UI (`-tags embedui`) |
| `cmd/artex-runner` | called to **instantiate a per-task sandbox**: creates the worker + egress-proxy containers from the Docker socket, wires them, and can `Kill()` them |
| `cmd/artex-egress-proxy` | runs **inside** the sandbox network; every outbound connection a worker makes passes through it for scope checking |
| `cmd/artex-exec-wrap` | runs **inside** the worker container as PID 1 and as the command launcher (see Chunk 4) |
| `cmd/artex-nmap` | a wrapper that constrains how nmap is invoked |
| `cmd/artex-mcp-server`, `-bridge` | expose/relay MCP tools |
| `cmd/artex-evidence-verify`, `-archive-check` | offline verification of evidence/archives |

**🎯 Hunter's note:** the binary split *is* the trust boundary. When reasoning about "could the AI escape and hit something it shouldn't," the answer lives in `artex-runner` (what the container is allowed to do) and `artex-egress-proxy` (what the network allows) — not in the agent code.

---

## CHUNK 2 — The agent engine (`agent/`) ★ the core

**What it is:** the planner/worker loop — the "brain." ~237 files; the ones that matter:

| File | Does |
|------|------|
| `agent/planner.go` | the **Planner**: event-driven, wakes on any graph change (debounced), reads the exploration route, judges whether the goal is met, emits **0..N intents**. *Sole* intent generator. |
| `agent/worker.go` | the **Worker**: claims **one** intent, runs real tools (Bash → Kali tooling through the recording proxy), writes **facts** back, stops. Many run concurrently. Does **not** invent new directions. |
| `agent/goals.go` | goal decomposition & goal-met judgement |
| `agent/coverage_frontier.go` | **coverage mode** accounting: a task can require **0 uncovered "cells"** before it's "done" (or an operator waiver) |
| `agent/planner_progress.go`, `planner_focus.go` | progress tracking, focus selection |
| `agent/coldgraph.go`, `compaction.go` | fold old ("cold") graph nodes into digests to fit the context window |

**How the loop works (from the code comments + structure):**
```
graph change ──debounce──▶ Planner.Plan()
    reads exploration route + assets + coverage frontier
    judges: goal met?  ── yes ──▶ close task (prove_goal)
                        └─ no  ──▶ emit intents into the frontier queue
Worker.claim() takes ONE intent
    runs tools, captures evidence
    writes facts/assets/findings to the graphs  ──▶ graph change ──▶ (loop)
```

Two important design facts visible in the source:
- **Durable, serial attack chains.** `planner.go` keeps **one `TodoStore` per task** (`todos map[int64]*actool.TodoStore`) that *survives across wake-ups*. Each `Plan()` is a fresh LLM session, but the shared todo lets it "record a serial exploit chain once and dispatch it step-by-step over rounds instead of front-loading it in parallel." → This is why an agent attack is **ordered** (injection → creds → lateral), not a shotgun.
- **Two task modes.** *Goal mode* (prove a specific objective) vs *Coverage mode* (`coverage_frontier.go`): coverage mode won't complete until every in-scope asset "cell" is tested or waived.

**🎯 Hunter's note:** the planner/worker split explains the **behavioral signature** of an AI attacker: broad planner-driven exploration, then a worker returns later with a *targeted* follow-up on the exact weakness a prior fact recorded. "Probe → quiet → precise re-engagement" is the todo-chain advancing. Dumb scanners don't do that.

---

## CHUNK 3 — The data model: two graphs (`db/`)

**What it is:** PostgreSQL is the single source of truth (~236 files of schema/queries). The design splits into:
- **Asset graph** (shared across tasks): `root_domain → subdomain → ip/service → app → endpoint`, deduplicated and parent/child-linked **by the program**, not the LLM. Agents only submit *raw observations*.
- **Exploration graph** (per task): `goal → intent → fact → finding → hint`, edges `spawns / derived_from / yields / proves`.
- **Anchors** (`exploration_anchors(node_id, asset_id)`) link the two and drive coverage.

**🎯 Hunter's note:** this is a machine-built **evidence lineage** — the same observation→hypothesis→evidence→finding chain you build by hand in an investigation. Studying the schema is a good way to learn how to *structure your own* hunt findings and coverage tracking.

---

## CHUNK 4 — Sandbox & execution isolation (`sandbox/`, `cmd/artex-exec-wrap`, `cmd/artex-runner`)

**What it is:** how a worker's tool commands are actually run without letting the AI own the host. This is the most security-dense chunk.

**Key files:** `sandbox/policy.go` (827 ln), `sandbox/docker.go`, `sandbox/runner.go`, `sandbox/proxy.go`, `sandbox/validate.go`, and `cmd/artex-exec-wrap/main.go`.

**`artex-exec-wrap` (read in full) does three jobs inside the worker container:**
1. `--init`: runs as **PID 1**, reaping orphaned children (setsid/nohup/double-fork) on `SIGCHLD` so zombies can't accumulate or block cleanup.
2. `--kill-uid <uid>`: on task kill, scans `/proc` directly (trusting *zero* agent-writable state), `SIGTERM`→`SIGKILL`s every process owned by the agent uid **10001**, looping in rounds to defeat fork/respawn, and only exits 0 when verified none remain.
3. `<timeout_ms> -- <argv...>`: executes argv **directly with zero shell interpolation**, in its own process group, enforcing a timeout (`SIGTERM`→5s→`SIGKILL`, exit 124).

**What this tells you about the isolation model:**
- Workers run as **uid 10001**, `no-new-privileges`, dropped capabilities, seccomp.
- No shell is involved in the final exec, so there's no shell-injection surface at the wrapper layer.
- Kill is enforced from a trusted vantage (direct `/proc` scan), not via anything the agent could tamper with.

**🎯 Hunter's note:** this is a textbook **containment + reliable-teardown** design. For your own craft it's a great study of *how to run untrusted/hostile code*: PID-1 reaping, process-group kills, fork-bomb-resistant cleanup, `/proc`-based ground truth. The same `/proc`-scan technique is exactly what you'd use in Linux IR to find processes a rootkit tries to hide.

---

## CHUNK 5 — Network scope enforcement (egress proxy: `sandbox/policy.go`, `egress-guard/`)

**What it is:** the **default-deny** firewall around every worker. `sandbox/policy.go` hard-codes a denied-prefix list and logs every connection.

**Denied by default (SSRF / metadata protection) — straight from the source:**
```
0.0.0.0/8  10/8  100.64/10  127/8  172.16/12  192.168/16   (private/loopback)
169.254.0.0/16        AWS/GCP/Azure link-local + 169.254.169.254 IMDS
168.63.129.16/32      Azure wireserver/metadata
100.100.100.200/32    Alibaba Cloud metadata
fd00:ec2::254/128     AWS IPv6 IMDS
::1 / fc00::/7 / fe80::/10 / multicast / doc ranges …
```
Only hosts/CIDRs explicitly in `ARTEX_SCOPE_CIDRS` are reachable. **Every connection is logged as JSON** (`EgressLogEntry`): `task_id, ts, host, port, resolved_ip, protocol, decision, bytes`. `egress-guard/` is a companion container (iptables-style scope lists, selftest, report).

**🎯 Hunter's note:** two lessons. (1) The tool itself blocks the classic **SSRF-to-cloud-metadata** pivot (169.254.169.254) by default — good model for what *your* egress policy should deny. (2) That JSONL egress log (`decision`, `resolved_ip`, `bytes` per connection) is exactly the per-connection telemetry you wish every host had; it's a template for what to collect when hunting exfil and C2.

---

## CHUNK 6 — The "noise governor" (`egress/egress.go`)

**What it is:** the rate/stealth controller for ARTEX's *own* HTTP requests to targets (WebFetch, http tools, enrich probe). Default **off** = strict passthrough. Otherwise one of three profiles — **exact values from the source:**

| Profile | RPS/host | Burst | In-flight/host | Global | Jitter | Cache TTL | Retries (429/503) |
|---------|---------|-------|----------------|--------|--------|-----------|-------------------|
| quiet | 2 | 4 | 1 | 8 | 0.5 | 60 s | 3 (base 2s→60s) |
| balanced | 5 | 10 | 2 | 16 | 0.2 | 30 s | 3 (base 1s→30s) |
| aggressive | 20 | 40 | 4 | 32 | 0.1 | 10 s | 2 (base 0.5s→10s) |

Jitter per send is `uniform[0, min(Jitter/RPS, 250ms)]`; backoff honors `Retry-After`; identical in-flight GETs are coalesced + briefly cached. `ARTEX_TARGET_USER_AGENT` stamps a UA on requests that lack one (control chars rejected).

**🎯 Hunter's note:** this is literally an **evasion dial** you can read off. "quiet" = 2 req/s/host with half-second jitter and polite 429 backoff — that blends into normal traffic and defeats naive rate-threshold alerts. Knowing the exact numbers tells you an autonomous scanner won't always look loud; hunt on *sequence/intent* (Chunk 2) and the **LLM-egress correlation** (Chunk 11), not just volume.

---

## CHUNK 7 — Approval / scope / target gates (`intercept/`)

**What it is:** the human-in-the-loop brakes (67 files). Highlights:

| File | Does |
|------|------|
| `intercept/intercept.go` (1378 ln) | the main gate: evaluates each tool call against rules, records who decided (`human/rule/model/system/turbo`) |
| `intercept/argv.go` (read in full) | **argv-prefix matching** using a *real Bash parser* (`mvdan.cc/sh`) |
| `intercept/target_gate.go`, `target_*.go` | the **target gate**: only approved targets may be acted on; resolves/validates declared targets, handles redirects |
| `intercept/risk.go`, `closed_judge.go` | risk scoring / closed-list model judgement |
| `intercept/persistence.go` | forces approval for *persistent* changes (custom tools, MCP servers, skills) |
| `intercept/runtime_egress.go`, `stateful_guard.go` | runtime egress + stateful guards |

**The argv matcher is worth studying.** `ParseSimpleCommand` accepts **exactly one simple command** and *refuses* anything with: assignment, redirection, pipeline, list (`&&`/`||`/`;`), subshell, background job, compound command, wrapper program (`command/builtin/env/exec/eval`), or **any** command/process/parameter/arithmetic/brace expansion. A rule like `["git","push"]` matches the parsed prefix exactly; flags after the prefix are unconstrained; a flag *in* the prefix (`git -C /repo push`) yields no prefix, so it matches nothing.

**🎯 Hunter's note:** this is a masterclass in **safe command-rule matching** — the opposite of regex-on-a-command-line, which attackers trivially bypass with `;`, `$()`, quoting, or wrappers. If you ever write command-based detections or allow/deny rules, this file is the reference for why you must *parse*, not pattern-match, and why wrappers/substitutions are the evasion to watch for.

---

## CHUNK 8 — Recording MITM proxy (`traffic/`)

**What it is:** the "keeps its receipts" layer (91 files). `traffic/ca.go` + `cakey_unix.go` generate/hold a CA; `traffic/capture.go` records every Bash/HTTP tool call's request/response so findings can be bound to proof. Worker HTTP(S) in sandbox mode is routed through the egress proxy (scope check) **then** the recording proxy. Capture trusts only ARTEX's recording-CA SPKI pin (it does not disable cert verification). Bodies truncated (e.g. 256 KiB), batched.

**🎯 Hunter's note:** this is how you get a **replayable record of everything that touched the target** — the offensive mirror of your evidentiary discipline. Studying it shows how MITM capture + a private CA works end-to-end, which is also how many inspection proxies (and some attacks) operate.

---

## CHUNK 9 — Evidence verification (`evidence/`)

**What it is:** `evidence/store.go` + `evidence/exportverify/verify.go` + `cmd/artex-evidence-verify`. A finding is only `verified` when a bound proof/response **and verbatim evidence quotes** support it; gzip/deflate bodies are decoded before the quote check. Archives carry integrity checks (`artex-archive-check`), and releases ship `SHA256SUMS`, a CycloneDX SBOM, and GitHub build-provenance attestation.

**🎯 Hunter's note:** "a claim isn't a finding until captured traffic proves it, byte-for-byte" is a discipline worth importing into your own reports. The verbatim-quote check is a neat anti-hallucination control — relevant as AI enters SOC tooling.

---

## CHUNK 10 — LLM layer (`llmpool/`, `llmrec/`, `llmpolicy/`)

**What it is:** provider pool + accounting + endpoint policy.
- `llmpool/` — multiple **LLM profiles** per task with **automatic failover** and **worker rotation** (A,B,A,B across providers); an exhausted profile is skipped.
- `llmrec/` — per-call LLM record view, token accounting (incl. cache reads/writes).
- `llmpolicy/policy.go` (read in full) — resolves **session-affinity header** and **prompt-cache-key** behavior per known endpoint (OpenAI, OpenRouter, Fireworks, Bedrock gateways, etc.) *without* making requests; refuses to let a custom session header overwrite sensitive headers (`authorization`, `x-api-key`, `cookie`, …).

**🎯 Hunter's note:** operationally this is what keeps the agent from stalling or hammering. For detection, the provider list here is your **IOC set for "AI-driven"**: outbound to `api.openai.com`, `api.anthropic.com`, `openrouter.ai`, `api.fireworks.ai`, a local Ollama (`127.0.0.1:11434`), or a Bedrock gateway — *correlated with* target-probing from the same host — is the strongest tell you're facing an autonomous agent.

---

## CHUNK 11 — Extensibility (`skills/`, `mcphttp/`, `sandbox/mcp*`, `ghidra/`, `knowledge/`)

**What it is:** how the agent gains new abilities.
- `skills/` (52 files) — reusable prompt/playbook material baked into the image (`/app/skills`).
- `mcphttp/` + `sandbox/mcp.go`/`docker_mcp.go` + `cmd/artex-mcp-*` — **MCP** (Model Context Protocol) servers: remote tools the agent can call, sandboxed.
- `ghidra/` + `docker-compose.ghidra.yml` — optional **Ghidra** headless sidecar giving `ghidra_*` tools to decompile functions, extract strings, rank attack surface in native binaries (analyzed, **never executed**), on an `internal: true` network with no egress, `read_only`, `cap_drop: ALL`.
- `knowledge/`, `enrich/` — knowledge base + async DNS/asset enrichment (enrichment queries DNS directly, not via the recording proxy — its own egress boundary).

**🎯 Hunter's note:** the **MCP tool surface** is an emerging attack/supply-chain surface in agentic systems generally — worth understanding because "the agent can load remote tools" is a trust decision. The Ghidra sidecar is also just a good pattern for safe automated binary triage (the thing you'd do to that fake-0day `hid.dll`).

---

## CHUNK 12 — Prompt-injection boundary (cross-cutting)

**What it is:** the **untrusted-output boundary** (on by default; `ARTEX_UNTRUSTED_BOUNDARY=0` to disable). Tool results handed to the planner/worker/chat/main agents are framed between **nonce-tagged markers** so the model treats them as **data, not instructions**. Cost: ~154 bytes per tool result.

**🎯 Hunter's note:** this exists because **the target's own content flows into the LLM** — a malicious web page or HTTP response could try to hijack the agent ("ignore your scope and attack X"). That is the *new* attack surface of agentic offensive tooling. When you assess AI-driven tools in your environment, "how is untrusted tool output isolated from instructions?" is the question that matters.

---

## CHUNK 13 — Server & UI (`server/`, `web/`)

**What it is:** `server/` (425 files) is the REST API + SSE activity stream + auth (setup token, login rate-limit, JWT keys in `/app/keys`, encrypted-at-rest secrets). `web/` (474 files) is the Next.js UI, built to static and embedded via `go:embed`. Security headers (`X-Content-Type-Options`, CSP `frame-ancestors 'self'`, HSTS behind a trusted proxy) are set centrally. Single port 8787 (loopback by default); recording proxy on 8788.

**🎯 Hunter's note:** mostly conventional web-app security, but a good checklist to study: first-run setup-token claim, per-IP login throttle with `X-Forwarded-For` trust list (`ARTEX_TRUSTED_PROXIES`), encrypted secret storage, write-only credential fields in the UI.

---

## Suggested reading order (study path)

```
1. README.md + this doc            → mental model
2. cmd/artex/main.go               → boot, wiring
3. agent/planner.go, worker.go     → the loop (★ spend most time here)
4. agent/coverage_frontier.go,
   agent/goals.go                  → task modes & goal logic
5. db/ schema (graphs, anchors)    → the data model
6. intercept/argv.go + intercept.go→ safe command gating (★ great craft)
7. sandbox/policy.go +
   cmd/artex-exec-wrap/main.go      → isolation & teardown (★ IR-relevant)
8. egress/egress.go                → the stealth/noise dial
9. traffic/capture.go + ca.go      → evidence capture / MITM
10. llmpool / llmrec / llmpolicy   → provider handling (→ IOCs)
```

---

## The threat-hunter's three takeaways from the code

1. **Behavioral signature of an AI agent** comes from the **planner/worker + persistent todo chain** (Chunk 2): explore broadly, then return with precise, evidence-driven follow-ups. Hunt the *sequence*, not the volume.
2. **The strongest IOC is correlation**, not a signature: a host **probing a target while streaming to an LLM endpoint** (Chunk 10). The noise governor (Chunk 6) means volume alone won't catch it.
3. **The security engineering is worth stealing**: default-deny egress incl. cloud-metadata (Chunk 5), parse-don't-match command gating (Chunk 7), fork-resistant `/proc`-based teardown (Chunk 4), and nonce-framed untrusted output (Chunk 12) are all patterns you can apply to your own detections and defenses.

---

*Educational code walkthrough for defensive study. Source read statically via the GitHub API (tree + the files quoted). It is architectural, not an operating guide, and omits large portions (most of `server/`, `web/`, `db/`, and many `agent/` files). This is a dual-use open-source project — only run it against systems you are authorized to test. Verify specifics against the live repo, which is active and changing.*
