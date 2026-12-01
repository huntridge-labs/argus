# MUMPS / M language scanner (`mumps`)

Open-source SAST for the MUMPS / M language (VistA, YottaDB, GT.M, FileMan), built for federal and healthcare teams whose procurement rules exclude closed-source MUMPS SAST. It parses code with [`janus-llm/tree-sitter-mumps`](https://github.com/janus-llm/tree-sitter-mumps) (Apache-2.0, MITRE Public Release 23-4084), pinned at `345f3fb2`.

| | |
|---|---|
| **Run it** | `argus scan mumps --path ./routines` |
| **Files** | `.m` (Caché `.mac` / `.int` arrive in Phase 2 with ObjectScript dialect support) |
| **Severities** | INFO, LOW, MEDIUM, HIGH, CRITICAL |
| **Rules** | 7 security rules (M001–M007) and 21 diagnostics (M101–M102, M201–M219). Five are off by default. |
| **Needs** | Docker (the default), or a locally compiled grammar. See [Installation](#installation). |
| **Secrets** | M004 literals are redacted before the finding is built. See [Secret redaction](#secret-redaction). |

[Back to the scanner reference](../scanners.md)

## Rules

| Rule | Title | Severity | CWE |
|------|-------|----------|-----|
| `M001` | XECUTE of tainted expression | HIGH | CWE-95 |
| `M002` | Expression indirection (`@(...)`) of a tainted value | HIGH | CWE-94 |
| `M003` | OPEN / USE of tainted device (PIPE=CRITICAL, socket=HIGH, file/generic=MEDIUM) | CRITICAL–MEDIUM | CWE-78 |
| `M004` | Hard-coded credential in MUMPS global | CRITICAL | CWE-798 |
| `M005` | DO of READ-tainted indirection (dynamic routine dispatch) | CRITICAL | CWE-95 |
| `M006` | Tainted argument to external (`$&` / `$ZF`) call (exec helper=CRITICAL) | CRITICAL/HIGH | CWE-78 |
| `M007` | Tainted source loaded/compiled as code (ZLINK / ZINSERT / ZCOMPILE) | HIGH | CWE-95 |
| `M101` | Duplicate label declared in routine | INFO | n/a |
| `M102` | Unreachable code after unconditional QUIT / HALT | INFO | n/a |
| `M201` | DO / GOTO to undeclared label | INFO | n/a |
| `M202` | Routine name does not match filename | INFO | n/a |
| `M203` | Local variable read before it was defined | INFO | n/a (off by default) |
| `M204` | Local variable declared (NEW/READ) but never read | INFO | n/a |
| `M205` | Label body falls through into the following label | INFO | n/a (off by default) |
| `M206` | KILL of an entire global tree (no subscript) | INFO | n/a |
| `M207` | Bare KILL command deletes every local variable | INFO | n/a |
| `M208` | Bare NEW command stacks every local variable | INFO | n/a |
| `M209` | Call passes more arguments than the entry declares | MEDIUM | n/a |
| `M210` | Duplicate variable in a single NEW argument list | LOW | n/a |
| `M211` | Scratch global (`^TMP`/`^UTILITY`) written without `$J` | INFO | CWE-362 |
| `M212` | Argumentless FOR with no loop exit (infinite loop) | HIGH | CWE-835 |
| `M213` | QUIT with an argument inside a FOR loop | MEDIUM | n/a |
| `M214` | Naked global reference (`^(sub)`) | INFO | n/a (off by default) |
| `M215` | Non-portable Z-command (`ZSYSTEM`/`ZGOTO`/…) | LOW | n/a |
| `M216` | Non-portable `$Z` intrinsic function | INFO | n/a (off by default) |
| `M217` | Non-portable `$Z` special variable | INFO | n/a (off by default) |
| `M218` | Executable code on the routine label (first) line | LOW | n/a |
| `M219` | Source line exceeds the SAC 245-char limit | LOW | n/a |

The security rules cover the MUMPS-specific code-injection sinks: XECUTE (M001), expression indirection (M002), OPEN/USE device arguments (M003), dynamic routine dispatch (M005), external `$&` / `$ZF` calls (M006), and source load/compile via ZLINK/ZINSERT (M007), plus data-at-rest credential leaks (M004). Together they exceed the public mHawk taint-sink surface for intra-procedural detection. The diagnostic rules (M101–M102, M201–M219) cover structural, control-flow (infinite FOR, value-QUIT-in-FOR), def-use, call-arity, scratch-global concurrency, VistA SAC, and portability checks: 21 diagnostics toward mHawk's ~32.

Rules marked *off by default* (M203, M205, M214, M216, M217) are opt-in via `rules.<id>.enabled: true`. They are idiomatic in legacy VistA (naked refs, fallthrough), portability-inventory only, or, for M203 (read-before-def), too sensitive to the grammar's misparse of complex routines for an unattended default. M002, M201 and M204 used to be off for being false-positive-dominant at scale; the [precision work](#precision) made them trustworthy enough to ship on.

## Precision

<details>
<summary><strong>How the default profile was validated</strong></summary>

The default profile is tuned so a clean codebase stays quiet and a real one yields actionable signal rather than a wall of noise. It was validated against **six real MUMPS projects totalling 1,162 routines** (a utility library, a MUMPS web server, two YottaDB projects, and the VistA **Kernel** and Programmer Environment), with every distinct finding class adjudicated against the real source. The Kernel exercises signon, device handling, `$ZF` callouts and the XECUTE-driven menu system.

The default profile produces **234 findings across all 1,162 routines, down from 1,628 before precision tuning** (85 security findings: 34 CRITICAL, 18 HIGH). The genuine security signal is preserved: real shell-injection sinks in the Kernel (`OPEN "lsof"/"kill"/"ps":(shell=…:command=<tainted>)`, `$ZF(-1,…)` with a tainted command) are caught by M003/M006, READ→XECUTE injection by M001, expression indirection by M002, and code-load injection by M007.

Three rules previously off by default are now precise enough to ship on, each validated by a corpus re-run showing the false positives gone:

- **M002** is position-aware. It fires only on the `@(<expr>)` expression form in a value position. Name/glvn indirection like `S @X=…` and `@X@(sub)`, and X/D/G dispatch owned by M001/M005, are suppressed (52→0 false positives on the Kernel).
- **M201** uses a text-scanned column-0 label index plus call-graph cross-routine resolution (48→0).
- **M204** treats a NEW-scoped variable as live whenever the file makes any `^ROUTINE` call that could inherit it via implicit-`NEW` (832→6, all genuine dead declarations).

Taint sanitization is **flow-sensitive**. A charset pattern-match guard (`I X?1A.7AN`) or numeric coercion (`S N=+X`) clears a value, but a charset guard cleans only sinks that follow it in the same label body. So a validation gap on a *different* entry path still fires; it surfaced a real cross-entry expression injection that the earlier flow-insensitive version hid.

</details>

<details>
<summary><strong>Known limitations</strong></summary>

**On-by-default rules with a residual false-positive fraction** (refinements tracked):

- **M003** doesn't yet distinguish socket/`|TCP|` and plain-file OPENs from shell `|PIPE|` command devices (only the latter is true command injection).
- **M005** still flags some by-design menu-driver dispatch beyond the `$TEXT`-table form already suppressed.
- **M202** suppresses `%`-routine platform-variant families but not every multi-platform naming convention.
- **M211** treats only literal `$J` (not a job-id-bearing subscript such as `JOB`) as process-private.

Tune per-finding severity or disable a rule through the [configuration](#configuration) if any is noisy on your codebase.

**Cross-file request dispatch (Phase 1).** Web-framework request routing where the handler is selected across files (`do @ROUTINE` driven by a URL map, or `X %WCALL` reached through `$$RPC^XWBPRS()`) needs inter-procedural array-flow that the one-hop `interprocedural.enabled` pass doesn't model yet, so those dispatch sinks aren't flagged by default. The roadmap's multi-hop / return-value taint work closes this. Until then, extend `taint_sources.patterns` with your framework's request global to surface the intra-file part of those chains.

**Taint scope.** Phase 1 taint *detection* is intra-file. Recognized taint sources are `READ` (terminal input), `$ZARGV` (YottaDB / GT.M process arguments), and the HTTP context globals `^%CGI`, `^%REQUEST`, `^%session`. The collector is shared by M001 / M002 / M003 / M005 / M006, so every taint-sink rule sees the same source surface. The **inter-procedural call graph** is built on every multi-file scan (`argus/scanners/mumps/callgraph.py`); M001 findings carry an `inter_procedural_callers` metadata list naming the routines that reach the sink. **One-hop taint propagation** across that graph is opt-in via `interprocedural.enabled`: a tainted actual argument flows into the callee's formal parameter (recursion-safe monotone worklist, capped by `max_depth`). Deeper multi-hop propagation, return-value taint and per-finding provenance remain on the roadmap.

</details>

## Configuration

```yaml
scanners:
  mumps:
    path: ./routines
reporting:
  formats: [terminal, sarif]
  severity_threshold: high
```

<details>
<summary><strong>All per-scanner keys</strong></summary>

- `extensions`: file extensions to scan (defaults to `[".m"]`).
- `profile`: a rule preset, set in config or on the CLI. `security-only` (just the M00x security rules), `lint-only` (just the diagnostics), `strict` (every rule, including the off-by-default ones), or `default`. An explicit `rules.<id>.enabled` always overrides the profile.
- `rules.<id>.enabled`: turn one rule on or off. **M203, M205, M214, M216 and M217 ship off.** M203 (read-before-def) is the noisiest rule on real code; enable it for a deliberate implicit-declaration audit. M205 (label fallthrough) is off because top-to-bottom fallthrough between labels is the intended idiom in old-style linear VistA routines (it was ~69% false-positive on the VistA Kernel). M214/M216/M217 are portability-inventory checks, opt-in for migration audits.
- `rules.<id>.severity`: per-rule severity override (`critical` / `high` / `medium` / `low` / `info`). Replaces the rule's baseline severity; per-finding precision such as M003's PIPE bump to CRITICAL is kept.
- `rules.M202.ignore_patterns`: regex list of routine-name families to exclude from the filename-mismatch check.
- `taint_sources.patterns`: regex strings appended to the built-in taint sources. Any assignment whose right-hand side matches taints its left-hand side. Use it for site-specific intrinsics or HTTP globals beyond `READ` / `$ZARGV` / `^%CGI` / `^%REQUEST` / `^%session`.
- `taint_sources.formals_untrusted`: **attack-surface audit mode** (default off). Seeds every entry-label formal parameter as untrusted, so a sink fed by a parameter whose taint comes from a *caller* (for example `DEL(FILE) … S RC=$ZF(-1,"rm "_FILE)`) still fires. It is far noisier: on the VistA Kernel it surfaces ~200 more parameter-derived sinks than the default. Turn it on for a deliberate boundary-input audit; it's the practical recall lever for the formal-argument and multi-hop sinks the default intra-file model doesn't chase.
- `sanitizers`: function / intrinsic names that *remove* taint. A variable assigned from an expression that calls one of these is clean for every taint-aware rule.
- `interprocedural.enabled` / `interprocedural.max_depth`: opt in to one-hop cross-routine taint propagation (default off; `max_depth` defaults to 1). A tainted actual argument passed to `LABEL^ROUTINE(...)` taints the callee's matching formal, so the callee's sinks fire. Helps on parameter-passing code; codebases using the classic shared-scratch-variable convention (much of legacy VistA) see little extra signal.
- `known_external_vars`: variable names treated as externally defined or read (extends the built-in VistA / FileMan / Kernel allowlist used by M003 / M203 / M204).
- `flag_generic_indirection`: when `true`, M002 also emits an INFO advisory for indirection of a *non-tainted*, non-constant expression (default `false`). For audit and modernization sweeps; it never counts toward a severity gate.
- `scratch_globals`: shared scratch globals that must be `$J`-subscripted for M211 (default `["^TMP", "^UTILITY"]`).
- `max_line_length`: SAC line-length limit for M219 (default 245).
- **Inline suppression:** a `;argus:ignore` comment silences every finding on its line and the line below; `;argus:ignore[M002]` or `;argus:ignore[M002,M211]` silences only the listed rules. Suppressions are counted in `metadata.suppressed`, never dropped silently.

```yaml
scanners:
  mumps:
    taint_sources:
      patterns:
        - "\\$ZIO\\b"             # YottaDB pending input
        - "\\^MyApp\\.input\\b"   # site-specific HTTP global
    sanitizers:
      - "$$ESCAPE^HTML"           # output-encoder
      - "$$VALIDATE^INPUT"        # input-validator
    rules:
      M203:
        enabled: true             # opt in to read-before-def audit (off by default)
      M001:
        severity: critical        # promote XECUTE in this codebase
      M205:
        enabled: true             # opt in (off by default)
      M202:
        enabled: false            # silence a rule entirely
```

</details>

## Installation

The scanner needs a compiled `mumps.so` shared library. The `scanner-mumps` container image (built from `docker/Dockerfile.mumps`) bundles a prebuilt grammar at `/opt/argus/grammars/mumps.so`, so the container path needs no local toolchain.

1. **Container, via the SDK (recommended).** With Docker available, the engine pulls and runs the image; no grammar build.
   ```bash
   pip install 'argus-security[mumps]'
   argus scan mumps --path ./routines
   ```

2. **Container, directly.** No Python or Argus install at all.
   ```bash
   docker run --rm -v "$PWD:/workspace:ro" \
     ghcr.io/huntridge-labs/argus/scanner-mumps:1.15.2-rc.0 \
     scan mumps --path /workspace
   ```

3. **Local execution.** Runs in-process; compile the grammar once (needs a C compiler and git).
   ```bash
   pip install 'argus-security[mumps]'
   ./scripts/build-mumps-grammar.sh
   # Drops mumps.so at ~/.cache/argus/grammars/
   argus scan mumps --path ./routines   # backend: local, or no Docker present
   ```

The `ARGUS_MUMPS_GRAMMAR` environment variable overrides the grammar lookup path when a CI pipeline pins a custom build.

## Secret redaction

For M004 (hard-coded credentials), the matched literal is replaced with the redaction placeholder before the finding is built, and `Finding.__post_init__` runs the pattern-based redactor as a second pass. The literal never reaches a reporter, an export or the MCP server. The integration test `test_literal_value_is_redacted` enforces this.
