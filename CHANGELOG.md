# Changelog

All notable changes to QuantmLayer are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project
uses [semantic versioning](https://semver.org/spec/v2.0.0.html).

Each release's full notes are on the
[releases page](https://github.com/quantmlayer/quantmlayer/releases).

Install or upgrade — the same command resolves the latest release:

```
curl -fsSL https://raw.githubusercontent.com/quantmlayer/quantmlayer/main/scripts/install.sh | sh
```

## [0.6.0]

Answering one question properly: what did this agent actually do?

### Added

- **Process trees with egress attribution.** `ql audit export` renders what ran
  under what, and what each process reached. Endpoints attach to the process
  that opened them: in observe mode the tracer holds the pid at the `connect`
  syscall, and in enforce mode a kernel hook records
  `(namespace, source port) → process` which the broker resolves at decision
  time, while the connection is live. Validated under a real `npm install`:
  508 of 508 connections attributed, none misattributed.
- **Attribution follows the running image, not just the pid.** Failed `PATH`
  search execs render as `PATH miss` and own nothing; shell `exec` replacing an
  image in place is ordered by observation sequence rather than timestamp.
- **Threads are attributed to their process** — a resolver thread's DNS lookup
  appears under `curl`, not under whatever spawned it.
- **Endpoints carry protocol and outcome.** `udp …:0` is a source-address
  lookup that sends nothing; `tcp …:443` is a session. Refused connections are
  annotated with their errno, and a broker denial never merges with an allow to
  the same endpoint.
- **Absences are stated.** A connection whose owner cannot be determined renders
  as unattributed rather than attached to a neighbour, and a run with no
  attribution says so.
- **`process-tree.html` in export bundles** — the same tree, expandable and
  colour-coded by verdict, fully self-contained with no CDN or external fonts.
  Both renderings derive from one structure, so the page a reader opens and the
  file they verify cannot disagree. Agent-chosen strings are escaped.

### Fixed

- `--help` works on every subcommand. `ql audit export` and `ql token delegate`
  previously answered "unexpected argument".

### Notes

Enforce-mode attribution requires BPF and is Tier-1 only. It does not require
`exec.enforce` — which process opened a socket is a separate question from
whether a binary was approved. The tree is a view, not evidence; the bundle's
evidence remains the hash-chained log that `verify.py` checks independently.

## [0.5.0]

Understanding and bounding what an agent did, after the walls have done their
work.

### Added

- **Process trees in audit exports.** The Tier-1 exec wall records each
  process's real parent in-kernel at exec time, and `ql audit export` renders
  `process-tree.md`. `real_parent` is used rather than `parent`, so a process
  being debugged is not attributed to its debugger. Tier-2 logs carry no parent
  data and list flat, saying so, rather than implying parentage was observed.
- **Cascading capability attenuation** — `ql token delegate` hands a sub-agent
  less authority than the parent holds. Narrowing intersects with the parent's
  grant, so requesting authority nobody upstream held yields nothing rather than
  an error. Children cannot outlive parents (an over-long expiry is clamped at
  issue), delegating requires the parent's signing key, and an unverifiable
  parent chain is refused before anything is minted.
- **OTLP export** — `ql audit export --format otlp` emits the audit window as an
  OTLP/HTTP logs document. Written directly rather than through the
  OpenTelemetry SDK, so there are no new dependencies and `ql` stays a single
  static binary. Denials export as `WARN`, not `ERROR`.
- `--token-chain` accepts a credential bundle directly, instead of requiring the
  chain array to be hand-extracted.

### Notes

A token governs what the broker admits from a client presenting it; it is not
containment. A sub-agent with a narrow token in a wide cell is as dangerous as
its cell. An exported copy is not tamper-evident, so every OTLP record carries
`quantmlayer.seq` and `quantmlayer.record_hash` to point back at the source log.

## [0.4.0]

Running a contained agent in CI, at the right width for each step.

### Added

- **Phase-scoped authority.** A `phases:` block narrows authority per step, so
  dependency install can reach the package registries while build and test reach
  nothing — which is where freshly downloaded code first executes. A phase can
  only narrow: every list is intersected with the base profile's, never added
  to, keeping the base profile an upper bound on the session.
- **Guarantee requirements.** A `requirements:` block states what a policy needs
  of the substrate (`exec_identity: content_hash`, `secret_visibility: absent`,
  `degradation: refuse`) rather than which platform it runs on. An unmet
  requirement prints what was asked for and what the host provides, then exits 1.
- **`ql run --ci`** writes machine-readable artifacts to predictable paths, emits
  denials as job annotations, and appends a summary table to the job. It adds no
  enforcement and does not fail a build on denials — a denial is what the agent
  attempted, not a failure. Gating on policy change remains `ql replay`'s job.
- **A composite GitHub Action** at `.github/actions/contain`, with a self-test
  asserting the artifacts, the verdict stream's coverage header, and that
  replaying against a tightened envelope exits 3.

### Changed

- Verdict streams open with a header declaring which walls were live, so
  covered-and-idle is distinguishable from not-covered. A live-but-idle wall now
  reports `0 allowed, 0 denied` instead of staying silent.
- The README's attack matrix is generated from `benchmark/RESULTS.md` and CI
  fails on drift. The hand-maintained test-count badge was removed rather than
  left to rot.

Both new profile fields are additive and absent by default — a profile written
for 0.3.1 behaves identically.

## [0.3.1]

### Fixed

- **`ql compile` was unreachable by the documented path.** There was no way to
  get a bundled agent profile out of the binary to compile against, and the
  result could not be used with `ql agent`. `ql agent export <name>` now writes a
  bundled profile to disk, and `ql agent <name> --profile <p.yaml>` works —
  `--agent` supplied two separable things (the profile source and the agent
  conveniences), and only the source conflicted with `--profile`.
- Verdict streams record which walls were live. A brokered run whose workload
  made no network calls was indistinguishable from a run with no broker, so
  `ql replay` could report "not brokered" when that was false.
- `ql agent export` and `ql compile --lockfile` were missing from `ql --help`;
  `ql replay` had no README mention.

### Added

- **`ql replay <verdicts.jsonl> --profile <proposed.yaml>`** — test a policy
  change against a recorded run, offline and deterministically, with no agent and
  no model call. Each axis reports PASS, FAIL, or UNKNOWN; UNKNOWN means the
  stream lacked the events to judge it and is never treated as a pass. FAIL fires
  only on regressions. Exits 3 on regression, for CI.
- `ql compile --lockfile <path>` pins an envelope to one lockfile, for repos
  whose root union is broader than the sub-project being contained.
- `ql agent` prints a one-line advisory when the workspace holds a lockfile.

## [0.3.0]

Two of these are fixes to things that were broken rather than features.
**0.2.0 audit logs undercount denials.**

### Fixed

- Package registries added to the goose profile; Go module proxy added to all
  nine agent profiles. The bundled goose profile shipped with no package
  registries, so the first `npm install` on a real project died at the broker.
- The broker reports one final decision per connection, after authorization, DNS
  resolution, and the resolved-IP check. Denials at resolution or at the
  rebinding check previously never reached the audit log and were misreported as
  allows.
- The broker survives package-manager connection storms: it raises its
  file-descriptor limit at start and backs off on exhaustion instead of
  hot-looping `accept`.

### Added

- `ql run --verdicts <file.jsonl>` — one JSON line per containment decision,
  written as it happens.
- End-of-run summary on enforced runs: allow/deny counts per wall, with denied
  targets named.
- `ql compile [<dir>]` — derives an egress allow-list from dependency lockfiles,
  bound to their content hashes. Domains come from a fixed per-ecosystem table,
  so lockfile contents can never introduce a host. `ql run` refuses to start if a
  pinned lockfile changed.
- `ql run --prune-provider` — narrows egress to the model provider the agent is
  configured to use.
- Benchmark rows for DNS rebinding (blocked) and interpreter-loaded mutable code
  (pending, with the reason documented).

## Earlier releases

0.2.0 and earlier predate this file. See the
[releases page](https://github.com/quantmlayer/quantmlayer/releases) for their
notes.

## Standing limitations

Carried across releases rather than repeated under each:

- `exec.enforce` ships `false` because digests are per-host. Run `ql learn` on
  your host to enable content-verified exec.
- The exec wall measures binaries at `execve`, not scripts an interpreter reads
  at `open` time.
- External npx MCP extensions need their own `ql learn`.
- Observe mode records endpoints as `ip:port` — the name is resolved and gone by
  the time `connect` is called, and resolution over a unix socket to a local
  resolver is not visible to it.

[0.6.0]: https://github.com/quantmlayer/quantmlayer/releases/tag/v0.6.0
[0.5.0]: https://github.com/quantmlayer/quantmlayer/releases/tag/v0.5.0
[0.4.0]: https://github.com/quantmlayer/quantmlayer/releases/tag/v0.4.0
[0.3.1]: https://github.com/quantmlayer/quantmlayer/releases/tag/v0.3.1
[0.3.0]: https://github.com/quantmlayer/quantmlayer/releases/tag/v0.3.0
