# Release Process — Correctover scan

The process every release of this package goes through. Written down so contributors know what "ready" means, and so we don't relearn the same lessons.

## 1. Source-of-truth reconciliation (before developing)

Reconcile local source against the npm registry and remote main **before** writing code, not at release time. Local source lagging the published package is a release-rollback incident, not a surprise.

## 2. Release gate (four layers, one pass)

- **L1** entry: dependencies resolve in a clean install
- **L2** behavior: test suite, including mutation cases (a forged payment credential must be rejected by the server — a test with no discriminating power is a false green)
- **L3** environment guards: build output **with stderr redirected** (redirected to a file and asserted, not streamed); artifact present in the tarball; version constant matches package.json (drift = ship-empty precursor); runs in a clean environment
- **L4** forensics on failure: full context captured (pack output, toolchain versions, last commits)

One pass, all layers. Three reds read three logs means the gate was configured wrong, not that CI is flaky.

## 3. Release surface (four external verifications)

| Step | Verification |
|---|---|
| `npm publish` | registry `dist-tags.latest` == version (poll the real condition, don't sleep-and-hope) |
| tag `npm-v*` | tag SHA == main HEAD; provenance workflow trigger includes the glob |
| GitHub Release | body composed as a JSON file (never heredoc with embedded backticks — they execute), read back anchor-by-anchor |
| Sigstore provenance | workflow conclusion read via API, not HEAD diff |

Machine-readable discovery (`.well-known/x402.json`) must stay consistent with what the CLI prints on 402.

## 4. End-to-end acceptance (stranger's machine)

Install → run → CTA → payment surface, every link executed for real. A 200 + HTML is not a working checkout.

## 5. Post-release

Failed paths get written back into this file. If a lesson is not in section 2 or 3, the release isn't done.
