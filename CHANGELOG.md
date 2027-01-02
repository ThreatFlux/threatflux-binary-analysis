# Changelog

All notable changes are documented here. This project follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

Versions 0.3.3 and 0.4.1 to 0.4.4 have no section here.
[GitHub Releases](https://github.com/ThreatFlux/threatflux-binary-analysis/releases)
has their notes.

## [Unreleased]

## [0.4.5] - 2027-01-01

### Added

- Added `Disassembler::with_endianness` for raw code bytes and
  `Disassembler::for_binary`, which takes the architecture and the instruction
  byte order from a parsed binary.

### Changed

- Raised the dependency requirements to `thiserror` 2.0.28 and `serde_json`
  1.0.158.

### Fixed

- Disassembly, control-flow graphs, and call graphs of big-endian MIPS,
  PowerPC, and ARM files decode big-endian instructions. They were always read
  as little-endian, which gave wrong or missing instructions without an error.
  ARM BE8 and AArch64 code stays little-endian, as their formats define.

## [0.4.0] - 2026-11-20

### Added

- Added the additive schema-v1 PE static-metadata report and one-parse enriched
  byte/parsed entry points. Reports bind the producer name/version, effective
  Cargo feature profile, whole-input SHA-256, schema revision, and frozen
  algorithm revision to typed outcomes for pefile-compatible imphash,
  SHA-256 Authenticode image hash, ordered Rich records, and bounded ordered
  resource leaves.
- Added deterministic benign PE32/PE32+ fixtures with pinned pefile and LIEF
  goldens, malformed/budget controls, PE-disabled behavior, and a
  deserialize-only compatibility reader that retains archived 0.3.x analysis
  while marking enrichment and provenance unknown.

### Changed

- Kept legacy `BinaryFile`, `BinaryAnalyzer`, `AnalysisResult`, public parser
  traits, and their serialized shapes unchanged. Only `StaticMetadataReport`
  is a persistable enriched projection; the convenience result deliberately
  does not implement `Serialize`, preventing section previews or instruction
  bytes from entering that report.

## [0.3.2] - 2026-11-12

### Changed

- Consolidated dependency updates onto the latest stable crate releases,
  including `zip` 9.0.5, `wasmparser` 0.262.0, `wat` 1.262.0, and `rstest`
  0.28.0, and refreshed the transitive lockfile.
- Updated the pinned Rust toolchain to 1.99.1, Cargo CI tools, and GitHub
  Actions pins while retaining the Rust 1.95.0 minimum supported version.
- Adapted JAR entry-name decoding to zip 9's fallible API and checked the
  unchecked code-section ranges exposed by wasmparser 0.262 before reporting
  section metadata.

## [0.3.1] - 2026-10-06

### Changed

- Upgraded the analysis backends to their latest stable releases: `zip` 0.6 to
  8.6, `wasmparser` 0.236 to 0.256, `petgraph` 0.6 to 0.8, `gimli` 0.31 to
  0.34, `addr2line` 0.24 to 0.27, and `capstone` 0.13 to 0.14. Every other
  requirement moved to its latest patch.
- `disasm-capstone` now names the architectures it builds: x86, x86-64, ARM,
  AArch64, MIPS, and PowerPC. Capstone 0.14 gates each architecture behind its
  own feature, and the previous `default-features = false` selection compiled
  no architecture at all.
- WebAssembly import parsing flattens the grouped import encoding that
  `wasmparser` 0.256 introduced, so compact imports are still reported
  individually.
- Releases publish to crates.io through trusted publishing: the release
  workflow exchanges a short-lived OIDC token in the `crates-io` environment,
  so no long-lived registry secret is stored. Auto Release now uses the
  ThreatFlux reusable workflow, and both release workflows accept a `dry_run`
  input. A release builds the library for Linux (gnu, musl, arm64), macOS, and
  Windows and attaches the `.crate` file, its checksum, and a CycloneDX SBOM.

### Fixed

- The README, API guide, migration guide, and security policy described 0.3.0
  as unpublished; it has been on crates.io since 2026-08-03.
- An automated release now starts `release.yml`. GitHub does not start
  workflows for pushes authored by `GITHUB_TOKEN`, so tag-triggered publishing
  never ran. Auto Release now cuts releases as the ThreatFlux automation GitHub
  App, whose tag push starts `release.yml` exactly once; it dispatches
  `release.yml` only if it falls back to `GITHUB_TOKEN`.

## [0.3.0] - 2026-08-03

### Added

- Typed `BinaryError::InputTooLarge { actual, limit }` failures and automatic
  `AnalysisConfig` capability validation.
- Bounded gzip/zlib decompression with a 64 MiB default and a caller-selected
  `decompress_with_limit` API.
- Explicit threat-model, migration, testing, development, and protected release
  documentation.
- CI coverage for the MSRV, stable Rust, all targets, feature combinations,
  crate packaging, dependency policy, and cross-platform tests.

### Changed

- Adopted Rust 2024, Cargo resolver 3, a Rust 1.95.0 MSRV, and a pinned 1.97.1
  contributor/CI toolchain.
- Made `AnalysisConfig::default()` parser-only; every optional analysis now
  requires both its Cargo feature and an explicit runtime opt-in.
- Enforced `max_analysis_size` as the high-level input limit and disassembly
  byte budget, and added an independent 10,000-instruction default through
  `max_disassembly_instructions`.
- Split `Section`'s virtual `size` from its file-backed `file_size`, preventing
  zero-filled or adjacent file data from being analyzed as section contents.
- Added hard parser structural/output ceilings of 100,000 records, 4 KiB per
  name, and 32 MiB of aggregate copied names, with early WebAssembly count
  checks and fallible reservation before owned output growth.
- Made disassembly, control-flow, and call-graph analysis read checked section
  ranges from the owned input instead of relying on 1 KiB section previews.
- Made disassembly and graph output deterministic, honored architecture hints,
  bounded instruction work, and surfaced an error when every attempted section
  or function fails.
- Reject disassembly ranges whose base address plus byte length would overflow
  instead of allowing backend-specific instruction-address wrapping.
- Added rejecting function-count and aggregate-instruction budgets to low-level
  control-flow and call-graph analysis. Removed non-operative graph settings and
  renamed the call-depth option to `max_labeled_call_depth` to match its actual
  scope.
- Bounded retained advanced-loop counts and aggregate loop-body memberships,
  merged multiple latches without retaining duplicate loop bodies, and indexed
  dominator depth/ancestry once per graph to avoid quadratic chain walks.
- Made high-level base control flow honor its cognitive/advanced-loop switches
  and reuse one graph-construction pass when base and enhanced output are both
  requested.
- Represented unresolved indirect call targets as `CallGraphEdge::callee = None`
  instead of conflating them with a real function at address zero, and changed
  tail-call extraction to discard each decoded instruction vector immediately.
- Changed call-graph DOT and JSON convenience exporters to return
  `Result<String>` instead of silently replacing export failures with an empty
  string.
- Corrected PE, ELF, Mach-O, WebAssembly, raw-format, hardening, and compiler
  metadata that previously relied on placeholders or unsafe assumptions.
- Bounded pattern-match owned output to 16 MiB by default, including duplicated
  flat/category results, and made the limit configurable through
  `MatchConfig::max_output_bytes`.
- Deduplicated repeated import, section, and symbol security findings and
  stopped applying native hardening penalties to Java, WebAssembly, and raw
  inputs.
- Disambiguated Java class headers from universal Mach-O's shared
  `CAFEBABE` magic using bounded structural checks.
- Validated complete WebAssembly modules, including function bodies and
  cross-section semantics, before returning structural metadata.
- Added `Endianness::Unknown` and made it the default instead of treating
  unspecified byte order as little-endian.
- Added checked PE COFF and thin Mach-O nlist symbol extraction when those
  tables are present.
- Normalized PE section, symbol, import, and export addresses to absolute image
  virtual addresses so address-based analysis uses one domain.
- Preflight Mach-O dyld bind/export streams with expanded-record, index,
  arithmetic, cycle, and 128-level trie-depth checks before calling Goblin's
  materializing helpers.
- Validated raw thin Mach-O load-command and section counts/spans, command-local
  strings, symbol/string-table ranges, nlist string-index arithmetic, and
  `LC_MAIN`/`__TEXT` address arithmetic before Goblin parses them, preventing
  malformed offsets from panicking, wrapping, or amplifying allocation,
  including on 32-bit hosts.
- Applied security-rule configuration per category and canonicalized heuristic
  indicators. These findings remain best-effort triage signals, not malware or
  vulnerability verdicts.
- Minimized optional dependency features and removed unused runtime and test
  dependencies.
- Replaced inline token arguments with a protected, tag-driven workflow that
  exposes the organization registry credential only to `cargo publish`,
  publishes only after verification, and creates the GitHub release last.

### Fixed

- Removed self-referential Goblin parser state and the unsound lifetime
  `transmute` used by the ELF, PE, and Mach-O implementations.
- Added checked conversions, additions, and range access for attacker-controlled
  offsets, sizes, addresses, memory-map reads, and analysis calculations.
- Preflighted JAR central-directory metadata before allocation, capped archives
  at 50,000 entries, rejected ZIP64/multi-disk inputs, and stopped claiming
  generic ZIP files as Java archives.
- Prevented empty patterns, non-ASCII case folding, mismatched pattern data, and
  malformed hexadecimal wildcards from producing panics or false success.
- Made unsupported regex and structural matching return
  `FeatureNotAvailable` instead of empty successful results.
- Made memory-map safety requirements explicit and rejected configuration the
  implementation cannot honor.

### Removed

- The public `utils::extractor` placeholder module, whose methods returned only
  comments or `Unknown` values.
- Generated coverage HTML, compiled sample binaries, temporary test copies,
  root debug probes, and obsolete generated development scripts.

## [0.2.0] - 2025-08-17

### Added

- Call-graph and enhanced control-flow analysis, cognitive-complexity and loop
  metrics, Java and WebAssembly parsing, optional disassembly backends, and
  expanded format/property/integration tests.

### Changed

- Expanded the shared binary model and optional feature surface used by
  downstream ThreatFlux tools.

## [0.1.9] - 2025-08-15

### Changed

- Maintenance release with dependency, automation, and test corrections.

## [0.1.8] - 2025-08-15

### Changed

- Maintenance release for the initial multi-format parser line.

## [0.1.7] - 2025-08-15

### Fixed

- Example and Clippy compatibility issues in the initial release series.

[Unreleased]: https://github.com/ThreatFlux/threatflux-binary-analysis/compare/v0.4.5...HEAD
[0.4.5]: https://github.com/ThreatFlux/threatflux-binary-analysis/compare/v0.4.4...v0.4.5
[0.4.0]: https://github.com/ThreatFlux/threatflux-binary-analysis/compare/v0.3.3...v0.4.0
[0.3.2]: https://github.com/ThreatFlux/threatflux-binary-analysis/compare/v0.3.1...v0.3.2
[0.3.1]: https://github.com/ThreatFlux/threatflux-binary-analysis/compare/v0.3.0...v0.3.1
[0.3.0]: https://github.com/ThreatFlux/threatflux-binary-analysis/compare/0.2.0...v0.3.0
[0.2.0]: https://github.com/ThreatFlux/threatflux-binary-analysis/compare/0.1.9...0.2.0
[0.1.9]: https://github.com/ThreatFlux/threatflux-binary-analysis/compare/0.1.8...0.1.9
[0.1.8]: https://github.com/ThreatFlux/threatflux-binary-analysis/compare/0.1.7...0.1.8
[0.1.7]: https://github.com/ThreatFlux/threatflux-binary-analysis/releases/tag/0.1.7
