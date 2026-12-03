# ChachaWall - Copilot Agent Instructions

## Architecture & File Tree
Follow the exact repository structure:
- `rules/_schema.md`, `rules/prompt_injection.yaml`, `rules/path_traversal.yaml`, `rules/exfiltration.yaml` (all YAML rule files MUST include `version: 1` at the top; `exfiltration.yaml` has an empty `allowlist: []` by default).
- `chacha.yaml`: Local user override config example.
- `src/rules.rs`: Loads and merges `rules/*.yaml` -> `~/.config/chachawall/chacha.yaml` -> `./chacha.yaml` -> CLI flags.
- `src/detector.rs`: NFKC Unicode normalization (`unicode-normalization`), Unicode Tag (`U+E0000..=U+E007F`) & zero-width character detection, plus regex heuristics on tool schemas (`tools/list`) and tool arguments (`tools/call`).
- `src/wrapper.rs`: Async `stdio` subprocess wrapper (`tokio::process::Command`) intercepting JSON-RPC 2.0 messages. Supports `--on-detect block|warn`.
- `src/ui.rs`: Prints colored Chacha/Ducky alerts strictly to `stderr`, or structured NDJSON when `--json-log` is passed.
- `src/main.rs`: `clap` derive CLI supporting `chacha wrap -- <cmd> <args>`, `chacha ducky scan -- <cmd> <args>`, `chacha rules list`, `--version`, `--on-detect`, and `--json-log`.

## Critical Safety & Protocol Rules
1. **NEVER write logs to `stdout`:** In `chacha wrap`, `stdout` is strictly for JSON-RPC 2.0 frames. All UI/logs go to `stderr`.
2. **Valid JSON-RPC Error on Block:** When blocking a `tools/call` request, synthesize and return a valid JSON-RPC 2.0 error response (`code: -32001`) matching the request `id` so the MCP client never hangs.
3. **Dependencies:** Use `serde_yml` (not `serde_yaml`), `tokio` (full), `clap` (derive), `serde`, `serde_json`, `regex`, `unicode-normalization`, `colored`, and `dirs`.
4. **Tests & Docs:** Write thorough unit/integration tests in `tests/detector_tests.rs` and `tests/stdio_wrapper_tests.rs`. Populate `README.md` (honest heuristic scope + Made in Rust badge), `ROADMAP.md`, `CONTRIBUTING.md`, `CHANGELOG.md`, and `LICENSE` (Apache-2.0). Run `cargo test` and `cargo clippy` until zero errors/warnings remain.
