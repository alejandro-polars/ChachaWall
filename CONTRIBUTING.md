# Contributing

Thanks for helping improve ChachaWall. Keep changes focused and preserve the
MCP stdio protocol: stdout is reserved for JSON-RPC frames; UI output belongs
on stderr.

## Development checks

```sh
cargo fmt --check
cargo test
cargo clippy --all-targets --all-features -- -D warnings
```

Add focused tests for detector behavior in `tests/detector_tests.rs` and
stdio/protocol behavior in `tests/stdio_wrapper_tests.rs`. Rule changes should
include a short description, a stable ID, an explicit severity where helpful,
and tests for the intended match and likely benign edge cases. Keep rules
heuristic and document their limits.

## Rule configuration

All rule YAML uses `version: 1`. Rule patterns use Rust's `regex` syntax.
Configuration precedence and the allowlist behavior are documented in
[`rules/_schema.md`](rules/_schema.md). Do not add a dependency without a
clear need and an update to `Cargo.toml`.