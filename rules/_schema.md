# ChachaWall rule configuration

Rule files are YAML mappings with `version: 1` and a `rules` sequence.
Each rule has a stable `id`, human-readable `description`, Rust-compatible
regular-expression `pattern`, and optional `severity` (defaults to `high`).
`allowlist` is an optional sequence of regular expressions. A matching
allowlist expression suppresses all findings for that inspected input.

Built-in rule files are loaded first, then the user's
`~/.config/chachawall/chacha.yaml`, then `./chacha.yaml`. A later rule with
the same ID replaces an earlier rule; allowlist expressions are accumulated.
The YAML `version` field must be exactly `1`.