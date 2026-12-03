# Roadmap

## Current

- Inspect newline-delimited MCP JSON-RPC stdio traffic.
- Heuristically detect prompt overrides, suspicious paths, outbound secret
  transfer patterns, Unicode tags, and zero-width characters.
- Block suspicious `tools/call` requests with a JSON-RPC error, or report and
  forward them in warning mode.
- Load versioned YAML rules and local/home overrides.

## Next

- Expand regression fixtures from real, reviewed false-positive and
  false-negative examples.
- Improve rule tuning and provide clearer configuration diagnostics.
- Add protocol-level handling for additional MCP transports when their
  framing and compatibility requirements are well-defined.

## Non-goals

- ChachaWall is not a general-purpose sandbox or a guarantee against prompt
  injection. Detection remains heuristic and should complement server
  isolation, scoped credentials, and user review.