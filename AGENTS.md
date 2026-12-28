# AGENTS.md

## Kamidyv

`Kamilake/kamidyv` is a public, single-maintainer fork of `OttoOps/opendyv`.
Work directly in this fork. Inherited contribution and release procedures are
for upstream, not prerequisites for personal development here. Revisit the
workflow when external contributors join. Preserve the Apache-2.0 license
and attribution in [LICENSE](LICENSE) and [NOTICE](NOTICE).

The intended use is a conversational subagent accessed through the stdio MCP
server (`opendyv mcp`). Focus on the exchange between the parent agent and
Skydive. GUI development is out of scope; leave the inherited GUI alone unless
explicitly asked.

## Working tips

- Start with [mcp.rs](crates/opendyv-app/src/mcp.rs) and the shared session
  [runner.rs](crates/opendyv-app/src/runner.rs). Reserve stdout for MCP JSON-RPC;
  send diagnostics to stderr. Check progress, confirmations, cancellation and
  cleanup as well as successful replies.
- Follow changes across callers and callees. Check wire formats and limits
  against [docs/protocol.md](docs/protocol.md) and the implementation.
- Preserve input targeting, privacy checks and `--dry-run`. A dry run still
  shares video by default. Prefer `opendyv-lab` mock peers for session tests.
  Check that shutdown stops capture and releases held keys and buttons.
- Keep credentials, private data and machine-specific paths out of logs,
  fixtures and commits. See [.github/SECURITY.md](.github/SECURITY.md) for
  technical risks.
- Run focused tests for the changed behavior and `cargo fmt --all -- --check`
  for Rust edits. Broaden validation when changing shared components.
