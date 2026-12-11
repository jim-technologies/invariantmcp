# Changelog

## Unreleased

- Cache Go tests in the everyday gate and rerun them in the release and CI gate.
  Check both gate modes with mutation-tested release and CI plan guards.
  Verify release order, required CI steps and uncached Go test flags.
  Reject masked failures and narrowed full test runs, and pin the CI workflow.
  Pin the full validation and release plans and reject unsafe dry-run recipes and early publisher calls.
  Reject Make syntax that lets full validation depend on how Make was invoked.
  Require a visible re-pin for Makefile and Flox manifest edits, and reject unsafe Make startup settings.
  Prevent implicit Makefile remakes, verify the complete pin list, announce changed pins, and check the Flox lock.
  Pin GNU Make’s default entry point and Flox environment metadata, and reject new lock hook exports.
  Keep plans stable, validate explicitly before publishing, and reject hidden Make prefixes and CI failure masking.
  Run full validation before publishing the Git tag through `make release`.

- Build offline with Flox Go 1.27.4 and x/net v0.64.0.

- Retire the HTTP projection and protect local destination replacement and
  merges. Enable Windows conversion by default with a protected per-user DACL
  at file creation. Require a protected owner-only parent for Windows writes and
  hold it open without delete sharing. Flush the protected staging file and
  recheck the directory and destination security descriptors before replacement.
  Use `FileRenameInfoEx` with a verified `MoveFileEx` fallback. Return an error
  on any failed close of a handle to the source, destination, staging file, or
  destination directory chain up to and including the verified parent. The
  rule excludes other objects, including Go's local time-zone registry keys
  and handles the Go runtime opens for its own use. Verify newly created
  Windows directory components through no-reparse handles before locking.
  Verify replacement on NTFS using file identities captured from open handles.

- Run module verification and dependency advisory checks in the audit.

## v0.1.0 — 2026-10-11

First tagged release; `VERSION` records it and the README installs it.

- Upgrade `golang.org/x/net` to 0.60.0 to fix the reachable HTTP/2
  vulnerabilities found by the October 9 audit.
- Use the root Invariant Protocol v0.16.7 module and generated service
  registration. CLI, MCP and HTTP use the current context-aware projection
  lifecycle; MCP initialization reports the framework's standard identity.
- Pin the protobuf registrars and Go 1.27.2 toolchain and make `help` the
  default Make target.
- Generate bindings from the runtime descriptor without managed-option drift,
  check freshness in the ordinary gate, and add a secretless weekly audit.
- Flox now supplies Go 1.27.2 itself (`go_1_27`). Removed the
  `GOTOOLCHAIN=go1.27.2+auto` variable, which downloaded that toolchain at run
  time on top of a Flox Go 1.26.4 bootstrap.

The conversion request/response fields and configuration formats are unchanged.
Reverting the source and dependency commit restores the previous toolchain.
