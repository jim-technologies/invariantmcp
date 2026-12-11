# invariantmcp

Translate MCP config files between AI clients. Give it an input file and an output file — it detects the formats from the paths and handles the conversion.

Single Go binary. Built on [Invariant Protocol](https://github.com/jim-technologies/invariantprotocol).

## The problem

Every AI client has its own MCP config format:

| Client | Format | File |
|--------|--------|------|
| Cursor | JSON | `mcp.json` |
| Claude Desktop | JSON | `claude_desktop_config.json` |
| Claude Code | JSON | `.mcp.json` |
| Codex | TOML | `.codex/config.toml` |
| OpenCode | JSONC | `opencode.json` |
| Cline | JSON | `cline_mcp_settings.json` |

Same servers, different files, different schemas. Add an MCP server and you're copy-pasting across all of them.

## How it works

One RPC: **Convert**. Two fields: **in** and **out**.

The client format is inferred from the file path. `mcp.json` means Cursor, `claude_desktop_config.json` means Claude Desktop, `.mcp.json` means Claude Code, `.codex/config.toml` means Codex, `opencode.json` means OpenCode, `cline_mcp_settings.json` means Cline.

```
source file ── parse ── IR (Go struct) ── serialize ── target file
```

> **Note:** If the target file already exists, Convert merges by server ID. Target-only servers are preserved, source servers replace target servers with the same ID, and unrelated target config fields are kept.

## Install

```bash
go install github.com/jim-technologies/invariantmcp@v0.1.0
```

Or build from source:

```bash
git clone https://github.com/jim-technologies/invariantmcp.git
cd invariantmcp
make build
```

Releases use annotated `vX.Y.Z` tags on the repository root; `VERSION` holds the
current release and `CHANGELOG.md` lists what each one changed. Set `VERSION`
and rename the unreleased changelog heading to `## vX.Y.Z` in the release
commit. Once that commit is on `origin/main`, run
`flox activate -- make release`. It runs `make validate-full` before creating
and pushing the annotated tag.

## Usage

### CLI

```bash
# Cursor → Codex
invariantmcp --cli ConfigService Convert -r '{"in":"~/.cursor/mcp.json","out":"~/.codex/config.toml"}'

# Claude Desktop → Cursor
invariantmcp --cli ConfigService Convert -r '{"in":"~/Library/Application Support/Claude/claude_desktop_config.json","out":"~/.cursor/mcp.json"}'

# Claude Code → Codex
invariantmcp --cli ConfigService Convert -r '{"in":"./.mcp.json","out":"./.codex/config.toml"}'

# Project-level
invariantmcp --cli ConfigService Convert -r '{"in":".cursor/mcp.json","out":".claude/claude_desktop_config.json"}'

# See help
invariantmcp --cli --help
```

### MCP tool

```bash
invariantmcp
```

Add to your AI client's MCP config:

```json
{
  "mcpServers": {
    "invariantmcp": {
      "command": "invariantmcp"
    }
  }
}
```

Your AI agent can then call `ConfigService.Convert` to translate configs between clients.

Config conversion is available through the local CLI and MCP over stdio.
On POSIX, converted files are created with mode 0600. On Windows, the converter
creates files with a protected DACL granting full access only to the current
user's SID. The destination filesystem must support persistent ACLs.

For replacement, the converter opens the destination directory without following
a final-component reparse point and holds it open without delete sharing. The
directory must have a protected DACL. The current user, SYSTEM and local
Administrators are the only principals allowed to own the directory or have
mutation rights there. The converter reports the directory path if this check
fails. It also checks that the existing file already grants the user SID full
access and that only trusted principals can control its DACL.

The converter creates and flushes a protected staging file relative to the open
directory and publishes it with a handle-relative `FileRenameInfoEx` rename.
Replacement requires filesystem and OS support for this rename class. The
converter holds the existing file open through the rename and checks security
descriptors again before publishing. It trusts SYSTEM and local Administrators
to enforce and maintain the directory's access policy. Windows share modes do
not revoke ACL-write access on handles opened earlier. The converter refuses
changes visible at its last descriptor check. A pre-existing untrusted ACL-write
handle can still change policy between that check and the rename.

## Example

Cursor config (`~/.cursor/mcp.json`):

```json
{
  "mcpServers": {
    "github": {
      "command": "npx",
      "args": ["-y", "@modelcontextprotocol/server-github"],
      "env": {
        "GITHUB_PERSONAL_ACCESS_TOKEN": "ghp_xxx"
      }
    }
  }
}
```

```bash
invariantmcp --cli ConfigService Convert -r '{"in":"~/.cursor/mcp.json","out":"~/.codex/config.toml"}'
```

Output (`~/.codex/config.toml`):

```toml
[mcp_servers.github]
  command = "npx"
  args = ["-y", "@modelcontextprotocol/server-github"]
  [mcp_servers.github.env]
    GITHUB_PERSONAL_ACCESS_TOKEN = "ghp_xxx"
```

## Supported clients

| Client | Format | Detected by | Default path | Notes |
|--------|--------|-------------|--------------|-------|
| Cursor | JSON | `mcp.json` | `~/.cursor/mcp.json` | |
| Claude Desktop | JSON | `claude_desktop_config.json` | `~/Library/Application Support/Claude/claude_desktop_config.json` (macOS), `~/.config/claude/claude_desktop_config.json` (Linux) | |
| Claude Code | JSON | `.mcp.json` | `.mcp.json` | Preserves `${VAR}` strings for Claude Code to expand at runtime |
| Codex | TOML | `.codex/config.toml` | `~/.codex/config.toml` | Preserves `env_vars` pass-through |
| OpenCode | JSONC | `opencode.json` | `~/.config/opencode/opencode.json` | Strips comments on import, skips disabled servers |
| Cline | JSON | `cline_mcp_settings.json` | `~/.config/Code/User/globalStorage/saoudrizwan.claude-dev/settings/cline_mcp_settings.json` | Skips disabled servers, maps SSE transport |

### Not yet supported

These clients have MCP config support but don't have adapters yet. PRs welcome.

| Client | Format | File | Notes |
|--------|--------|------|-------|
| Windsurf | JSON | `~/.codeium/windsurf/mcp_config.json` | Same `mcpServers` schema as Cursor |
| Roo Code | JSON | `.roo/mcp.json` (project), `mcp_settings.json` (global) | Cline fork, similar schema |
| VS Code Copilot | JSON | `.vscode/mcp.json` | Uses `"servers"` key instead of `"mcpServers"` |
| Zed | JSON | `~/.config/zed/settings.json` | Uses `"context_servers"` key, requires `"source": "custom"` |
| Continue | YAML | `~/.continue/config.yaml` | YAML format, uses array instead of map |

## Adding a new adapter

Each adapter is one file (~50-80 lines). Here's the full process:

### 1. Create `adapter_<client>.go`

Implement the `Adapter` interface:

```go
type Adapter interface {
    ID() string              // e.g. "windsurf"
    DefaultPaths() []string  // where the config lives on disk
    Match(path string) bool  // detect this client from a file path
    Import(data []byte) (*UniversalConfig, error)  // native format → IR
    Export(config *UniversalConfig) ([]byte, error) // IR → native format
}
```

Example — a Windsurf adapter would look like:

```go
package main

import (
    "encoding/json"
    "fmt"
    "os"
    "path/filepath"
)

type windsurfAdapter struct{}

type windsurfConfig struct {
    MCPServers map[string]windsurfServer `json:"mcpServers"`
}

type windsurfServer struct {
    Command string            `json:"command"`
    Args    []string          `json:"args,omitempty"`
    Env     map[string]string `json:"env,omitempty"`
}

func (a *windsurfAdapter) ID() string { return "windsurf" }

func (a *windsurfAdapter) Match(path string) bool {
    return matchBasename(path, "mcp_config.json")
}

func (a *windsurfAdapter) DefaultPaths() []string {
    home, _ := os.UserHomeDir()
    return []string{
        filepath.Join(home, ".codeium", "windsurf", "mcp_config.json"),
    }
}

func (a *windsurfAdapter) Import(data []byte) (*UniversalConfig, error) {
    var wc windsurfConfig
    if err := json.Unmarshal(data, &wc); err != nil {
        return nil, fmt.Errorf("parse windsurf config: %w", err)
    }
    cfg := &UniversalConfig{Servers: make(map[string]*ServerConfig)}
    for name, srv := range wc.MCPServers {
        cfg.Servers[name] = &ServerConfig{
            Transport: "stdio",
            Command:   srv.Command,
            Args:      srv.Args,
            Env:       srv.Env,
        }
    }
    return cfg, nil
}

func (a *windsurfAdapter) Export(config *UniversalConfig) ([]byte, error) {
    wc := windsurfConfig{MCPServers: make(map[string]windsurfServer)}
    for name, srv := range config.Servers {
        if srv.Transport != "stdio" {
            continue
        }
        wc.MCPServers[name] = windsurfServer{
            Command: srv.Command,
            Args:    srv.Args,
            Env:     srv.Env,
        }
    }
    return json.MarshalIndent(wc, "", "  ")
}
```

### 2. Register it

In `adapter.go`, add to `init()`:

```go
registerAdapter(&windsurfAdapter{})
```

### 3. Add test fixtures

Create `testdata/windsurf/mcp_config.json` with a sample config using the real filename.

### 4. Add test cases

In `service_test.go`, add entries to both `TestConvert` (end-to-end conversion) and `TestAdapterForPath` (path detection).

That's it. `service.go` and the proto definition don't change.

### Path detection helpers

Two helpers in `adapter.go` for implementing `Match`:

- `matchBasename(path, "mcp_config.json")` — matches any path ending in that filename
- `matchDirAndBase(path, ".codex", "config.toml")` — matches when the parent dir and filename both match (use this when the filename alone is too generic)

### The IR

All fields are strongly typed — no `map[string]any`:

```go
type ServerConfig struct {
    Transport  string            // "stdio" or "http"
    Command    string            // executable (stdio)
    Args       []string          // command arguments (stdio)
    URL        string            // server URL (http/sse)
    Headers    map[string]string // HTTP headers (http/sse)
    Env        map[string]string // environment variables
    EnvInherit []string          // env var names to pass through (Codex)
    Disabled   bool              // server is disabled
}
```

If the new client has a field that doesn't exist in the IR, add it as a typed field to `ServerConfig` in `ir.go`. Do not use `map[string]any`.

## License

Apache 2.0


On POSIX, the converter merges and atomically replaces a regular destination file,
with permissions restricted to its owner. For a symlink-managed client
configuration, point the converter at the managed regular file using that
client's usual filename, or convert to a regular file with that name in a
separate directory and let the configuration manager install it.
