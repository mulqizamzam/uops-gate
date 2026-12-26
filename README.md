# Uops gate

Host-only DSH bundle that forces file work through the uops MCP server.

## What it does

- **Native file tools are denied before dispatch**: `read`, `write`, `edit`,
  `apply_patch`, `glob`, and `grep`. The denial carries the exact replacement
  call, for example a native `read` with `{"file_path":"a.txt","offset":10,"limit":20}`
  becomes `mcp__uops__uops_fs {"action":"read","path":"/abs/a.txt","startLine":10,"limit":20}`.
  Paths are resolved against the session working directory first.
- **`apply_patch`** has no single uops equivalent: the feedback tells the agent
  to split it into `mcp__uops__uops_batch` ops (`fs.write`, `fs.patch`,
  `fs.edit`, `fs.move`, `fs.delete`) or per-file `uops_fs` calls.
- **Plain bash inspection lines are routed to uops** (through uops' own
  `shellops.js` `tokenize` + `translate`): `cat`, `head`, `tail`, `sed -n`,
  `ls`, `find`, `grep`, `stat`, `wc`, `diff`, `du`, `sha256sum`, `test`.
  Every relative path in the mapping is resolved to an absolute path against
  the directory the shell command would have used (its `workdir`, else the
  session directory), so the correction names the same file regardless of the
  uops workspace root. Commands that need a real shell (pipes, redirects,
  builds, git, package managers) stay in bash.
- **Automatic preload**: on the first interception for an agent, the gate
  calls `mcp__uops__load_tools` once for that agent with
  `preloadTools` (`uops_fs`, `uops_exec`, `uops_sh`, `uops_bash`, `uops_job`, `uops_result`),
  so the corrective tool is already usable on the next step.

The native call never runs: execution is denied at `tools/pre-execute`, so no
side effect happens twice.

## Configuration

`cordis.patch.yml` row `uops-gate`:

| Field | Default | Meaning |
| --- | --- | --- |
| `enabled` | `true` | Master switch. |
| `mode` | `strict` | `strict` denies; `off` disables (same as `enabled: false`). |
| `tools` | `read, write, edit, apply_patch, glob, grep` | Native tool names to deny. |
| `shellGuard` | `true` | Route plain bash inspection to the matching `uops_exec` fs op. |
| `autoLoad` | `true` | Preload uops tools per agent on first interception. |
| `preloadTools` | `uops_fs, uops_exec, uops_sh, uops_bash, uops_job, uops_result` | Raw MCP tool names passed to `mcp__uops__load_tools`. |
| `uopsRoot` | `/home/administrator/workspace/uops` | Where `shellops.js` is imported from for the shell guard. |
| `workspaceRoot` | `/home/administrator/workspace` | Fallback base for a relative `workdir` when the session directory is unknown. |

Fail-open edges: an unreadable `shellops.js`, an unexpected translate error, a
command that shellops refuses (pipeline, redirect, glob, multi-file, unknown
program), a non-guardable mapping (`tail`, `sed -n "$p"`), or an unresolvable
working directory never blocks bash. Native tools for images (`read_image`) and
non-file tools are untouched.

## Disable

Set the row's `enabled: false` (or `mode: off`) in the profile patch, or remove
the bundle. Native tools work again immediately after recomposition.
