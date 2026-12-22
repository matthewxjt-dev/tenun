# Use Tenun from Claude Code, Codex and Cursor

Install the program first (needs Rust):

```sh
cargo install --locked --git https://github.com/matthewxjt-dev/tenun tenun-cli
```

## Claude Code

```sh
claude plugin marketplace add matthewxjt-dev/tenun
claude plugin install tenun@tenun
```

The plugin adds:

- **Turns for heavy work.** When an agent starts a build or test suite directly, a hook sends it back to run as `tenun queue -- <command>`.
- **A skill** that teaches agents to share the computer.
- **The Tenun tools** (`tenun mcp`), which appear only inside a Tenun repository.

## Codex

```sh
codex mcp add tenun -- tenun mcp
```

## Cursor

In `.cursor/mcp.json`:

```json
{ "mcpServers": { "tenun": { "command": "tenun", "args": ["mcp"] } } }
```

For Codex, Cursor and others, put this in your `AGENTS.md`. Nothing enforces it there:

```text
Run builds and test suites as `tenun queue -- <command>`. It waits for a turn, so allow a long timeout.
```

## The commands

| Command | What it does |
| :- | :- |
| `tenun queue -- <command>` | Waits for a free slot, then runs the command. One slot per 8 GB of memory and 4 cores, whichever is fewer; `TENUN_QUEUE_SLOTS` changes it |
| `tenun queue --status` | What is running and how many wait |
| `tenun space` | The repository's working copies, their size, and which are finished |
| `tenun space --share` | Identical files in different copies share disk space |
| `tenun space --remove-finished` | Removes copies that are clean, merged, unlocked and unused for a day. Branches stay |

## Limits

- The queue only knows about work started through it. It limits how many jobs run, not how much memory each one uses.
- If `tenun queue` itself is force-killed, its slot is freed even if the command it started is still running.
- `--share` works on macOS (APFS), between copies on the same drive. A file an agent saves in the instant it is being shared could be missed, so run it before agents start editing.
- `--remove-finished` keeps any copy with ignored files it doesn't recognize as build output. Squash-merged branches count as not merged.
