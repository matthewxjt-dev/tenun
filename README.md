<img src="docs/img/logo.svg" alt="Tenun logo: many branches merging into one" width="110">

# Tenun

**Let many AI agents work in one repo without overloading Git, and keep each one to the code you gave it.**

[![CI](https://github.com/matthewxjt-dev/tenun/actions/workflows/ci.yml/badge.svg)](https://github.com/matthewxjt-dev/tenun/actions/workflows/ci.yml)
[![License: Apache 2.0](https://img.shields.io/badge/license-Apache_2.0-257de0)](LICENSE)
![Works with plain Git](https://img.shields.io/badge/works_with-plain_Git-257de0)
![Built with Rust](https://img.shields.io/badge/built_with-Rust-257de0)
![Status: early and experimental](https://img.shields.io/badge/status-early_%26_experimental-f2a600)

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/img/pushes-dark.svg">
  <img alt="Pushes needed to land 100 commits from 20 agents: plain Git 830, Tenun hub 100." src="docs/img/pushes-light.svg" width="800">
</picture>

<sub>All agents push to one branch at the same time and retry at once, close to Git's worst case. [How it was measured](docs/HUB.md#the-measurement).</sub>

When agents share a Git branch, one push gets in and the rest have to start over. Tenun takes everyone's work the first time, then writes one normal commit to Git.

## What you get

- **No pile-ups.** In our test, 100 agents landed 500 commits with no refused pushes.
- **Mistakes stay contained.** An agent working on `docs/` can't quietly commit a change to `billing/`.
- **AI tool settings stay locked.** Changing files like `.claude/settings.json` or `AGENTS.md` needs a person, whatever folders an agent has.
- **Leaked keys get caught.** Tenun spots common API keys and private keys before they're committed.
- **You know who did it.** Each agent signs its work with its own key.
- **You can stop one agent.** Revoke it, or let its access expire. The others keep working.
- **Commits stay quick.** A one-file commit in a project with 3,000 code files took 0.03 seconds in our test.
- **Your computer keeps up.** Heavy builds take turns, and working copies share disk space on a Mac.

## Three parts, use any

| | Hub | Permissions | One computer |
|---|---|---|---|
| **Use it when** | Many agents push at once | You want limits on what each agent can change | Many agents share one laptop |
| **Agents use** | `tenun commit` and `tenun push` | Plain Git | `tenun queue` and `tenun space` |
| **You run** | One small server, on your own machine if you like | Nothing extra | Nothing extra |
| **Start here** | [Hub guide](docs/HUB.md) | [Five-minute quickstart](docs/QUICKSTART.md) | [Claude Code, Codex and Cursor setup](docs/AGENT_TOOLS.md) |

## Use it from Claude Code

```sh
cargo install --locked --git https://github.com/matthewxjt-dev/tenun tenun-cli
claude plugin marketplace add matthewxjt-dev/tenun
claude plugin install tenun@tenun
```

- **Builds take turns.** When an agent starts a build or test suite, the plugin sends it through `tenun queue`, so agents don't all load the computer at once.
- **Copies cost less.** `tenun space --share` lets identical files in different working copies share disk space on a Mac. Five extra copies of a 265 MB project took 1.2 GB less.
- **Cleanup is careful.** `tenun space --remove-finished` removes only copies that are clean, merged and unused for a day.

Codex and Cursor use the same tools. [Setup for each](docs/AGENT_TOOLS.md).

## Speed

Time for a one-file commit with `tenun commit`, next to plain Git on the same files:

| Project | Tenun | Plain Git |
|---|---|---|
| 3,000 code files | 0.03 s | 0.07 s |
| 266 MB with images and video | 0.26 s | 0.08 s |

<sub>One run each on an Apple M4 laptop, after the first commit. The first Tenun commit of the 266 MB project took about 4 seconds.</sub>

## Permissions on plain Git

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/img/lanes-dark.svg">
  <img alt="Three agents, each with its own allowed folder. Claude changes api and Codex changes tests, and both are committed. Cursor is allowed to change docs, tries to change billing/charge.py, and is refused." src="docs/img/lanes-light.svg" width="800">
</picture>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/img/numbers-dark.svg">
  <img alt="About 0.04 seconds added to each agent commit, about 0.14 seconds to check 20 agent commits, and no servers or accounts needed." src="docs/img/numbers-light.svg" width="800">
</picture>

<sub>Medians on a shared Apple laptop, on clones of three private repositories with 44 trust records. Commit time includes signing.</sub>

By default, Git carries on if Tenun is missing, crashes or hangs. `scripts/tenun-off.sh <repo>` turns it off.

### Try it

You need Rust (stable), Git 2.34 or newer and `ssh-keygen`.

```sh
cargo install --locked --git https://github.com/matthewxjt-dev/tenun tenun-cli
```

In your repository:

```sh
tenun trust init                           # makes your root key
tenun trust commit -m "Set up Tenun trust"
tenun agent new --label "claude #1" --scope api/ --expires-in 8h --worktree ../claude-1
```

Run your agent in `../claude-1`. If it steps outside `api/`:

```text
tenun: refused: claude #1 may not change billing/charge.py: grant 3f9a1c27e0 covers api/
```

Before you merge, check every commit. This exits 1 if any was refused:

```sh
tenun verify main..HEAD
```

`tenun audit report` writes a page showing who authorized each agent, for which paths, and what was refused. **Next:** the [quickstart](docs/QUICKSTART.md), or [how it works](docs/HOW_IT_WORKS.md).

## Know the limits

Tenun is early. It has been tested on copies of real repositories, not yet through long daily use.

- **Local hooks aren't a security boundary.** `git commit --no-verify` skips them. The control is `tenun verify` as a required check in CI.
- **An agent running as your OS user can read other agents' keys.** For real separation, give each agent its own OS user or container, and its own clone.
- **The GitHub Action hasn't been confirmed as a required check on github.com yet.** Test it on your repository before relying on it.
- **The hub isn't ready for large media repositories, and belongs on a private network.** On a 266 MB project with images and video, a one-file commit took about 0.3 seconds and 0.7 GB of memory. [All hub limits](docs/HUB.md#limits).
- **Tenun is not quantum-safe.** Agent keys that resist quantum computers are experimental (`tenun agent new --quantum-resistant`). Root keys, grants and the hub still use Ed25519.
- **Taking turns and sharing space are new.** The queue only knows about work started through it, and sharing space works on macOS only. [Their limits](docs/AGENT_TOOLS.md#limits).
- **Tenun doesn't judge code.** It tells you who made a change and whether they were allowed to, not whether the change is correct.

[How it works](docs/HOW_IT_WORKS.md) covers the permissions model and its limits in full.

## Fewer merge conflicts

The hub merges code by function or class instead of by line, so agents working in the same file collide less.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/img/conflicts-dark.svg">
  <img alt="Share of edit pairs that ended in a conflict: Git-style line merge 7.8 percent, Tenun 2.2 percent." src="docs/img/conflicts-light.svg" width="800">
</picture>

<sub>The baseline is the `diffy` crate, not `git merge` itself. Re-run it: `cargo run --release -p tenun-sim -- versus`.</sub>

Python and TypeScript have been checked against large bodies of real code. The other 12 languages are beta.

There's also a [merge driver](docs/MERGE_DRIVER.md) for plain Git that keeps both sides when two agents add entries at the same spot in a JSON file, plist or Xcode project.

## Contributing

Bug reports and pull requests are welcome. See [CONTRIBUTING.md](CONTRIBUTING.md), and [SECURITY.md](SECURITY.md) for security problems.

## License

[Apache 2.0](LICENSE). Use it for anything, including commercially. If you redistribute it, keep the license and the [NOTICE](NOTICE).

*Tenun (teh-NOON) means "weaving" in Indonesian and Malay. Created by [Matthew Jacome](https://matthewjacome.com).*
