# Tenun

**Run several AI agents in one repo and keep each one to the code you gave it, so one agent's mistake doesn't land in another part of your project.** Tenun refuses commits outside an agent's folders and shows you who changed what.

[![CI](https://github.com/matthewxjt-dev/tenun/actions/workflows/ci.yml/badge.svg)](https://github.com/matthewxjt-dev/tenun/actions/workflows/ci.yml)
[![License: Apache 2.0](https://img.shields.io/badge/license-Apache_2.0-257de0)](LICENSE)
![Works with plain Git](https://img.shields.io/badge/works_with-plain_Git-257de0)
![Built with Rust](https://img.shields.io/badge/built_with-Rust-257de0)
![Status: early and experimental](https://img.shields.io/badge/status-early_%26_experimental-f2a600)

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/img/lanes-dark.svg">
  <img alt="Three agents, each with its own allowed folder. Claude changes api and Codex changes tests, and both are committed. Cursor is allowed to change docs, tries to change billing/charge.py, and is refused." src="docs/img/lanes-light.svg" width="800">
</picture>

## What you get

- **Mistakes stay contained.** An agent working on `docs/` can't quietly commit a change to `billing/`.
- **You know who did it.** Each agent signs its commits with its own key.
- **You can stop one agent.** Revoke it, or let its access expire. The others keep working.
- **You can prove it later.** One command writes a page showing who authorized each agent, for which paths, and what was refused.

## What it costs you

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/img/numbers-dark.svg">
  <img alt="About 0.04 seconds added to each agent commit, about 0.14 seconds to check 20 agent commits, and no servers or accounts needed." src="docs/img/numbers-light.svg" width="800">
</picture>

<sub>Medians on a shared Apple laptop, on clones of three private repositories with 44 trust records. Commit time includes signing.</sub>

By default, Git carries on if Tenun is missing, crashes or hangs. `scripts/tenun-off.sh <repo>` turns it off.

## Try it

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

**Next:** the [five-minute quickstart](docs/QUICKSTART.md), or [how it works](docs/HOW_IT_WORKS.md).

## Know the limits

Tenun is early. It has been tested on copies of real repositories, not yet through long daily use.

- **Local hooks aren't a security boundary.** `git commit --no-verify` skips them. The control is `tenun verify` as a required check in CI.
- **An agent running as your OS user can read other agents' keys.** For real separation, give each agent its own OS user or container, and its own clone.
- **The GitHub Action hasn't been confirmed as a required check on github.com yet.** Test it on your repository before relying on it.
- **Tenun doesn't judge code.** It tells you who made a change and whether they were allowed to, not whether the change is correct.

[How it works](docs/HOW_IT_WORKS.md) has the full model and every known limit.

## Also here: fewer merge conflicts (experimental)

Tenun includes a separate engine that merges code by function or class instead of by line. You don't need it for anything above.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/img/conflicts-dark.svg">
  <img alt="Share of edit pairs that ended in a conflict: Git-style line merge 7.8 percent, Tenun 2.2 percent." src="docs/img/conflicts-light.svg" width="800">
</picture>

<sub>The baseline is the `diffy` crate, not `git merge` itself. Re-run it: `cargo run --release -p tenun-sim -- versus`.</sub>

It isn't ready for large repositories: on one with large media files, a one-file commit took about 10 seconds and 3.4 GB of memory. Python and TypeScript have been checked against large bodies of real code; the other 12 languages are beta. The server that `tenun push`, `pull` and `sync` talk to isn't part of this repository.

There's also a [merge driver](docs/MERGE_DRIVER.md) for plain Git that keeps both sides when two agents add entries at the same spot in a JSON file, plist or Xcode project.

## Contributing

Bug reports and pull requests are welcome. See [CONTRIBUTING.md](CONTRIBUTING.md), and [SECURITY.md](SECURITY.md) for security problems.

## License

[Apache 2.0](LICENSE). Use it for anything, including commercially. If you redistribute it, keep the license and the [NOTICE](NOTICE).

*Tenun (teh-NOON) means "weaving" in Indonesian and Malay. Created by [Matthew Jacome](https://matthewjacome.com).*
