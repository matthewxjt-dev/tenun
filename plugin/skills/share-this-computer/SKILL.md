---
name: share-this-computer
description: Run heavy work and manage working copies on a computer other agents also use. Use before a build, test suite or simulator run, when the computer is slow or low on disk space, or when creating or cleaning up Git worktrees.
---

# Share this computer

Needs the `tenun` program. If it's missing, tell the user and carry on without it.

## Heavy work takes turns

Run builds, test suites and simulator runs as:

```sh
tenun queue -- cargo test
tenun queue -- bash -c 'cd app && xcodebuild test -scheme App'
```

- It waits for a free slot, runs the command and returns its exit code. Give it a long timeout or run it in the background.
- `tenun queue --status` shows what is running and how many wait.
- Never stop another agent's job to get a turn. Don't raise `TENUN_QUEUE_SLOTS` unless the user asks.
- Queue the heavy command only, not a server that keeps running: it would hold the slot.

## Working copies cost less

- `tenun space` lists this repository's working copies, their size, and which are finished.
- `tenun space --share` lets identical files in different copies share disk space (macOS). Run it after making worktrees, before agents start editing in them.
- `tenun space --remove-finished` removes copies that are clean, merged, unlocked and unused for a day. Show the user the list from `tenun space` and get their yes first.

## Commits

If the `tenun_*` tools are listed, this is a Tenun repository: commit and sync with them instead of Git. If not, use Git as usual.
