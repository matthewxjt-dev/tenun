# Agent trust on plain Git

This is how Tenun controls what each AI agent may change in an ordinary Git repository. It needs no Tenun hub and no Tenun store. It reuses the grant, scope, delegation and revocation rules in `crates/tenun-core/src/caps.rs`. The quickstart is [QUICKSTART.md](QUICKSTART.md).

## The parts

| Part | Where it lives | What it does |
|---|---|---|
| Root keys | Listed in `.tenun-trust.json` on the protected branch; the key itself is `~/.tenun/root/id_ed25519`, **passphrase-protected** | Only roots may grant, change the trust file or sign anything. The file is encrypted (OpenSSH `aes256-ctr` + `bcrypt`, the same format `ssh-keygen -N` writes). Tenun asks for the passphrase on the terminal each time it signs, so an agent running as you can read the file but cannot use it. A plain-file root key is refused. |
| Agent keys | `~/.tenun/agents/<name>/id_ed25519` (mode 0600, outside the repo) | Ed25519 keys. Git signs every commit in the agent's worktree with them (`gpg.format=ssh`), unattended, so they are plain files. See the limits: an agent that can read another agent's key can sign as it. |
| Grants and revocations | `refs/tenun/trust` | Each record is a signed Tenun change carrying a `Grant` or `Revoke` op, in the existing encoding. `git push origin refs/tenun/trust` shares them. Every record any commit of the ref's history ever held counts (append-only), and a shortened history is refused against a floor (see "Rollback"). |
| Guard hooks | `.git/hooks/pre-commit`, `pre-push`, and `.claude/settings.local.json` in the agent's worktree | They refuse an out-of-scope edit early, on the agent's machine. They are a convenience, not the gate. |
| `tenun verify <range>` | CI (the free GitHub Action in `integrations/github-action/verify`, run from `pull_request_target`), or anyone with a clone | This is the gate, when it is a required status check set up as in the Action's README. It checks every commit in the range. |

## Commands

```sh
tenun trust init                         # encrypted root key, .tenun-trust.json, guard hooks
tenun trust commit -m "…"                # root-sign a commit of HEAD + .tenun-trust.json only (shows the change, asks you to type `sign`)
tenun trust anchor                       # root-sign HEAD's trust file with trust_floor = the current trust tip (revoke does this by default)
tenun agent new --label "claude #3" --scope api/ --expires-in 8h --worktree ../claude-3
tenun grants                             # every grant: scope, expiry, issuer, status
tenun grant <key or key file> --label "ci" --scope '**' --expires-in 7d
tenun revoke "claude #3"                 # keeps the pinned remote's HEAD; or --keep <sha> / --keep-none; anchors the revoke
tenun trust fetch [remote]               # merge records others pushed (set union)
tenun verify origin/main..HEAD           # table; --json, --json-out, --summary-md, --trust-floor
tenun guard path <file>...               # the hook check, for other tools' hooks
```

`tenun grant`, `tenun revoke` and `tenun grants` work on the trust ref when the directory is a Git repository with `.tenun-trust.json` and no Tenun store. `tenun trust grant`, `tenun trust revoke` and `tenun trust grants` always do.

## What `tenun verify` checks

For each commit in the range, oldest first:

1. **Signature.** An SSH signature (`gpgsig`) is verified in Rust over the commit payload: Ed25519, or OpenSSH's combined ML-DSA-44 + Ed25519 (both halves must verify), namespace `git`, strict verification. A signature that doesn't verify is refused. It is never treated as unsigned.
2. **Root.** A commit signed by a root key is accepted.
3. **Grant.** A commit signed by a key that holds grants needs one grant that meets all of these:
   - its chain leads to a root, with attenuation checked at every link (tenun-core `chain`);
   - it allows `write`;
   - it covers every path the commit changes. For a merge: every path where the result differs from **any** parent, unless another parent holds exactly that result and changed it on its own side since their **single** best common ancestor. When two parents have several best common ancestors (criss-cross history), nothing is excused. So a merge that drops a parent's change (`-s ours`, an old parent, an octopus) counts as changing those paths;
   - no link had expired at the **push time**;
   - no link has been revoked, unless the commit is in the history the revoker kept.
4. **Trust file.** Changing or deleting `.tenun-trust.json` needs a root signature. `tenun trust commit` makes one. It signs HEAD's tree plus the trust file only, never other staged files. First it shows every change: roots added, removed or renamed, repo id, `remote`, policy, floor, and any other field. Then it asks you to type `sign`. Unknown fields are refused, and labels with control characters are refused. An approval is not enough, and an agent's grant never covers the file. The only exception is the first set-up, below.

**The whole range is one change.** Take every path whose **content** differs between the head and where it left the base. Its final version must be exactly the version a commit in the range produced for it, and that commit is judged on the path (a refused merge never counts as the source). Anything else is refused as unattributable. `verify` accepts only ranges whose base it can name:
- `base..head`;
- `base...head`, judged as `merge-base(base, head)..head`, so the base side's own commits are not judged;
- `^base head`, with one negative revision only;
- a single revision, which checks its whole history;
- the pre-push hook's `<sha> --not --remotes=<remote>`.

Anything with git options (`--first-parent`, `--max-count`, `--not main`, …) or several negative revisions is refused. Options could hide commits from the check. The pre-push form is judged against the merge-base with the remote's default branch, for both the whole-range check and the trust anchors. When the remote has no refs yet, it uses the empty tree, which is stricter. Every git call runs with `GIT_NO_REPLACE_OBJECTS=1`, so `git replace` refs can't swap one commit for another. In one sentence: *every version the pull request would bring in must have been made, visibly, by a commit in it that was judged on that path.*
5. **Protected paths.** `.github/workflows/`, `.github/actions/` and `CODEOWNERS` (plus `policy.protected`) need a root signature or an approval of the head, whatever an agent's grant says, because they control the check itself. The same goes for files that control AI tools, in any folder: `.claude/`, `.cursor/`, `.codex/`, `.gemini/`, `.kiro/`, `.windsurf/`, `.clinerules`, `.vscode/`, `.devcontainer/`, `.mcp.json`, `CLAUDE.md`, `AGENTS.md`, `GEMINI.md`, `.cursorrules`, `.windsurfrules`, Copilot instructions and `.github/hooks/`. Whoever changes one can steer every agent that opens the repository, and some of them run commands.
6. **No Tenun key.** Unsigned commits, commits signed with an unknown key and PGP-signed commits follow `policy` in `.tenun-trust.json`. Agents recognized by their vendor's records follow `policy.agents.<vendor>`. Everything else follows `policy.unsigned`. The default is `require-approval`.
7. **Ambiguous signatures.** A commit with more than one signature header, only a `gpgsig-sha256` header, or an unknown `gpgsig*` header is refused, so Git and Tenun never disagree about what was signed.
8. **Leaked keys.** A commit that adds something shaped like a private key or a known vendor's token (AWS, GitHub, GitLab, Anthropic, OpenAI, Stripe, Slack, Google, npm, PyPI, Hugging Face, SendGrid) needs an approval, even if a later commit removes it, because it stays in the history. Reports name the file, line and kind, never the value. Commits signed by a root key aren't scanned.

**Approval.** In the Action, "approved" means a person's latest review is `APPROVED` on **exactly the head commit** being checked. That person must have write access (checked through the collaborator-permission API). They must not be a bot, the pull request's author, or an account GitHub maps to an author or committer e-mail of a commit in it. The account that actually *pushed* is excluded only by the ruleset option "Require approval of the most recent reviewable push", so turn it on. The Action fails closed if it can't list the pull request's commits, or if there are 250 or more (GitHub's limit). An approval of an earlier push doesn't count. Also turn on the ruleset option "Require approval of the most recent reviewable push". On the command line, `--approved` is your own statement.

**Push time, not commit date.** Git commit dates are set by whoever makes the commit, so an agent could backdate them. `verify` judges expiry at `--pushed-at`. The GitHub Action passes the time GitHub created the head commit's first check suite, falling back to the event's time. The default is now.

**Trust anchors come from the base.** `.tenun-trust.json` is read from the base of the range (`a` in `a..b`); in the Action, from the base branch's tip. A pull request can't make itself a root. The first set-up pull request has no file on its base. It is judged by its own copy only with `--allow-bootstrap` (Action input `allow-bootstrap`), and the report marks the run `bootstrap`. Adding the file then needs a human approval, even when the set-up commit is signed by a root the new file names, because those roots vouch only for themselves. `--allow-bootstrap` is refused, and never suggested, in these cases:
- the default branch already has a trust file;
- the range isn't `base..head`;
- it's a push event;
- the clone is shallow. Bootstrap is refused when the base's history ever contained `.tenun-trust.json`, so deleting the file can never reset the roots.

**Revocation.** A revoke record carries `keep: <sha>…`. By default that is the HEAD of the **pinned** `remote` in `.tenun-trust.json`, which `tenun trust init` sets from `remote.origin.url` when one exists. Without a pin, the URL comes from `.git/config`, which an agent sharing your clone can change, and `tenun revoke` prints a warning. `ls-remote` runs outside any repository, with no global or system Git config. `tenun revoke` prints the commit it keeps. It walks back from each kept tip through commits that are unsigned or signed by the revoked chain, meaning the agent and every sub-grant below it, which the same revoke cuts. It stops at commits anyone else signed. If it finds the chain's commits there, it refuses: that is the agent's own work, perhaps under an unsigned tip. `--keep-anyway` keeps them after you've reviewed them, and prints a warning for each one. When a pinned remote can't be read, `revoke` says the pin may be stale, and how to update it. You can always say what to keep with `--keep <sha>` or `--keep-none`. Commits already in the kept history stay accepted. Later commits under the revoked grant, and under any sub-grant below it, are refused. The revoke is anchored in `.tenun-trust.json` on your current branch, and Tenun warns if that is not your default branch. Floors must be full commit SHAs.

**Rollback.** Signatures stop anyone from forging or widening a grant. They don't stop someone with push access from force-pushing `refs/tenun/trust` back to a tip from before a revoke. GitHub rulesets target only branches and tags, so they can't protect `refs/tenun/*`. Push rulesets restrict the files in new commits, and a rollback adds none. So `verify` refuses a trust history that doesn't contain:
- `--trust-floor <sha>`: the Action keeps the last tip a run saw in its cache, which only base-branch runs write. This is weak: pushing `refs/tenun/trust` starts no workflow (GitHub documents push workflows for branches and tags only), so a revoked agent can roll back before any run has seen the revoke;
- `trust_floor` in `.tenun-trust.json` on the base. This is the anchor that counts. `tenun revoke` writes it by default as a root-signed commit on your current branch. Push it with the revoke (`git push --atomic origin HEAD refs/tenun/trust`). The revoke is protected once that commit is on the protected branch, not before. If your branch needs a pull request, merge it quickly;
- the last tip this clone saw.

Within the history, a commit that drops a record changes nothing, because every record any commit held counts. Residual risk: between a revoke and its anchor reaching the protected branch, a rollback goes undetected unless a CI run already saw the new tip.

## Agents without a Tenun key (policy)

Tenun doesn't build its own line attribution. For commits without a Tenun key, it reads the records agents and other tools already leave:
- bot and agent accounts as author or committer (Copilot coding agent, `claude[bot]`, Cursor's agent, the Codex connector, Devin, Jules, Gemini Code Assist, Amp, aider);
- `Co-authored-by:` and `Agent-Logs-Url:` trailers, and Claude Code's "Generated with" line;
- GitHub's signature on bot commits (labelled, not checked by Tenun);
- git-ai notes (`refs/notes/ai`);
- Agent Trace records (`refs/notes/agent-trace`, or `.agent-trace/` files the commit adds).

The vendor picks the policy:

```json
"policy": {
  "unsigned": "require-approval",
  "unsigned_agents": "require-approval",
  "agents": {
    "copilot": { "action": "allow", "scope": ["docs/"] },
    "codex":   { "action": "refuse" }
  }
}
```

The actions are `refuse` and `require-approval`. **`allow` is not honoured for vendors**: such commits need an approval. Vendor evidence can be forged. Trailers, notes and author names are typed by whoever commits. Even GitHub's `author.login` follows the author e-mail, and its "verified" flag is about the committer. So a revoked agent could drop its signature and pose as Copilot. Changes to `.tenun-trust.json` always need a root signature.

Vendor records are weaker evidence than a Tenun key. Anyone can write a trailer or a note, and the author field is whatever the committer typed. `verify` and the exports say which kind each commit has: `agent` (Tenun key), `vendor-agent` (vendor records, with the evidence listed), or `unsigned`. An agent that leaves no trace looks like a person. That is why `unsigned` defaults to `require-approval`. The Agent Trace and git-ai formats are read on a best-effort basis. Check them against each tool's current output.

## Audit log and evidence

Every grant, revoke, `verify` run, verified commit and refused attempt (hook or check) is appended to `.git/tenun/audit.jsonl`, or to `$TENUN_AUDIT_LOG`. Each entry carries the SHA-256 of the entry before it, and its own hash over a canonical form. Editing, removing or reordering an entry breaks the chain.

```sh
tenun audit verify [--expect-head <hash>]     # chain intact from entry 1? is the kept head one of its entries?
tenun audit head                              # entry count and head hash: keep it somewhere else
tenun audit export --since 2026-11-01 --format jsonl|csv [--out file]
tenun audit report [--since …] [--range origin/main..HEAD] --out evidence.md
```

The report is one page for an auditor. It covers:
- the root keys;
- every agent: who authorized it, through which chain, for which paths and actions, when, and until when;
- revocations, and the history they kept;
- every refusal;
- the checks that ran;
- whether the log's chain verifies, with its head hash.

In CI, the Action keeps the JSON report, the log and the evidence report as a workflow artifact.

For dashboards, `tenun status --json` and `tenun report --json --since <date>` print the same facts as one read-only JSON document (agents, grants, activity by day, refusals, approvals, audit chain).

The log is tamper-*evident*. A live log must start at entry 1 from the genesis hash, so cutting entries from the start is caught. `--expect-head` passes only if the kept hash is an entry of the intact chain. Someone who can write the file can still rebuild the whole chain from scratch. Only a head hash kept elsewhere (`--expect-head`) detects that. In CI the log is new each run (it's kept as an artifact). `tenun audit verify --export` checks an export that starts later than entry 1. The signed records on `refs/tenun/trust` are the authoritative source for who authorized what.

## Fail-safe: Tenun down never blocks Git

Plain Git stays the source of truth. The guard hooks block only on a refusal (exit 1). If the `tenun` binary is missing, crashes, can't decide (`tenun guard` exits 3) or runs longer than `TENUN_HOOK_TIMEOUT` seconds (default 20), the hook prints a warning, adds a line to `<git common dir>/tenun/hook-incidents.log` and lets the commit or push go ahead. `tenun verify` still judges those commits later. Set `git config tenun.hookFailClosed true` to block on such failures instead.

`scripts/tenun-off.sh <repo>` turns Tenun off in one command and needs only `sh` and `git`. It removes the hooks (putting back any older hook), removes the Claude Code guard and unsets the per-worktree signing config. Commits, `.tenun-trust.json`, `refs/tenun/trust` and the audit log stay. `tenun trust install` turns it back on.

The merge driver ([MERGE_DRIVER.md](MERGE_DRIVER.md)) falls back to `git merge-file` when tenun is missing or fails.

## Limits (say these out loud)

- **Scopes hold only against agents that run as a different OS user, with their own clone.** Agent keys are plain files, because Git signs with them unattended. An agent with a shell running as your OS user can:
  - read other agents' keys;
  - change your `.git/config` and hooks, which run code as you;
  - edit your working tree and try to get you to root-sign something.

  The root key is encrypted, so the agent can't sign with it **on its own**. Before a root signature, Tenun lists every change to the trust file and asks you to type `sign`. It escapes control characters, so a label can't redraw the screen. A same-user agent could still keylog or trojan your tools. A linked worktree (`agent new --worktree`) shares `.git` with you, so it is *not* isolation; `agent new` says so. For real separation, give each agent its own OS user (or container or VM) and its own `git clone`, pushing through the remote, with no access to your home directory. Don't put `TENUN_ROOT_PASSPHRASE` anywhere an agent can read it. Keys held by the OS keychain or Secure Enclave come later.
- **The required check depends on GitHub settings.** Use the example workflow: `pull_request_target`, never checking out or running the PR's code. Require the check by name and source, with stale approvals dismissed and code-owner review of `.github/**`. Residual risk: GitHub matches a required check by name and app, so another Actions workflow could report a check with the same name. Tenun refuses PRs that change workflows without a root signature or an approval. The strongest setup is an organization ruleset that requires this workflow from a separate, protected repository.
- **Quantum resistance covers agent commits only, and is experimental.** `tenun agent new --quantum-resistant` (needs OpenSSH 10.5) gives an agent OpenSSH's combined ML-DSA-44 + Ed25519 key. Both signatures must verify, so a quantum computer alone can't forge the agent's commits. Root keys, grants, revokes and the hub still use Ed25519 only: someone who could break a root key could write their own grants. Tenun checks the ML-DSA half with the RustCrypto `ml-dsa` crate, which hasn't had an independent audit; the Ed25519 half is always checked too. GitHub may show these commits as unverified. Each signed commit is about 5 KB larger.
- **Hooks can be skipped.** `git commit --no-verify` skips `pre-commit` and `git push --no-verify` skips `pre-push`. An agent with shell access can also edit or delete hooks and `.claude/settings.local.json`. In 2026 attackers planted malicious hooks in agent settings (Mini Shai-Hulud). Only the required server check is a control. Make `tenun verify` a required status check with a branch ruleset.
- **The Claude Code hook covers Claude's file-editing tools** (Edit, Write, MultiEdit, NotebookEdit), and refuses paths outside the agent's own worktree. A shell command (`Bash`) that writes a file is not stopped before it runs. The `pre-commit` hook and the server check still catch it.
- **Codex and Cursor:** run `tenun guard path <file>` from their hook points where they allow a pre-edit command. The Git hooks and the server check cover them in every case.
- **The trust ref is tamper-evident, not tamper-proof.** Every record is signed, so a writer can't forge or widen a grant. A force-push rollback is refused against the floors under "Rollback". Without any floor (a fresh clone, an evicted cache, no `trust_floor` anchor), it isn't detected. GitHub can't restrict who pushes `refs/tenun/*`.
- **A signature says which key made a commit and who authorized that key.** It doesn't say the code is correct. Revocation stops future work. It doesn't undo merged code.
- **Keys are files.** Anyone who can read `~/.tenun/agents/*/id_ed25519` can sign as that agent until the grant expires or is revoked. Use short expiries. Keys held by the OS keychain come later.
- **The leaked-key check knows common formats only.** It doesn't find ordinary passwords, encoded or split keys, or keys in files over 8 MB. The pre-commit hook stops an agent's commit when it finds one. For a false alarm, commit with `--no-verify` and have a person approve it. Replace a real key that was ever pushed.
- **The locks on AI tool files work at the check, not on disk.** An agent can still edit its own copy, which can affect tools running in that worktree. The change can't pass `tenun verify` without a person.
- **Paths Tenun can't judge are refused.** Paths that aren't valid module paths (for example ones containing `:` or `\`, or a `.git` segment) are covered by no scope.
- **Symlinks and case.** An in-scope symlink (`api/link -> ../billing`) is itself an in-scope change. Local tools may write through it, but the resulting commit to `billing/` is still refused. Scopes compare paths case-sensitively, as Git does.
- **Windows.** Agent key permissions (0600) are checked on Unix only, and the hook scripts need a POSIX shell (Git for Windows ships one).
