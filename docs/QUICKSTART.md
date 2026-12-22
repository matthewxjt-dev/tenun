# Quickstart: control what an AI agent may change (5 minutes)

You will give an agent its own key and a scope (`api/`), watch Git sign its commits, and watch an edit outside that scope get refused, first on the agent's machine and then by the check your server runs.

This works on any existing Git repository. It needs `git` 2.34 or newer and `ssh-keygen`. Both ship with Git for macOS, Linux and Windows. No Tenun server and no account.

Every block below runs in order in Tenun's test suite (`crates/tenun-cli/tests/trust_quickstart.rs`). The only exceptions are the install line and the GitHub step, which need the network.

## 0. Install

<!-- skip-test -->
```sh
cargo install --locked --git https://github.com/matthewxjt-dev/tenun tenun-cli
```

There are no prebuilt binaries yet, so this builds from source. You need Rust (stable).

## 1. A repository

Use your own, or make a small one:

```sh
git init -q demo && cd demo
mkdir -p api billing
printf 'def routes():\n    return []\n' > api/routes.py
printf 'def charge(amount):\n    return amount\n' > billing/charge.py
git add . && git commit -q -m "Start"
```

## 2. Turn on agent trust

```sh
tenun trust init
tenun trust commit -m "Set up Tenun trust"
```

This does three things:
- It makes your root key (`~/.tenun/root/id_ed25519`) and asks you for a passphrase (at least 12 characters). Only root keys may authorize agents. The key file is encrypted, so an agent can't sign with it on its own. Tenun asks for the passphrase each time it signs as root, and lists every change to the trust file first.
- It writes `.tenun-trust.json`, which lists the root keys. `tenun trust commit` commits only that file, signed by your root key, after showing the change and asking you to type `sign`. Only root-signed commits may change it later.
- It installs the `pre-commit` and `pre-push` guard hooks.

## 3. Give an agent a key and a scope

```sh
tenun agent new --label "claude #1" --scope api/ --expires-in 8h --worktree ../claude-1
```

The agent gets its own worktree, `../claude-1`, and its own key, kept outside the repository. It also gets a grant you signed: `api/` only, for 8 hours. Git in that worktree now signs every commit with the agent's key. If you use Claude Code there, a hook stops it before it edits a file outside `api/`.

## 4. An edit inside the scope

```sh
cd ../claude-1
printf 'def routes():\n    return ["/health"]\n' > api/routes.py
git commit -q -am "Add a health route"
git log --show-signature -1 --format=%s
```

Plain Git shows `Good "git" signature`. You don't need Tenun to check it.

## 5. An edit outside the scope is refused

<!-- expect: refused -->
```sh
printf 'def charge(amount):\n    return 0\n' > billing/charge.py
git commit -q -am "Make everything free"
```

You'll see a line like this, and nothing is committed:

```text
tenun: refused: claude #1 may not change billing/charge.py: grant 3f9a1c27e0 covers api/
```

## 6. The hook is a convenience. The server check is the gate

An agent (or anyone) can skip local hooks:

```sh
git commit -q --no-verify -am "Make everything free"
```

The check your server runs doesn't depend on the agent's machine:

<!-- expect: refused -->
```sh
tenun verify main..HEAD
```

```text
COMMIT   SIGNER    STATUS         DETAIL
1b2c3d4  claude #1 ok             inside grant 3f9a1c27e0 (api/)
5e6f7a8  claude #1 refused        claude #1 may not change billing/charge.py: grant 3f9a1c27e0 covers api/
5e6f7a8: claude #1 may not change billing/charge.py: grant 3f9a1c27e0 covers api/
```

`tenun verify` checks the signature, the grant, every changed path, expiry at push time and revocation. It exits 1 when anything is refused. That makes it a required check.

## 7. Make it required on GitHub

<!-- skip-test -->
```sh
git push origin main refs/tenun/trust
mkdir -p .github/workflows
curl -fsSL https://raw.githubusercontent.com/matthewxjt-dev/tenun/main/integrations/github-action/verify-example.yml \
  -o .github/workflows/tenun-verify.yml
```

In the workflow, replace `<TENUN_COMMIT_SHA>` with the Tenun commit you reviewed (both places), and commit it. The workflow runs from `pull_request_target`, so a pull request can't swap in its own copy, and it never runs the pull request's code. Then go to **Settings > Rules > Rulesets** for `main`:
- require the status check **`tenun-verify / verify`** from GitHub Actions;
- require 1 approval and dismiss stale approvals on new commits;
- require code-owner review for `.github/**` and `.tenun-trust.json`.

It's a free GitHub Action and nothing is hosted. With those settings, the check is built to fail a pull request whose agent stepped outside its grant. We haven't yet confirmed on github.com that a `pull_request_target` run satisfies the required check on the PR head; check it on your repository before relying on it. Commits with no Tenun key, such as a person's or an agent's that doesn't sign, need an approval of the current head by someone with write access. Tenun excludes the accounts GitHub maps to the commits' authors and committers. Excluding whoever actually pushed is the ruleset option "Require approval of the most recent reviewable push". After you approve, re-run the check. The remaining risks, including a look-alike check from another workflow, are in [HOW_IT_WORKS.md](HOW_IT_WORKS.md#limits-say-these-out-loud).

## 8. Evidence for an auditor

```sh
tenun audit report --out evidence.md
tenun audit verify
```

`evidence.md` is one page. It shows who authorized which agent, for which paths, until when, and every refused attempt. It ends with the head hash of the tamper-evident audit log.

## Undo

```sh
cd ../demo
tenun revoke "claude #1" --keep-none
```

Revoking stops future work under the grant. `--keep-none` refuses everything the agent made that isn't merged yet. To keep reviewed history, pass the SHA of a commit you reviewed *as the tip* (`--keep <sha>`). `revoke` refuses if the agent's own commits sit under it, for example hidden beneath an unsigned commit. Or set `"remote"` in `.tenun-trust.json` and let `revoke` keep that remote's HEAD. Don't pass a local branch name: the agent's worktree shares your refs and could move it. `revoke` also root-signs an anchor commit on your branch. Push both together (`git push --atomic origin HEAD refs/tenun/trust`) so a force-pushed trust ref can't quietly undo the revoke.

This quickstart runs the agent as you, in a linked worktree, to keep it short. That is a demo, not isolation: for real use, give each agent its own OS user and its own clone (see [HOW_IT_WORKS.md](HOW_IT_WORKS.md#limits-say-these-out-loud)).

Next: [HOW_IT_WORKS.md](HOW_IT_WORKS.md) has the full model and its limits. It covers delegation, revocation, agents that don't sign, and why a local hook is never the control.
