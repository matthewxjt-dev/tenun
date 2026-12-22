# Tenun GitHub Actions

## `verify`: the agent trust check (free)

[`verify/action.yml`](verify/action.yml) runs `tenun verify` on every push and
pull request. It checks every commit: the Tenun SSH signature verifies, the
agent's grant chains to a root in `.tenun-trust.json` on the base branch, every
changed path is inside the grant, the grant had not expired at push time and
was not revoked. Commits without a Tenun key follow the repository's policy
(by default they need an approved review). The result is a pass or fail check
plus a table on the job page, for example "2 agents, 9 commits, all inside
their grants" or "claude #3 may not change billing/charge.py: grant 1e2f3a4b5c
covers api/".

Copy [`verify-example.yml`](verify-example.yml) to `.github/workflows/` and pin it. Set both `<TENUN_COMMIT_SHA>` placeholders to the Tenun commit you reviewed. Third-party actions inside are pinned to commit SHAs. The Tenun binary is built at that commit and cached under a key that includes it.

**Why `pull_request_target`.** With `pull_request`, GitHub runs the workflow file from the pull request, so a pull request could replace the check. `pull_request_target` runs your base branch's copy. The action fetches the pull request's commits as Git objects (`refs/pull/N/head`) and never checks out, builds or runs them. Keep it that way: never add a step that runs PR code in this job.

**Ruleset settings (required for the check to mean anything):**
- require status check **`tenun-verify / verify`** from GitHub Actions;
- require a pull request with at least 1 approval, and "Require approval of the most recent reviewable push";
- dismiss stale approvals on new commits;
- require code-owner review, with CODEOWNERS covering `.github/**` and `.tenun-trust.json`.

**What it reads from GitHub:**
- the reviews: approval counts only for the exact head commit, by a member who isn't the author or a bot;
- the PR's commits: accounts GitHub maps to their author and committer e-mails may not approve it. If the list can't be read, or holds 250 or more commits (GitHub's limit), the check fails closed. The account that pushed is excluded only by the ruleset option below;
- each approving reviewer's repository permission: only write, maintain or admin count;
- the head commit's first check suite: the push time that expiry is judged at.

After approving, re-run the check. It also caches the last trust tip it saw and refuses a rolled-back `refs/tenun/trust` (`--trust-floor`).

**Residual risks:**
- A required check is matched by name and app, so another GitHub Actions workflow could report a check with the same name. Tenun refuses PRs that change `.github/workflows/` without a root signature or an approval, and code owners must review them. For the strongest setup, an organization ruleset can require this workflow from a separate, protected repository.
- GitHub rulesets can't protect `refs/tenun/*`, and a push to it starts no workflow, so the cached floor rarely sees a fresh revoke. `tenun revoke` anchors the revoke in `.tenun-trust.json`; push that commit with the trust ref.
- On `push` to `main`, the run only reports. GitHub's merge, squash and rebase commits carry no Tenun keys, so the pull request check is the gate.
- Turn on "Require approval of the most recent reviewable push" in the ruleset.
- Check on a real repository that `pull_request_target` check runs show up as the required check on the PR head. This hasn't been tested on github.com yet.

Permissions: `contents: read`, `pull-requests: read`, `checks: read`. No secrets, no hosted service.
