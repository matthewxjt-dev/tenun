#!/bin/sh
# tenun-off.sh <repo> [--keep-signing]
#
# One-command rollback for a plain Git repository that uses Tenun trust.
# Needs only sh and git: it works when the tenun binary is missing or broken.
#
# Removes, in the repository and every linked worktree:
#   - the Tenun pre-commit and pre-push hooks (an older hook that Tenun kept
#     as <name>.pre-tenun is put back);
#   - the Claude Code guard in <worktree>/.claude/settings.local.json;
#   - the per-worktree signing config Tenun set (commit.gpgsign, tag.gpgsign,
#     gpg.format, user.signingkey), unless --keep-signing.
# Keeps: commits, branches, .tenun-trust.json, refs/tenun/trust, the audit
# log and keys (they are data; plain Git ignores them). Undo: tenun trust install.
set -eu
repo=${1:?usage: tenun-off.sh <repo> [--keep-signing]}
keep_signing=${2:-}
cd "$repo"
git rev-parse --git-dir >/dev/null
hooks=$(git rev-parse --git-path hooks)
case $hooks in /*) ;; *) hooks="$PWD/$hooks" ;; esac
for kind in pre-commit pre-push; do
  h="$hooks/$kind"
  if [ -f "$h" ] && grep -q 'tenun-guard' "$h"; then
    rm -f "$h"
    if [ -f "$h.pre-tenun" ]; then mv "$h.pre-tenun" "$h"; fi
    echo "removed $kind hook"
  fi
done
git worktree list --porcelain | sed -n 's/^worktree //p' | while IFS= read -r wt; do
  s="$wt/.claude/settings.local.json"
  if [ -f "$s" ] && grep -q 'guard claude-code' "$s"; then
    python3 - "$s" <<'EOF' || echo "warning: could not edit $s; remove its 'guard claude-code' hook by hand" >&2
import json, sys
p = sys.argv[1]
d = json.load(open(p))
pre = d.get("hooks", {}).get("PreToolUse", [])
d["hooks"]["PreToolUse"] = [m for m in pre if "guard claude-code" not in json.dumps(m)]
if not d["hooks"]["PreToolUse"]:
    del d["hooks"]["PreToolUse"]
if not d["hooks"]:
    del d["hooks"]
json.dump(d, open(p, "w"), indent=2)
EOF
    echo "removed Claude Code guard in $wt"
  fi
  if [ "$keep_signing" != "--keep-signing" ]; then
    for k in commit.gpgsign tag.gpgsign gpg.format user.signingkey; do
      git -C "$wt" config --worktree --unset-all "$k" 2>/dev/null || true
    done
  fi
done
[ "$keep_signing" = "--keep-signing" ] || echo "unset per-worktree signing config"
echo "Tenun is off for $repo. Plain git commit and git push work as before."
