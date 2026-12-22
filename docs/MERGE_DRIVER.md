# Merge driver for JSON, plists and project.pbxproj

Two agents adding an entry at the same spot of a JSON file, a plist or an Xcode `project.pbxproj` is the most common conflict in an agent fleet. Plain Git calls it a conflict even though both changes are additions. `tenun merge-driver` keeps both.

## What it does

1. It runs Git's own merge (`git merge-file --diff3`). A clean result is used as is.
2. For each conflict where both sides only **inserted** lines after the same base lines (a trailing comma aside), it keeps both insertions, ours first. In JSON it adds the comma between them.
3. It refuses (leaves the conflict) when both sides add the same key, or when the base lines were edited.
4. It keeps the result only if the whole file still parses: JSON with a JSON parser, plists and pbxproj with `plutil -lint`. Without `plutil`, a plist union is never claimed valid.

In every other case you get Git's normal conflict markers. It never resolves a real edit-edit conflict.

## Set up (per repository)

```sh
git config merge.tenun.name "Tenun insert-union merge"
git config merge.tenun.driver 'tenun merge-driver %O %A %B %P; rc=$?; [ $rc -le 1 ] || git merge-file %A %O %B'
printf '*.json merge=tenun\n*.plist merge=tenun\n*.pbxproj merge=tenun\n' >> .gitattributes
```

The tail after `;` is the fail-safe. If `tenun` is missing or crashes (exit code above 1), Git's plain three-way merge runs instead, so a broken Tenun never leaves you with only one side.

Remove it: delete the lines from `.gitattributes` and run `git config --unset merge.tenun.driver`.
