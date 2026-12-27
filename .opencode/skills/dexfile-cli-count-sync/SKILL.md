---
name: dexfile-cli-count-sync
description: Keep the number of subcommands that dexfile-cli states in step with its code, in the docs, the skills and the GitHub description. Use after any change in this repo that adds, removes or renames a subcommand, and before a push, a merge or a release. Read-only until something is stale.
---

# Counts of dexfile-cli

1. Run `python3 .opencode/skills/dexfile-cli-count-sync/scripts/check_counts.py` from the repo. It counts the subcommands in `Main.java` and compares every place that states the number, including the GitHub description. `--no-github` leaves the description out, which is how CI runs it.
2. Fix each place it names. A new or renamed subcommand also needs its row or entry in the README's command table and the `dexfile` skill: the script checks numbers, not text.
3. Read the GitHub description too: `gh repo view FlyPhantomFly/dexfile-cli --json description`. It should still say what the project does. It shows what is published, so change it when the change reaches the default branch, not before: `gh repo edit FlyPhantomFly/dexfile-cli --description "..."`. That is public, so it needs the user's go-ahead, like a push.
4. After a release, read the release notes and the version numbers in the docs once more, then run the script again.
