#!/bin/bash
# Gives a new worktree the libraries the main checkout has built already, so that its first build compiles only our own crates:
#   seed_target.sh           in the worktree, before the first cargo command
from=$(dirname "$(git rev-parse --path-format=absolute --git-common-dir)")/target/debug to=$(git rev-parse --show-toplevel)/target/debug
[ -d "$to" ] && { echo "already has a build"; exit 0; }
[ -d "$from/deps" ] || { echo "nothing to copy"; exit 0; }
mkdir -p "$to"
# Of each library the newest copies only; ours and the tests are left out, they are built for the path of the worktree.
(cd "$from" && find deps build .fingerprint -mindepth 1 -maxdepth 1 ! -name '*hap_*' ! -name 'hap-*' ! -name 'haproxy*' ! -name '*.o' -print0) |
  tar -C "$from" --null -T - -cf - | tar -C "$to" -xf -
echo "copied $(du -sh "$to" | cut -f1)"
