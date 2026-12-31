#!/bin/sh
# Prove this repository can push before anything is committed.
#
# A commit that cannot be pushed exists only on the machine that made it, and that
# is the one state this repository never allows: the page is served from git, so a
# local-only commit is a landing everyone believes happened. The check has to be a
# write, not a read - `git ls-remote` passes on a public repository with no
# credential at all, which is exactly the case it would be there to catch. A
# dry-run push authenticates and writes nothing.
#
# Exit 0 when the push would succeed, or when there is no remote to push to (a
# scratch repository has nothing to lose). Exit 3 with git's own message when it
# would not.
#
#     sh scripts/check_push_access.sh
set -u

branch=$(git rev-parse --abbrev-ref HEAD 2>/dev/null) || branch=""
remote=$(git config --get "branch.$branch.remote" 2>/dev/null) || remote=""
[ -n "$remote" ] || remote=origin

if ! git remote | grep -qx "$remote"; then
    echo "push check: no remote named $remote; this repository has nowhere to push, so nothing is lost by committing here"
    exit 0
fi

# A push that would be rejected for being behind is the same corner as one that
# cannot authenticate: the commit is real and cannot leave. This is checked first so
# a tree that is behind gets that message rather than a credential error it does not
# have - the dry-run below fails on the non-fast-forward too.
git fetch --quiet "$remote" "$branch" 2>/dev/null || true
if git rev-parse --verify --quiet "refs/remotes/$remote/$branch" >/dev/null; then
    if ! git merge-base --is-ancestor "refs/remotes/$remote/$branch" HEAD; then
        echo "push check: $remote/$branch holds commits this tree does not, so a commit here" >&2
        echo "push check: could not be pushed. Another lane landed something real: fetch it and" >&2
        echo "push check: merge or rebase deliberately, then commit. Nothing was committed." >&2
        exit 4
    fi
fi

if output=$(git push --dry-run --quiet "$remote" "HEAD:refs/heads/$branch" 2>&1); then
    echo "push check: $remote would accept $branch"
    exit 0
fi

echo "push check: cannot prove write access to $remote for $branch, so nothing was committed" >&2
printf '%s\n' "$output" >&2
echo "push check: give git a credential route (GIT_ASKPASS or a credential helper), or commit deliberately local with --no-push-check" >&2
exit 3
