#!/bin/sh
# Commit as him, with the checks that have to run before a commit runs.
#
# The pre-commit hook in .githooks does two things: it refuses a commit whose
# identity is not his, and it refuses a commit whose staged bytes are not the
# tree's. This environment injects core.hooksPath=/dev/null, so the hook only runs
# when the command line names it - which means it runs when someone remembers the
# flag and silently does nothing when they do not. This script is that memory: it
# names the hooks path itself, pins both identities in the environment so there is
# nowhere left to type them, runs both checks before committing, commits, and reads
# the commit back.
#
#     scripts/commit.sh -F message.txt
#
set -eu

cd "$(dirname "$0")/.."

# Before anything is staged into a commit: a commit that cannot be pushed is a
# commit that exists only here. --no-push-check is the first argument, for a
# deliberately local commit; anything else goes to git commit as written.
push_check=1
if [ "${1:-}" = "--no-push-check" ]; then
    push_check=0
    shift
fi
if [ "$push_check" = 1 ]; then
    sh scripts/check_push_access.sh || exit $?
fi

NAME="Venkata Satya Samrudh Dwivedula"
EMAIL="samrudhdwivedula12@gmail.com"
export GIT_AUTHOR_NAME="$NAME" GIT_AUTHOR_EMAIL="$EMAIL"
export GIT_COMMITTER_NAME="$NAME" GIT_COMMITTER_EMAIL="$EMAIL"

intends=$(git diff --cached --name-only)
if [ -z "$intends" ]; then
    echo "commit: nothing staged; stage the change you mean to commit" >&2
    exit 2
fi

python3 scripts/check_commit_identity.py --staged-identity || exit 1
# Make the staging true before asking whether it is: git add skips a file whose stat the index
# remembers (this box sets core.checkStat=false) and skips an assume-unchanged path whatever its
# bytes are, so check_staged could refuse work the lane did stage - and a lane refused here
# commits by hand. index_repair compares the index blob with the hash of the bytes on disk and
# stages what differs, so a refusal below means the repair failed, not that the lane should retry.
python3 scripts/index_repair.py || exit 1
intends=$(git diff --cached --name-only)
# shellcheck disable=SC2086
python3 scripts/check_staged.py --intends $intends || exit 1

# A commit that changes the page or one of the files the page loads must carry a
# stamp describing them. Without this, build.json keeps describing a page nobody
# is served, and nothing notices until a shared check looks at the live site.
if git diff --cached --name-only | grep -qE '^(index\.html|docs/charts/|docs/screen-)'; then
    python3 scripts/check_build_stamp.py || {
        echo "commit: the page or an asset changed without a new stamp; run scripts/stamp_build.py --write" >&2
        exit 1
    }
fi

git -c core.hooksPath=.githooks commit -q "$@"

# Every file in the commit, not only the ones staged here: a corrupted blob has
# landed in a file this script had just added. The comparison is against the
# working file's own hash, never against git status, because the failure mode is
# git believing a file is clean while the bytes it recorded are not the file.
for path in $(git show --name-only --format= HEAD); do
    [ -f "$path" ] || continue
    committed=$(git rev-parse "HEAD:$path")
    working=$(git hash-object "$path")
    if [ "$committed" != "$working" ]; then
        echo "commit: HEAD:$path is $committed but the working file hashes to $working" >&2
        echo "commit: the commit does not carry the file it claims to carry" >&2
        exit 1
    fi
done

read_back=$(git log -1 --format='%an <%ae> / %cn <%ce>')
want="$NAME <$EMAIL> / $NAME <$EMAIL>"
if [ "$read_back" != "$want" ]; then
    echo "commit: the commit was made as $read_back, which is not him" >&2
    exit 1
fi
echo "commit: $(git log -1 --format='%h') by $read_back"
