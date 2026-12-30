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
# shellcheck disable=SC2086
python3 scripts/check_staged.py --intends $intends || exit 1

git -c core.hooksPath=.githooks commit -q "$@"

read_back=$(git log -1 --format='%an <%ae> / %cn <%ce>')
want="$NAME <$EMAIL> / $NAME <$EMAIL>"
if [ "$read_back" != "$want" ]; then
    echo "commit: the commit was made as $read_back, which is not him" >&2
    exit 1
fi
echo "commit: $(git log -1 --format='%h') by $read_back"
