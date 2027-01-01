#!/bin/sh
# Push this landing, with the token read from the file GITHUB_TOKEN_FILE names.
#
# The gate in front of this never holds a credential: land.py runs the guards and then calls
# this, and the token arrives in the environment for one command. Refusing (exit 3) when it is
# missing rather than pushing anonymously, because a push that fails for want of a token looks
# like a rejected landing and would be retried as one.
set -eu
root="$1"
if [ -z "${GITHUB_TOKEN_FILE:-}" ]; then
  echo "REFUSED: GITHUB_TOKEN_FILE is not set, so this landing has no credential and cannot push" >&2
  exit 3
fi
if [ ! -r "$GITHUB_TOKEN_FILE" ]; then
  echo "REFUSED: GITHUB_TOKEN_FILE names $GITHUB_TOKEN_FILE, which is not readable" >&2
  exit 3
fi
exec git -C "$root" -c credential.helper="!f() { echo username=x-access-token; echo password=\$(cat $GITHUB_TOKEN_FILE); }; f" push origin HEAD:main
