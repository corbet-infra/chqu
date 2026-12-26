#!/usr/bin/env bash
# fwd-signin refuses before it reads a secret or asks anything: stand-ins for sops and curl record their calls.
set -uo pipefail
here=$(cd "$(dirname "$0")" && pwd)
dir=$(mktemp -d); trap 'rm -rf "${dir:?}"' EXIT
mkdir "$dir/bin"
for p in sops curl; do printf '#!/bin/sh\necho "%s $*" >> "%s/calls"\n' "$p" "$dir" > "$dir/bin/$p"; chmod +x "$dir/bin/$p"; done
export PATH="$dir/bin:$PATH"
unset FWD_SIGNIN_DOMAINS FWD_SIGNIN_SOPS FWD_SIGNIN_FORGE
fail=0
ok() { echo "ok   $1"; }; bad() { echo "FAIL $1"; fail=1; }
if bash "$here/fwd-signin" a.example.test "$dir/c" > /dev/null 2>&1; then bad "ran without settings"; else ok "needs its domains"; fi
export FWD_SIGNIN_DOMAINS='example.test' FWD_SIGNIN_SOPS="$dir/idp.yml" FWD_SIGNIN_FORGE=forge.other.test
for h in example.test a.example.test.evil a.evilexample.test 'a.example.test/x' other.test; do
  if bash "$here/fwd-signin" "$h" "$dir/c" > /dev/null 2> "$dir/err"; then bad "$h accepted"; else grep -q 'no forward host' "$dir/err" && ok "$h refused" || bad "$h: $(cat "$dir/err")"; fi
done
[ -e "$dir/calls" ] && bad "a secret was read or a request made before the refusal" || ok "nothing was read or asked"
for h in a.example.test forge.other.test; do
  bash "$here/fwd-signin" "$h" "$dir/c" > /dev/null 2> "$dir/err" || true
  grep -q 'no forward host' "$dir/err" && bad "$h refused" || ok "$h is taken"
done
exit "$fail"
