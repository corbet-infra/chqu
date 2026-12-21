#!/usr/bin/env bash
# The files of a pocketdecl release, made by the release run (`cidr release build`; the tests ran on the commit): one
# static x86_64 Linux executable (musl, linked by the toolchain's own rust-lld), named
# pocketdecl-v<version>-x86_64-unknown-linux-musl. The version and the output directory come from the release run;
# promotion adds SHA256SUMS. The `ring` crypto library (via rustls) compiles a little C, which needs a C compiler for the
# musl target: this script obtains it, pinned (below; the same one .ci/ccid.toml [runtime] names for verify); the machine's
# glibc compiler cannot do it (its headers redirect to glibc-only symbols). cidr 0.1.3 builds bare, so the compiler is found
# here rather than from the release run's runtime wrap.
set -euo pipefail
: "${CIDR_RELEASE_DIR:?run by cidr release build}"
: "${CIDR_RELEASE_VERSION:?run by cidr release build}"
: "${CIDR_RELEASE_PROGRAM:?run by cidr release build}"
target=x86_64-unknown-linux-musl
# cidr hands one program per build (`CIDR_RELEASE_PROGRAM` is that program's name in .ci/release.toml); only it is built.
[ "$CIDR_RELEASE_PROGRAM" = "pocketdecl" ] || { echo "CIDR_RELEASE_PROGRAM=$CIDR_RELEASE_PROGRAM names no released program" >&2; exit 1; }
root=$(git rev-parse --show-toplevel)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
git -C "$root" archive HEAD:pocketdecl | tar -x -C "$work"
export CARGO_TARGET_DIR="$work/target"
# No compiler cache or wrapper of the job's environment may touch the release's bytes: the same commit must give the same
# file on any machine (a rebuild by a reviewer compares the checksum).
export RUSTC_WRAPPER='' RUSTC_WORKSPACE_WRAPPER='' CARGO_BUILD_RUSTC_WRAPPER='' CARGO_BUILD_RUSTC_WORKSPACE_WRAPPER=''
# The runner slot's cache profile sets CARGO_INCREMENTAL=1, which lays the code out differently: the release is never incremental.
export CARGO_INCREMENTAL=0

# The locked sources are fetched first, so that every directory the build reads from exists when the path prefixes are listed below
# (a cargo home that has never built this tree holds none of them yet, and its paths would stay in the binary).
(cd "$work" && cargo fetch --locked --target "$target")

sysroot=$(rustc --print sysroot)
host=$(rustc -vV | sed -n 's/^host: //p')
cargo_home=${CARGO_HOME:-$HOME/.cargo}
# Build paths end up in panic messages and C objects: map every local prefix to a neutral one, so the binary names no machine.
remap=(--remap-path-prefix="$work=/src" --remap-path-prefix="$sysroot=/rustc")
for src in "$cargo_home"/registry/src/*/ "$cargo_home"/git/checkouts/; do
  [ -d "$src" ] && remap+=(--remap-path-prefix="${src%/}=/cargo")
done
export CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_LINKER="$sysroot/lib/rustlib/$host/bin/rust-lld"
export CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_RUSTFLAGS="-C linker-flavor=ld.lld -C target-feature=+crt-static -C strip=symbols ${remap[*]}"
# The musl C compiler is obtained here, pinned, instead of from the release run's [runtime] wrap: cidr 0.1.3, the release
# tool on the runners, builds bare (no runtime-run), so a compiler named only in [runtime] is missing there. The pin is the
# nixpkgs revision and NAR hash of ccid's job runtime (crates/ccidb/src/runtime.rs NIXPKGS_REVISION / NIXPKGS_NAR_HASH), so
# the compiler is the one [runtime] provides for verify; Nix checks the source against the NAR hash before it builds or
# substitutes anything.
musl_nixpkgs="github:NixOS/nixpkgs/b7c2ada94fe99c15b0dbcf4d11fd7850b957a436?narHash=sha256-IItrdb7Puk05RqOBWZYFC5X6Wl1sJmCfh5MWVHw5iMM="
musl_cc=$(nix --extra-experimental-features 'nix-command flakes' build --no-link --print-out-paths "$musl_nixpkgs#pkgsCross.musl64.stdenv.cc^out") \
  || { echo "the pinned musl C compiler could not be obtained" >&2; exit 1; }
[ -x "$musl_cc/bin/x86_64-unknown-linux-musl-gcc" ] || { echo "no x86_64-unknown-linux-musl-gcc in $musl_cc" >&2; exit 1; }
export CC_x86_64_unknown_linux_musl="$musl_cc/bin/x86_64-unknown-linux-musl-gcc"
export AR_x86_64_unknown_linux_musl="$musl_cc/bin/x86_64-unknown-linux-musl-ar"
export CFLAGS_x86_64_unknown_linux_musl="-ffile-prefix-map=$work=/src -ffile-prefix-map=${cargo_home}=/cargo"

grep -q "^version = \"$CIDR_RELEASE_VERSION\"$" "$work/Cargo.toml" || { echo "Cargo.toml does not say version $CIDR_RELEASE_VERSION" >&2; exit 1; }
# The toolchain is part of what the checksum means: say which one made this file.
rustc -vV >&2
cd "$work"
cargo build --locked --release --target "$target"

out="$CIDR_RELEASE_DIR/pocketdecl-v${CIDR_RELEASE_VERSION}-$target"
install -m 0755 "$CARGO_TARGET_DIR/$target/release/pocketdecl" "$out"
# The release file must be a static binary that runs anywhere and name no build path, and it must start: `--version`
# names the version without any variable set (a job asks that before it runs the program), and without its required
# variables it refuses with "pocketdecl: POCKET_ID_API_KEY: POCKET_ID_API_KEY is required" and exit 1.
file -b "$out" | grep -q 'static' || { echo "pocketdecl is not statically linked: $(file -b "$out")" >&2; exit 1; }
if grep -a -q -E "$work|$cargo_home|$sysroot" "$out"; then echo "a build path is left in pocketdecl" >&2; exit 1; fi
rc=0
msg=$(env -i "$out" 2>&1 >/dev/null) || rc=$?
{ [ "$rc" = 1 ] && printf '%s' "$msg" | grep -q 'POCKET_ID_API_KEY is required'; } || { echo "pocketdecl does not start as expected (exit $rc): $msg" >&2; exit 1; }
[ "$(env -i "$out" --version)" = "pocketdecl $CIDR_RELEASE_VERSION" ] || { echo "pocketdecl --version does not say $CIDR_RELEASE_VERSION" >&2; exit 1; }
