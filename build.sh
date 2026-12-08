#!/bin/sh
# Builds the issuer and leaves it, with everything it needs at run time, in out/.
set -eu
export CARGO_HOME="${CARGO_HOME:-/tmp/cargo-home}"
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-/tmp/licence-issue-target}"
cargo build --release --locked
rm -rf out
mkdir -p out/bin
cp "$CARGO_TARGET_DIR/release/licence-issue" out/bin/licence-issue
chmod 755 out/bin/licence-issue
