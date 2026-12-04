#!/usr/bin/env bash
# Builds the static library, compiles tests/test.c against it and runs it.
set -euo pipefail
cd "$(dirname "$0")/../.."
cargo build --release -p kyberpunk-ffi --locked
libs=$(cargo rustc --release -p kyberpunk-ffi --locked --crate-type staticlib -- --print native-static-libs 2>&1 \
  | sed -n 's/.*native-static-libs: //p' | tail -1)
cc -std=c11 -Wall -Wextra -Werror -I crates/kyberpunk-ffi/include crates/kyberpunk-ffi/tests/test.c \
  target/release/libkyberpunk_ffi.a $libs -o target/c_abi_test
./target/c_abi_test
