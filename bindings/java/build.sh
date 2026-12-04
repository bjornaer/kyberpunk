#!/usr/bin/env bash
# Builds the JNI library and the provider jar, then runs the JCA test.
#   bindings/java/build.sh            debug build + test
#   bindings/java/build.sh --release  release build + test
set -euo pipefail
cd "$(dirname "$0")"
root=../..
profile=debug; flag=()
if [[ "${1:-}" == "--release" ]]; then profile=release; flag=(--release); fi
cargo build -p kyberpunk-jni --locked ${flag[@]+"${flag[@]}"} --manifest-path "$root/Cargo.toml"
case "$(uname -s)" in
  Darwin) lib=libkyberpunk_jni.dylib ;;
  MINGW*|MSYS*|CYGWIN*) lib=kyberpunk_jni.dll ;;
  *) lib=libkyberpunk_jni.so ;;
esac
rm -rf build && mkdir -p build/classes build/test
javac --release 17 -Xlint:all -Werror -d build/classes $(find src/main/java -name '*.java')
jar --create --file build/kyberpunk-jca.jar -C build/classes .
javac --release 17 -cp build/kyberpunk-jca.jar -d build/test $(find src/test/java -name '*.java')
java -Dkyberpunk.library="$(cd "$root" && pwd)/target/$profile/$lib" \
  -cp build/kyberpunk-jca.jar:build/test io.github.bjornaer.kyberpunk.ProviderTest
