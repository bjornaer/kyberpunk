#!/bin/bash -eu
# Builds the cargo-fuzz targets in fuzz/ for ClusterFuzzLite, with their seed corpora.
cd "$SRC/kyberpunk/fuzz"
cargo fuzz build -O --debug-assertions
for t in kem sig scan_files scan_source; do
  cp "target/x86_64-unknown-linux-gnu/release/$t" "$OUT/"
  (cd "seeds/$t" && zip -q -r "$OUT/${t}_seed_corpus.zip" .)
done
