#![no_main]
//! Scanner source parsing: tree-sitter Python and Go plus our tree walk.
use std::path::Path;

use kyberpunk_scan::source;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = source::scan(Path::new("f.py"), data);
    let _ = source::scan(Path::new("f.go"), data);
});
