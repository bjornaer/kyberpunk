#![no_main]
//! Scanner key/certificate parsing: PEM (lenient) and raw DER.
use std::path::Path;

use kyberpunk_scan::files;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = files::scan(Path::new("f.pem"), data);
    let _ = files::scan(Path::new("f.der"), data);
});
