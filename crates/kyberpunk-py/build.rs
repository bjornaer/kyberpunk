fn main() {
    // macOS: let Python symbols resolve at load time (maturin does this too).
    pyo3_build_config::add_extension_module_link_args();
}
