fn main() {
    println!("cargo:rerun-if-env-changed=DEP_OPENSSL_VERSION_NUMBER");
    let raw = std::env::var("DEP_OPENSSL_VERSION_NUMBER").expect(
        "DEP_OPENSSL_VERSION_NUMBER is not set by openssl-sys — LibreSSL, BoringSSL, and \
         AWS-LC are unsupported; unset OPENSSL_NO_VENDOR to use the vendored OpenSSL, or \
         point OPENSSL_DIR at OpenSSL 3.5+",
    );
    let version = u64::from_str_radix(raw.trim_start_matches("0x"), 16)
        .unwrap_or_else(|e| panic!("invalid DEP_OPENSSL_VERSION_NUMBER {raw:?}: {e}"));
    if version < 0x3_05_00_00_0 {
        panic!(
            "denbrowser-proxy requires OpenSSL 3.5.0 or later for ML-KEM-1024 and CNSA 2.0 TLS \
             groups, but found DEP_OPENSSL_VERSION_NUMBER=0x{version:x}. \
             Unset OPENSSL_NO_VENDOR to use the vendored OpenSSL, or point OPENSSL_DIR at 3.5+."
        );
    }
}
