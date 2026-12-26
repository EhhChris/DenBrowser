fn main() {
    println!("cargo:rerun-if-env-changed=DEP_OPENSSL_VERSION_NUMBER");
    println!("cargo:rerun-if-env-changed=DEP_OPENSSL_VENDORED");
    let raw = std::env::var("DEP_OPENSSL_VERSION_NUMBER").expect(
        "DEP_OPENSSL_VERSION_NUMBER is not set by openssl-sys — LibreSSL, BoringSSL, and \
         AWS-LC are unsupported; unset OPENSSL_NO_VENDOR to use the vendored OpenSSL, or \
         point OPENSSL_DIR at OpenSSL 3.5+",
    );
    let version = u64::from_str_radix(raw.trim_start_matches("0x"), 16)
        .unwrap_or_else(|e| panic!("invalid DEP_OPENSSL_VERSION_NUMBER {raw:?}: {e}"));
    if version < 0x3050_0000 {
        panic!(
            "denbrowser-proxy requires OpenSSL 3.5.0 or later for ML-KEM-1024 and CNSA 2.0 TLS \
             groups, but found DEP_OPENSSL_VERSION_NUMBER=0x{version:x}. \
             Unset OPENSSL_NO_VENDOR to use the vendored OpenSSL, or point OPENSSL_DIR at 3.5+."
        );
    }
    // `cargo update` can bring this version in: openssl-src packaged it on December 9,
    // 2026, after OpenSSL 4.1.1 had fixed 16 vulnerabilities in it.
    if version == 0x4010_0000 && std::env::var_os("DEP_OPENSSL_VENDORED").is_some() {
        panic!(
            "the vendored OpenSSL is 4.1.0, which lacks the security fixes of December 1, 2026. \
             Update openssl-src to a version with OpenSSL 4.1.1 or later, or go back to 4.0.4 \
             with `cargo update -p openssl-src --precise 400.0.3+4.0.4`."
        );
    }
}
