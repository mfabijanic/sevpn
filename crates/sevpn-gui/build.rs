// Rebuild when translations change (they are embedded by rust_i18n::i18n!).
fn main() {
    println!("cargo:rerun-if-changed=../sevpn-core/locales");
}
