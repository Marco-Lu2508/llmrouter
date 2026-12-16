// Templates/Static sind per rust-embed eingebettet – bei Änderungen neu bauen.
fn main() {
    println!("cargo:rerun-if-changed=app/templates");
    println!("cargo:rerun-if-changed=app/static");
}
