// Re-embed the web GUI whenever its build output changes.
fn main() {
    println!("cargo:rerun-if-changed=../../web/dist");
}
