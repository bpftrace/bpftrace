// `export_name` gives the function a stable symbol to attach to, while its
// DWARF DW_AT_name stays `add`: bpftrace must match it by DW_AT_linkage_name.
#[inline(never)]
#[export_name = "rust_add"]
fn add(a: i64, b: i64) -> i64 {
    a + b
}

fn main() {
    println!("{}", add(40, 2));
}
