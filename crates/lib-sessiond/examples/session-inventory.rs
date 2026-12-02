use lib_sessiond::inventory::Inventory;

fn main() -> lib_sessiond::Result<()> {
    let root = std::env::args_os()
        .nth(1)
        .expect("usage: session-inventory CGROUP_ROOT");
    for record in Inventory::new(root).sessions()? {
        println!("{}", record.sid);
    }
    Ok(())
}
