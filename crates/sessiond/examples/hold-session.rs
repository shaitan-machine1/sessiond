//! Disposable-harness host. Invoke only in an isolated cgroup/mount namespace.
use lib_sessiond::{close_session, open_session};
use std::io::{self, BufRead, Write};

fn main() -> anyhow::Result<()> {
    let mut args = std::env::args().skip(1);
    let uid = args
        .next()
        .ok_or_else(|| anyhow::anyhow!("usage: hold-session UID GID"))?
        .parse()?;
    let gid = args
        .next()
        .ok_or_else(|| anyhow::anyhow!("missing GID"))?
        .parse()?;
    anyhow::ensure!(args.next().is_none(), "unexpected argument");
    let mut opened = open_session(uid, gid)?;
    println!("{} {}", opened.sid(), opened.runtime_dir().display());
    io::stdout().flush()?;
    let mut input = String::new();
    io::stdin().lock().read_line(&mut input)?;
    close_session(&mut opened)?;
    Ok(())
}
