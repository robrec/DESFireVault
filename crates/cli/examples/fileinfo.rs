//! Read-only: key settings and file settings of an application.
use desfire::{Aid, Desfire};
use pm3::Proxmark3;

fn main() -> anyhow::Result<()> {
    let aid = Aid(u32::from_str_radix(
        &std::env::args().nth(1).unwrap_or("F0DF56".into()),
        16,
    )?);
    let mut pm3 = Proxmark3::open("/dev/ttyACM0")?;
    pm3.connect()?;
    let mut d = Desfire::new(pm3);
    d.select_application(aid)?;
    println!("key settings: {:02X?}", d.get_key_settings()?);
    for f in d.get_file_ids()? {
        println!("file {f:02X}: {:?}", d.get_file_settings(f)?);
    }
    for k in 0..3 {
        println!("key {k} version: {}", d.get_key_version(k)?);
    }
    Ok(())
}
