//! List applications and free memory (read-only).
use desfire::{Aid, Desfire};
use pm3::Proxmark3;

fn main() -> anyhow::Result<()> {
    let mut pm3 = Proxmark3::open("/dev/ttyACM0")?;
    pm3.connect()?;
    let mut d = Desfire::new(pm3);
    d.select_application(Aid::PICC)?;
    let apps = d.get_application_ids()?;
    println!(
        "applications: {:?}",
        apps.iter().map(|a| a.to_string()).collect::<Vec<_>>()
    );
    println!("free: {}", d.free_memory()?);
    Ok(())
}
