//! Print what `observers::scan` finds right now: cargo run -p observers --example scan
fn main() {
    let t = std::time::Instant::now();
    let f = observers::scan();
    for x in &f {
        println!("[{}] {}", x.level.name(), x.text);
    }
    println!("{} finding(s) in {:.0?}", f.len(), t.elapsed());
}
