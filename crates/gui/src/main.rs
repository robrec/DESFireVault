//! DESFireVault desktop app (Kirigami / Qt Quick).
//!
//! The UI is QML (`qml/`); `backend.rs` is the QObject it talks to and
//! `worker.rs` the background thread that owns reader, card and vault.

mod app;
mod autostart;
mod backend;
mod i18n;
mod observer_log;
mod readers;
mod worker;

fn main() {
    // Before any thread: log out / kill brings a network back that was
    // switched off for an open vault (see the netguard crate).
    // Ctrl-C / SIGTERM end the Qt event loop; cleanup then runs below, in
    // this thread (issue #25: exiting from the signal thread segfaulted).
    netguard::release_on_termination_graceful(app::ffi::request_quit, sshagent::release_quietly);
    // No core dumps, no ptrace by other processes of this user.
    if let Err(e) = vault::secmem::harden_process() {
        eprintln!("warning: could not harden process: {e}");
    }
    // A crashed run left SSH keys in the agent: take them out.
    match sshagent::restore_stale() {
        Ok(0) => {}
        Ok(n) => {
            eprintln!("Took {n} SSH key(s) of an earlier, unexpectedly ended run out of the agent.")
        }
        Err(e) => eprintln!("warning: could not check the SSH agent: {e}"),
    }
    // A crashed run left the network off: switch it back on.
    match netguard::restore_stale() {
        Ok(true) => eprintln!("The network was off after an unexpected exit; it is on again."),
        Ok(false) => {}
        Err(e) => eprintln!("warning: could not check the network: {e}"),
    }
    cxx_qt::init_crate!(desfirevault_gui);
    cxx_qt::init_qml_module!("org.desfirevault");
    let code = app::ffi::run_app();
    // Quit with the vault open: the worker thread is not waited for.
    sshagent::release_quietly();
    if let Err(e) = netguard::release() {
        eprintln!("could not switch the network back on: {e}");
    }
    std::process::exit(match netguard::termination_signal() {
        Some(sig) => 128 + sig,
        None => code,
    });
}
