//! DESFireVault command line.

use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use desfire::Desfire;
use pm3::Proxmark3;

mod fidocmd;
mod picccmd;
mod selftest;
mod vaultcmd;
mod watch;

#[derive(Parser)]
#[command(version, about)]
struct Cli {
    /// Serial device of the Proxmark3.
    #[arg(long, short, global = true, default_value = "/dev/ttyACM0")]
    port: String,

    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Check the Proxmark3 and read basic info from the card on it (read-only).
    Probe,

    /// Watch the reader and show live whether a card or implant has contact
    /// (read-only). Helps to find the right position for an implant.
    Watch {
        /// Also check that the chip has enough power for AES: starts (and
        /// abandons) an AES authentication in this application (hex AID).
        #[arg(long, value_name = "AID")]
        aes_check: Option<String>,
        /// Show the contact state as a desktop notification with sound.
        #[arg(long)]
        notify: bool,
    },

    /// Show what a FIDO2 security key supports (read-only: no PIN, no touch,
    /// nothing is written to the key).
    FidoInfo {
        /// Use the security key on the reader (NFC) instead of USB.
        #[arg(long)]
        nfc: bool,
    },

    /// Card level: info and opt-in settings (PICC master key, directory,
    /// random UID, format). Each change is explained and confirmed first.
    Picc {
        #[command(subcommand)]
        cmd: PiccCmd,
    },

    /// Create a new vault on an empty card.
    ///
    /// Without options the vault opens with a password. With --fido2 a
    /// FIDO2 security key (USB) is registered instead or in addition.
    Init {
        /// Also add a password (default if no --fido2 is given).
        #[arg(long)]
        password: bool,
        /// Register the plugged-in FIDO2 security key (hmac-secret).
        #[arg(long)]
        fido2: bool,
        /// Ask for the security key's PIN on every unlock (default: touch only).
        #[arg(long, requires = "fido2")]
        fido2_pin: bool,
        /// Two-factor: any two of the chosen methods are needed to open the vault.
        #[arg(long)]
        two_factor: bool,
        /// Also create a recovery key (shown once, write it down).
        #[arg(long)]
        recovery_key: bool,
        /// Size of the encrypted entry file in bytes (default: all free memory).
        #[arg(long, hide = true)]
        body_size: Option<u32>,
    },
    /// Register an additional (backup) FIDO2 security key.
    AddFido2 {
        /// Ask for this key's PIN on every unlock.
        #[arg(long)]
        pin: bool,
        /// A name for the key, e.g. "YubiKey blue" (stored encrypted).
        #[arg(long)]
        name: Option<String>,
        /// Add a key registered in advance (see register-key) by its name -
        /// the key itself does not need to be here.
        #[arg(long, value_name = "NAME")]
        registered: Option<String>,
        #[arg(long)]
        recovery: bool,
    },
    /// Register a security key in advance (e.g. a backup key that is kept
    /// elsewhere), so it can be added to vaults later without it. Only
    /// public data is saved (~/.config/desfirevault/keys).
    RegisterKey {
        /// A name for it, e.g. "YubiKey in the deposit box".
        name: String,
        /// Ask for this key's PIN on every unlock (fixed at registration).
        #[arg(long)]
        pin: bool,
    },
    /// List the security keys registered in advance.
    RegisteredKeys,
    /// List the entries in the vault.
    List {
        /// Unlock with the recovery key instead of the password.
        #[arg(long)]
        recovery: bool,
    },
    /// Show one secret.
    Show {
        id: u32,
        #[arg(long)]
        recovery: bool,
    },
    /// Add a secret (asked for interactively, never as an argument).
    Add {
        /// bip39, bip39-passphrase, text or ssh
        #[arg(long, short)]
        kind: String,
        /// Name shown in the list, e.g. "Ledger cold wallet".
        #[arg(long, short)]
        label: String,
        /// For ssh: read the private key from this file.
        #[arg(long)]
        from_file: Option<String>,
        #[arg(long)]
        recovery: bool,
    },
    /// Remove an entry.
    Remove {
        id: u32,
        #[arg(long)]
        recovery: bool,
    },
    /// Give an entry a new label.
    Rename {
        id: u32,
        label: String,
        #[arg(long)]
        recovery: bool,
    },
    /// Change the vault password.
    Passwd {
        #[arg(long)]
        recovery: bool,
    },
    /// Add a recovery key to an existing vault.
    AddRecovery,
    /// Switch two-factor on (any two methods needed) or off (each alone).
    TwoFactor {
        /// on or off
        state: String,
        #[arg(long)]
        recovery: bool,
    },
    /// Write a backup file of the vault (encrypted as on the card; opens
    /// only with the vault's unlock methods). Never overwrites a file.
    Backup {
        file: String,
        #[arg(long)]
        recovery: bool,
    },
    /// Put a backup file onto an empty card (factory new or wiped).
    Restore {
        file: String,
        /// Open the backup with the recovery key first.
        #[arg(long)]
        recovery: bool,
    },
    /// Vault option: switch the network off while the vault is open (in
    /// the app: the whole session; here: while `show` shows a secret).
    Offline {
        /// on or off
        state: String,
        #[arg(long)]
        recovery: bool,
    },
    /// Securely delete the vault from the card.
    Wipe {
        #[arg(long)]
        recovery: bool,
    },

    /// Developer self-test against a real card: creates a temporary test
    /// application, exercises authentication, key changes and encrypted file
    /// access, then deletes it again. Never touches the PICC master key.
    #[command(hide = true)]
    DevSelftest {
        /// Required: confirms that the test may write to the card.
        #[arg(long)]
        i_understand_this_writes_to_the_card: bool,
        /// Stop after this stage (1 = files, 2 = keys 1/2, 3 = key 0 + delete).
        #[arg(long, default_value_t = 3)]
        stages: u8,
        /// Only delete a leftover test application, using the given key 0 (hex).
        #[arg(long, value_name = "KEY0_HEX")]
        cleanup: Option<String>,
    },
    /// Developer test of cloning on two real cards (asks to swap them).
    #[command(hide = true)]
    DevCloneSelftest {
        #[arg(long)]
        i_understand_this_writes_to_the_card: bool,
    },
    /// Developer end-to-end vault test on a real card (random test password,
    /// about 1.3 KB card memory). Creates, unlocks, changes and wipes a vault.
    #[command(hide = true)]
    DevVaultSelftest {
        #[arg(long)]
        i_understand_this_writes_to_the_card: bool,
    },
}

#[derive(Subcommand)]
enum PiccCmd {
    /// Everything readable about the card: generation, features, memory,
    /// PICC settings, applications, NXP originality (read-only).
    Info,
    /// Change the PICC master key to a new AES-128 key (opt-in).
    ChangeKey,
    /// Change card settings (opt-in): hide the application directory,
    /// allow/forbid free application creation.
    Settings {
        /// on = applications can only be listed with the PICC key
        #[arg(long, value_parser = ["on", "off"])]
        hide_directory: Option<String>,
        /// on = other programs may create applications without the PICC key
        #[arg(long, value_parser = ["on", "off"])]
        free_create: Option<String>,
    },
    /// Permanently switch the card to random UIDs (opt-in, irreversible).
    RandomUid,
    /// Delete all applications and free the memory (needs the PICC key).
    Format,
}

fn main() -> Result<()> {
    // Before any thread: Ctrl-C or kill while `show` holds the network
    // down brings it back (see the netguard crate).
    netguard::release_on_termination(|| {});
    // No core dumps, no ptrace by other processes of this user.
    if let Err(e) = vault::secmem::harden_process() {
        eprintln!("warning: could not harden process: {e}");
    }
    // An earlier app run crashed with SSH keys in the agent.
    if let Ok(n @ 1..) = sshagent::restore_stale() {
        eprintln!("Took {n} SSH key(s) of an earlier, unexpectedly ended run out of the agent.");
    }
    // An earlier run crashed while the network was off for it.
    match netguard::restore_stale() {
        Ok(true) => eprintln!("The network was off after an unexpected exit; it is on again."),
        Ok(false) => {}
        Err(e) => eprintln!("warning: could not check the network: {e}"),
    }
    let cli = Cli::parse();
    let p = cli.port.as_str();
    match cli.cmd {
        Cmd::Probe => probe(p),
        Cmd::Picc { cmd } => match cmd {
            PiccCmd::Info => picccmd::info(p),
            PiccCmd::ChangeKey => picccmd::change_key(p),
            PiccCmd::Settings {
                hide_directory,
                free_create,
            } => picccmd::settings(
                p,
                hide_directory.map(|v| v == "on"),
                free_create.map(|v| v == "on"),
            ),
            PiccCmd::RandomUid => picccmd::random_uid(p),
            PiccCmd::Format => picccmd::format(p),
        },
        Cmd::FidoInfo { nfc } => fidocmd::info(p, nfc),
        Cmd::Watch { aes_check, notify } => watch::run(p, aes_check.as_deref(), notify),
        Cmd::Init {
            password,
            fido2,
            fido2_pin,
            two_factor,
            recovery_key,
            body_size,
        } => vaultcmd::init(
            p,
            vaultcmd::InitOpts {
                password,
                fido2,
                fido2_pin_on_unlock: fido2_pin,
                two_factor,
                recovery: recovery_key,
                body_size,
            },
        ),
        Cmd::AddFido2 {
            pin,
            name,
            registered: Some(reg),
            recovery,
        } => {
            if pin {
                anyhow::bail!("--pin is fixed when the key is registered (register-key --pin)");
            }
            vaultcmd::add_registered(p, &reg, name.as_deref(), recovery)
        }
        Cmd::AddFido2 {
            pin,
            name,
            registered: None,
            recovery,
        } => vaultcmd::add_fido2(p, pin, name.as_deref(), recovery),
        Cmd::RegisterKey { name, pin } => vaultcmd::register_key(&name, pin),
        Cmd::RegisteredKeys => vaultcmd::registered_keys(),
        Cmd::List { recovery } => vaultcmd::list(p, recovery),
        Cmd::Show { id, recovery } => vaultcmd::show(p, id, recovery),
        Cmd::Add {
            kind,
            label,
            from_file,
            recovery,
        } => vaultcmd::add(p, &kind, &label, from_file.as_deref(), recovery),
        Cmd::Remove { id, recovery } => vaultcmd::remove(p, id, recovery),
        Cmd::Rename {
            id,
            label,
            recovery,
        } => vaultcmd::rename(p, id, &label, recovery),
        Cmd::Passwd { recovery } => vaultcmd::passwd(p, recovery),
        Cmd::AddRecovery => vaultcmd::add_recovery(p),
        Cmd::TwoFactor { state, recovery } => match state.to_lowercase().as_str() {
            "on" => vaultcmd::two_factor(p, true, recovery),
            "off" => vaultcmd::two_factor(p, false, recovery),
            _ => anyhow::bail!("use: two-factor on|off"),
        },
        Cmd::Backup { file, recovery } => vaultcmd::backup(p, &file, recovery),
        Cmd::Restore { file, recovery } => vaultcmd::restore(p, &file, recovery),
        Cmd::Offline { state, recovery } => match state.to_lowercase().as_str() {
            "on" => vaultcmd::set_offline(p, true, recovery),
            "off" => vaultcmd::set_offline(p, false, recovery),
            _ => anyhow::bail!("use: offline on|off"),
        },
        Cmd::Wipe { recovery } => vaultcmd::wipe(p, recovery),
        Cmd::DevSelftest {
            i_understand_this_writes_to_the_card,
            stages,
            cleanup,
        } => {
            if !i_understand_this_writes_to_the_card {
                anyhow::bail!(
                    "this test writes to the card; pass --i-understand-this-writes-to-the-card"
                );
            }
            selftest::run(&cli.port, stages, cleanup.as_deref())
        }
        Cmd::DevCloneSelftest {
            i_understand_this_writes_to_the_card,
        } => {
            if !i_understand_this_writes_to_the_card {
                anyhow::bail!(
                    "this test writes to two cards; pass --i-understand-this-writes-to-the-card"
                );
            }
            selftest::run_clone(&cli.port)
        }
        Cmd::DevVaultSelftest {
            i_understand_this_writes_to_the_card,
        } => {
            if !i_understand_this_writes_to_the_card {
                anyhow::bail!(
                    "this test writes to the card; pass --i-understand-this-writes-to-the-card"
                );
            }
            selftest::run_vault(&cli.port)
        }
    }
}

fn probe(port: &str) -> Result<()> {
    let mut pm3 = Proxmark3::open(port).with_context(|| format!("opening Proxmark3 on {port}"))?;
    let caps = pm3.capabilities_version()?;
    println!("Proxmark3      : {port}");
    println!(
        "Capabilities   : v{caps}{}",
        if caps == pm3::CAPABILITIES_VERSION {
            ""
        } else {
            "  (driver expects v13)"
        }
    );
    match pm3.version() {
        Ok(v) => {
            println!("Firmware       :");
            for line in v.lines() {
                println!("  {line}");
            }
        }
        Err(e) => println!("Firmware       : ({e})"),
    }

    if caps < pm3::CAPABILITIES_VERSION {
        anyhow::bail!(
            "the Proxmark3 firmware is too old for this driver (capabilities v{caps}, need v{}).\n\
             Update it with: scripts/firmware_updater",
            pm3::CAPABILITIES_VERSION
        );
    }

    let card = pm3.connect().context("selecting card")?;
    println!();
    println!("UID            : {}", hex::encode_upper(&card.uid));
    println!(
        "ATQA / SAK     : {} / {:02X}",
        hex::encode_upper([card.atqa[1], card.atqa[0]]),
        card.sak
    );
    println!("ATS            : {}", hex::encode_upper(&card.ats));

    let mut d = Desfire::new(pm3);
    let v = d.get_version().context("DESFire GetVersion")?;
    println!();
    println!("Card           : MIFARE DESFire {}", v.generation());
    println!(
        "HW / SW        : {:02X}.{:02X} / {:02X}.{:02X}",
        v.hw.major, v.hw.minor, v.sw.major, v.sw.minor
    );
    match v.storage_bytes() {
        Some(b) => println!("Storage        : {} KiB", b / 1024),
        None => println!("Storage        : code {:02X}", v.hw.storage),
    }
    println!(
        "EV2 secure msg : {}",
        if v.supports_ev2_secure_messaging() {
            "yes"
        } else {
            "no"
        }
    );
    println!(
        "Production     : week {:02x} / 20{:02x}, batch {}",
        v.production_week,
        v.production_year,
        hex::encode_upper(v.batch)
    );
    vaultcmd::print_security_notes(&v);
    println!();
    // The vault header is readable without any key: no secrets in it.
    match vault::probe(&mut d) {
        Ok(vault::CardState::Empty { free }) => {
            println!("Vault          : none ({free} bytes free)")
        }
        Ok(vault::CardState::Unfinished) => println!("Vault          : unfinished setup"),
        Ok(vault::CardState::Vault(h)) => {
            println!(
                "Vault          : {}",
                if h.threshold == 2 {
                    "two-factor (any two methods open it)"
                } else {
                    "each method opens it alone"
                }
            );
            for (i, s) in h.slots.iter().enumerate() {
                println!("  method {}     : {}", i + 1, s.kind.label());
            }
        }
        Err(e) => println!("Vault          : unreadable ({e})"),
    }
    d.into_inner().drop_field();
    Ok(())
}
