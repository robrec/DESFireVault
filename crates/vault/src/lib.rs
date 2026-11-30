//! DESFireVault core: card layout, key slots, encrypted entries and hardened
//! memory. See DESIGN.md for the overall concept.

pub mod card;
pub mod entry;
pub mod fido;
pub mod header;
pub mod kdf;
pub mod recovery;
pub mod registered;
pub mod secmem;
pub mod share;

pub use card::{
    Backup, CardState, CloneTarget, Layout, Vault, cleanup_unfinished, create,
    create_with_threshold, probe, unlock, unlock_factors, unlock_opened, unlock_with_dek, vault_id,
};
pub use entry::{Kind, Meta, Question};
pub use header::{Factor, Header, Opened, SlotKind};
pub use kdf::Argon2Params;
pub use recovery::RecoveryKey;
pub use share::Secret;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("card: {0}")]
    Card(desfire::Error),
    #[error("wrong password, key or recovery key")]
    WrongFactor,
    #[error("this vault needs two unlock methods - add a second one")]
    NeedSecondMethod,
    #[error("enter these unlock methods once as well (their keys are not stored yet): {0}")]
    MethodsToConfirm(String),
    #[error("security key: {0}")]
    Fido(fido2::Error),
    #[error(
        "the card asks for weaker key-derivation settings than allowed; refusing (manipulated card?)"
    )]
    WeakKdf,
    #[error("recovery key is invalid (typo?)")]
    RecoveryKeyInvalid,
    #[error("vault data on the card is damaged or was tampered with")]
    Corrupt,
    #[error("not enough space on the card")]
    Full,
    #[error("data read back from the card does not match what was written")]
    VerifyFailed,
    #[error("the card was removed or lost contact; place it on the reader again and retry")]
    CardGone,
    #[error("the card holds an unfinished vault setup")]
    Unfinished,
    #[error("invalid format: {0}")]
    Format(&'static str),
    #[error("{0}")]
    Invalid(String),
}

#[cfg(test)]
mod tests {
    //! End-to-end tests against the software card.
    use super::*;
    use desfire::Desfire;
    use desfire::mock::MockCard;

    fn pw_slot(salt: u8) -> SlotKind {
        SlotKind::Password {
            salt: [salt; 16],
            params: Argon2Params::MINIMUM,
        }
    }

    #[test]
    fn create_add_unlock_change_wipe() {
        let mut card = MockCard::new(8192);
        let rk = RecoveryKey::generate();
        {
            let mut d = Desfire::new(&mut card);
            assert!(matches!(
                probe(&mut d).unwrap(),
                CardState::Empty { free: 8192 }
            ));
            let mut v = create(
                &mut d,
                &[
                    (pw_slot(1), Factor::Password(b"pw1")),
                    (SlotKind::Recovery { salt: [2; 16] }, Factor::Recovery(&rk)),
                ],
                None,
            )
            .unwrap();
            assert!(v.entries().is_empty());
            let e = entry::bip39_parse(
                "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
            )
            .unwrap();
            let id = v.add(Kind::Bip39, "cold wallet", &e, 1000).unwrap();
            v.add(Kind::Text, "wifi", b"hunter2", 1001).unwrap();
            v.save(&mut d).unwrap();
            assert_eq!(v.reveal(id).unwrap().as_slice(), &[0u8; 16]);
        }

        // Next session: unlock with the password.
        {
            let mut d = Desfire::new(&mut card);
            let CardState::Vault(h) = probe(&mut d).unwrap() else {
                panic!("vault expected")
            };
            assert!(matches!(
                unlock(&mut d, h.clone(), &Factor::Password(b"nope")),
                Err(Error::WrongFactor)
            ));
            let mut v = unlock(&mut d, h, &Factor::Password(b"pw1")).unwrap();
            assert_eq!(v.entries().len(), 2);
            assert_eq!(v.entries()[1].label, "wifi");
            let wifi = v.entries()[1].id;
            assert_eq!(v.reveal(wifi).unwrap().as_slice(), b"hunter2");

            // Change password: add new slot, remove old one. Entries untouched.
            v.add_slot(pw_slot(9), &Factor::Password(b"pw2")).unwrap();
            v.remove_slot(0).unwrap();
            v.remove(wifi);
            v.save(&mut d).unwrap();
        }

        // Unlock with the recovery key (and new password), then wipe.
        {
            let mut d = Desfire::new(&mut card);
            let CardState::Vault(h) = probe(&mut d).unwrap() else {
                panic!()
            };
            assert!(unlock(&mut d, h.clone(), &Factor::Password(b"pw1")).is_err());
            assert_eq!(
                unlock(&mut d, h.clone(), &Factor::Password(b"pw2"))
                    .unwrap()
                    .entries()
                    .len(),
                1
            );
            let shown = rk.display();
            let rk2 = RecoveryKey::parse(&shown).unwrap();
            let v = unlock(&mut d, h, &Factor::Recovery(&rk2)).unwrap();
            assert_eq!(v.entries()[0].label, "cold wallet");
            v.wipe(&mut d).unwrap();
            assert!(matches!(probe(&mut d).unwrap(), CardState::Empty { .. }));
        }
        assert!(!card.has_app(card::VAULT_AID.0));
    }

    #[test]
    fn whole_lifecycle_on_ev1_card() {
        let mut card = MockCard::new_ev1(8192);
        let mut d = Desfire::new(&mut card);
        let mut v = create(&mut d, &[(pw_slot(1), Factor::Password(b"pw"))], None).unwrap();
        assert_eq!(d.secure_channel(), Some(desfire::SecureChannel::Ev1));
        let big: Vec<u8> = (0..700u32).map(|i| i as u8).collect();
        let id = v.add(Kind::Text, "long", &big, 1).unwrap();
        v.save(&mut d).unwrap();
        drop(v);
        let CardState::Vault(h) = probe(&mut d).unwrap() else {
            panic!()
        };
        let v = unlock(&mut d, h, &Factor::Password(b"pw")).unwrap();
        assert_eq!(v.reveal(id).unwrap().as_slice(), big.as_slice());
        v.wipe(&mut d).unwrap();
        assert!(matches!(probe(&mut d).unwrap(), CardState::Empty { .. }));
    }

    #[test]
    fn card_data_is_encrypted_and_full_is_reported() {
        let mut card = MockCard::new(2048);
        {
            let mut d = Desfire::new(&mut card);
            // 2K card: too small for header + body after overhead? Must not panic.
            let r = create(&mut d, &[(pw_slot(1), Factor::Password(b"pw"))], None);
            assert!(r.is_err());
        }
        let mut card = MockCard::new(4096);
        let mut d = Desfire::new(&mut card);
        let mut v = create(&mut d, &[(pw_slot(1), Factor::Password(b"pw"))], None).unwrap();
        v.add(Kind::Text, "note", b"PLAINTEXT-MARKER", 1).unwrap();
        v.save(&mut d).unwrap();
        let big = vec![b'x'; 4000];
        assert!(matches!(
            v.add(Kind::Text, "big", &big, 2),
            Err(Error::Full)
        ));
        drop(d);
        let raw = card.file_bytes(card::VAULT_AID.0, card::BODY_FILE).unwrap();
        assert!(
            !raw.windows(16).any(|w| w == b"PLAINTEXT-MARKER"),
            "body must be encrypted"
        );
    }

    /// Every APDU of a flow is a possible moment for the card to leave the
    /// field. Simulate that at each position and check the flow recovers.
    fn pw_factor() -> (SlotKind, Factor<'static>) {
        (pw_slot(1), Factor::Password(b"pw"))
    }

    fn apdus_of(f: impl FnOnce(&mut MockCard)) -> usize {
        let mut c = MockCard::new(8192);
        f(&mut c);
        c.apdus
    }

    #[test]
    fn create_survives_field_loss_anywhere() {
        let small = Some(Layout {
            header: 256,
            body: 256,
        });
        let n = apdus_of(|c| {
            create(&mut Desfire::new(c), &[pw_factor()], small).unwrap();
        });
        for at in 1..=n {
            let mut card = MockCard::new(8192);
            card.drop_at = Some(at);
            let mut d = Desfire::new(&mut card);
            let v = create(&mut d, &[pw_factor()], small)
                .unwrap_or_else(|e| panic!("drop at {at}/{n}: {e}"));
            drop(v);
            let CardState::Vault(h) = probe(&mut d).unwrap() else {
                panic!("drop at {at}: no vault")
            };
            unlock(&mut d, h, &Factor::Password(b"pw")).unwrap();
        }
    }

    #[test]
    fn save_and_wipe_survive_field_loss_anywhere() {
        let small = Some(Layout {
            header: 256,
            body: 256,
        });
        // APDUs used by one save and by one wipe.
        let mut base = MockCard::new(8192);
        let v = create(&mut Desfire::new(&mut base), &[pw_factor()], small).unwrap();
        let before = base.apdus;
        v.save(&mut Desfire::new(&mut base)).unwrap();
        let save_n = base.apdus - before;
        let before = base.apdus;
        v.wipe(&mut Desfire::new(&mut base)).unwrap();
        let wipe_n = base.apdus - before;

        for at in 1..=save_n {
            let mut card = MockCard::new(8192);
            let mut v = create(&mut Desfire::new(&mut card), &[pw_factor()], small).unwrap();
            v.add(Kind::Text, "x", b"secret", 1).unwrap();
            card.drop_at = Some(card.apdus + at);
            v.save(&mut Desfire::new(&mut card))
                .unwrap_or_else(|e| panic!("save drop at {at}: {e}"));
            let mut d = Desfire::new(&mut card);
            let CardState::Vault(h) = probe(&mut d).unwrap() else {
                panic!()
            };
            assert_eq!(
                unlock(&mut d, h, &Factor::Password(b"pw"))
                    .unwrap()
                    .entries()
                    .len(),
                1
            );
        }
        for at in 1..=wipe_n {
            let mut card = MockCard::new(8192);
            let v = create(&mut Desfire::new(&mut card), &[pw_factor()], small).unwrap();
            card.drop_at = Some(card.apdus + at);
            v.wipe(&mut Desfire::new(&mut card))
                .unwrap_or_else(|e| panic!("wipe drop at {at}: {e}"));
            assert!(
                !card.has_app(card::VAULT_AID.0),
                "wipe drop at {at}: app still there"
            );
        }
    }

    #[test]
    fn unfinished_setup_is_detected_and_cleaned_up() {
        // Simulate a setup that died right after CreateApplication.
        let mut card = MockCard::new(8192);
        {
            let mut d = Desfire::new(&mut card);
            d.select_application(desfire::Aid::PICC).unwrap();
            d.create_application(card::VAULT_AID, 0x0B, 3).unwrap();
        }
        let mut d = Desfire::new(&mut card);
        assert!(matches!(probe(&mut d).unwrap(), CardState::Unfinished));
        assert!(matches!(
            create(&mut d, &[pw_factor()], None),
            Err(Error::Unfinished)
        ));
        cleanup_unfinished(&mut d).unwrap();
        assert!(matches!(probe(&mut d).unwrap(), CardState::Empty { .. }));
    }

    #[test]
    fn change_slots_keeps_memory_and_card_in_step() {
        let small = Some(Layout {
            header: 256,
            body: 256,
        });
        let mut card = MockCard::new(8192);
        let mut v = create(&mut Desfire::new(&mut card), &[pw_factor()], small).unwrap();
        let rk = RecoveryKey::generate();

        // Card gone: the save fails, the vault in memory keeps its slots.
        card.removed = true;
        let r = v.change_slots(&mut Desfire::new(&mut card), |v| {
            v.add_slot(SlotKind::Recovery { salt: [7; 16] }, &Factor::Recovery(&rk))
        });
        assert!(r.is_err());
        assert_eq!(v.header().slots.len(), 1);

        // Card back: the same change goes through and opens the vault.
        card.removed = false;
        v.change_slots(&mut Desfire::new(&mut card), |v| {
            v.add_slot(SlotKind::Recovery { salt: [7; 16] }, &Factor::Recovery(&rk))
        })
        .unwrap();
        assert_eq!(v.header().slots.len(), 2);
        let mut d = Desfire::new(&mut card);
        let CardState::Vault(h) = probe(&mut d).unwrap() else {
            panic!("no vault")
        };
        unlock(&mut d, h, &Factor::Recovery(&rk)).unwrap();

        // A header that is full: the change is refused, nothing changes.
        let mut n = v.header().slots.len();
        loop {
            let r = v.change_slots(&mut Desfire::new(&mut card), |v| {
                v.add_slot(pw_slot(n as u8 + 10), &Factor::Password(b"other"))
            });
            if r.is_err() {
                break;
            }
            n += 1;
        }
        assert_eq!(v.header().slots.len(), n);
        let mut d = Desfire::new(&mut card);
        let CardState::Vault(h) = probe(&mut d).unwrap() else {
            panic!("no vault")
        };
        assert_eq!(h.slots.len(), n);

        // Removing: never the last slot.
        while v.header().slots.len() > 1 {
            v.change_slots(&mut Desfire::new(&mut card), |v| v.remove_slot(0))
                .unwrap();
        }
        assert!(
            v.change_slots(&mut Desfire::new(&mut card), |v| v.remove_slot(0))
                .is_err()
        );
        assert_eq!(v.header().slots.len(), 1);
    }

    #[test]
    fn two_factor_vault_needs_any_two_methods() {
        use fido2::mock::MockKey;
        use fido2::pin::Protocol;
        let small = Some(Layout {
            header: 768,
            body: 256,
        });
        let rk = RecoveryKey::generate();
        let mut key = MockKey::new(None, Protocol::V2);
        let mut c = fido2::Client::connect(&mut key).unwrap();
        let fs = fido::new_slot(
            &mut c,
            None,
            &fido::NewSlot {
                pin_on_unlock: false,
                password: None,
                label: "k",
            },
        )
        .unwrap();
        let mut card = MockCard::new(8192);
        let slots = [
            (pw_slot(1), Factor::Password(b"pw")),
            (SlotKind::Recovery { salt: [2; 16] }, Factor::Recovery(&rk)),
            (fs.kind.clone(), fs.factor()),
        ];
        let mut v = create_with_threshold(&mut Desfire::new(&mut card), &slots, small, 2).unwrap();
        v.add(Kind::Text, "x", b"secret", 1).unwrap();
        v.save(&mut Desfire::new(&mut card)).unwrap();
        drop(v);

        let header = |card: &mut MockCard| match probe(&mut Desfire::new(card)).unwrap() {
            CardState::Vault(h) => h,
            _ => panic!("no vault"),
        };
        let h = header(&mut card);
        assert_eq!(h.threshold, 2);
        // One method alone: refused, but a wrong one is still "wrong".
        assert!(matches!(
            unlock(
                &mut Desfire::new(&mut card),
                h.clone(),
                &Factor::Password(b"pw")
            ),
            Err(Error::NeedSecondMethod)
        ));
        assert!(matches!(
            unlock(
                &mut Desfire::new(&mut card),
                h.clone(),
                &Factor::Password(b"no")
            ),
            Err(Error::WrongFactor)
        ));
        let opened = fido::open(&mut c, &h, None, None).unwrap();
        assert!(matches!(
            unlock_opened(&mut Desfire::new(&mut card), h.clone(), vec![opened]),
            Err(Error::NeedSecondMethod)
        ));
        // Any two: password + recovery, key + password, key + recovery.
        let v = unlock_factors(
            &mut Desfire::new(&mut card),
            h.clone(),
            &[Factor::Password(b"pw"), Factor::Recovery(&rk)],
        )
        .unwrap();
        assert_eq!(v.reveal(1).unwrap().as_slice(), b"secret");
        drop(v);
        let opened = fido::open(&mut c, &h, None, None).unwrap();
        let pw = h.find_slot(&Factor::Password(b"pw")).unwrap();
        unlock_opened(&mut Desfire::new(&mut card), h.clone(), vec![opened, pw]).unwrap();
        let opened = fido::open(&mut c, &h, None, None).unwrap();
        let r = h.find_slot(&Factor::Recovery(&rk)).unwrap();
        let mut v =
            unlock_opened(&mut Desfire::new(&mut card), h.clone(), vec![opened, r]).unwrap();

        // Add a method while unlocked: only the new one is needed.
        v.change_slots(&mut Desfire::new(&mut card), |v| {
            v.add_slot(pw_slot(9), &Factor::Password(b"second"))
        })
        .unwrap();
        let h = header(&mut card);
        unlock_factors(
            &mut Desfire::new(&mut card),
            h.clone(),
            &[Factor::Password(b"second"), Factor::Recovery(&rk)],
        )
        .unwrap();

        // Removing keeps at least two.
        while v.header().slots.len() > 2 {
            v.change_slots(&mut Desfire::new(&mut card), |v| v.remove_slot(0))
                .unwrap();
        }
        assert!(
            v.change_slots(&mut Desfire::new(&mut card), |v| v.remove_slot(0))
                .is_err()
        );

        // Two-factor off: confirmed by two methods; every slot stays.
        let h = header(&mut card);
        let n = h.slots.len();
        let pw2 = h.find_slot(&Factor::Password(b"second")).unwrap();
        assert!(matches!(v.set_threshold(1, &[pw2]), Err(Error::Invalid(_))));
        let pw2 = h.find_slot(&Factor::Password(b"second")).unwrap();
        let key = fido::open(&mut c, &h, None, None).unwrap();
        v.change_slots(&mut Desfire::new(&mut card), |v| {
            v.set_threshold(1, &[pw2, key])
        })
        .unwrap();
        let h = header(&mut card);
        assert_eq!(h.threshold, 1);
        assert_eq!(h.slots.len(), n);
        let v = unlock(
            &mut Desfire::new(&mut card),
            h,
            &Factor::Password(b"second"),
        )
        .unwrap();
        assert_eq!(v.reveal(1).unwrap().as_slice(), b"secret");
    }

    #[test]
    fn offline_option_is_stored_with_the_vault() {
        let mut card = MockCard::new(8192);
        {
            let mut d = Desfire::new(&mut card);
            let mut v = create(&mut d, &[(pw_slot(1), Factor::Password(b"pw"))], None).unwrap();
            assert!(!v.offline());
            v.add(Kind::Text, "wifi", b"hunter2", 1).unwrap();
            v.set_offline(true).unwrap();
            v.save(&mut d).unwrap();
        }
        let reopen = |card: &mut MockCard| {
            let mut d = Desfire::new(card);
            let CardState::Vault(h) = probe(&mut d).unwrap() else {
                panic!("vault expected")
            };
            unlock(&mut d, h, &Factor::Password(b"pw")).unwrap()
        };
        let mut v = reopen(&mut card);
        assert!(v.offline());
        assert_eq!(v.entries().len(), 1);
        v.set_offline(false).unwrap();
        v.save(&mut Desfire::new(&mut card)).unwrap();
        assert!(!reopen(&mut card).offline());
    }

    #[test]
    fn ssh_agent_choice_is_stored_with_the_vault() {
        let mut card = MockCard::new(8192);
        let mut d = Desfire::new(&mut card);
        let mut v = create(&mut d, &[(pw_slot(1), Factor::Password(b"pw"))], None).unwrap();
        let note = v.add(Kind::Text, "note", b"x", 1).unwrap();
        let key = v.add(Kind::SshKey, "github", b"-----BEGIN", 2).unwrap();
        assert!(v.set_agent(note, true).is_err(), "only SSH keys");
        v.set_agent(key, true).unwrap();
        v.save(&mut d).unwrap();
        let CardState::Vault(h) = probe(&mut d).unwrap() else {
            panic!("vault expected")
        };
        let mut v = unlock(&mut d, h, &Factor::Password(b"pw")).unwrap();
        assert_eq!(v.agent_entries(), vec![key]);
        // Removing the entry drops it from the list.
        v.remove(key);
        assert!(v.agent_entries().is_empty());
        v.save(&mut d).unwrap();
        let CardState::Vault(h) = probe(&mut d).unwrap() else {
            panic!("vault expected")
        };
        let v = unlock(&mut d, h, &Factor::Password(b"pw")).unwrap();
        assert!(v.agent_entries().is_empty());
    }

    #[test]
    fn clone_to_an_empty_card_only() {
        let rk = RecoveryKey::generate();
        let mut a = MockCard::new(8192);
        let mut v = {
            let mut d = Desfire::new(&mut a);
            let mut v = create_with_threshold(
                &mut d,
                &[
                    (pw_slot(1), Factor::Password(b"pw")),
                    (SlotKind::Recovery { salt: [2; 16] }, Factor::Recovery(&rk)),
                ],
                None,
                2,
            )
            .unwrap();
            v.add(Kind::Text, "wifi", b"hunter2", 1).unwrap();
            v.set_slot_name(0, "home password").unwrap();
            v.set_offline(true).unwrap();
            v.save(&mut d).unwrap();
            v
        };

        // Copy to an empty card: the same methods open it, everything kept.
        let mut b = MockCard::new(8192);
        {
            let mut d = Desfire::new(&mut b);
            assert!(matches!(
                v.check_clone_target(&mut d).unwrap(),
                CloneTarget::Ready { .. }
            ));
            v.clone_to(&mut d).unwrap();
            let CardState::Vault(h) = probe(&mut d).unwrap() else {
                panic!("vault expected on the copy")
            };
            assert_eq!(h.vault_id, v.header().vault_id);
            let c = unlock_factors(&mut d, h, &[Factor::Password(b"pw"), Factor::Recovery(&rk)])
                .unwrap();
            assert_eq!(c.entries().len(), 1);
            assert_eq!(c.reveal(c.entries()[0].id).unwrap().as_slice(), b"hunter2");
            assert_eq!(c.slot_name(0), Some("home password"));
            assert!(c.offline());
            assert_eq!(c.threshold(), 2);
            // Now it holds a vault: not a target any more.
            assert!(matches!(
                v.check_clone_target(&mut d).unwrap(),
                CloneTarget::NotEmpty { applications: 1 }
            ));
            assert!(v.clone_to(&mut d).is_err());
        }

        // A card with someone else's application is refused untouched.
        let mut other = MockCard::new(8192);
        {
            let mut d = Desfire::new(&mut other);
            d.select_application(desfire::Aid::PICC).unwrap();
            d.create_application(desfire::Aid(0x123456), 0x0F, 1)
                .unwrap();
            let free = d.free_memory().unwrap();
            assert!(v.clone_to(&mut d).is_err());
            assert_eq!(d.free_memory().unwrap(), free, "nothing written");
        }

        // Too small.
        let mut small = MockCard::new(1024);
        {
            let mut d = Desfire::new(&mut small);
            assert!(matches!(
                v.check_clone_target(&mut d).unwrap(),
                CloneTarget::TooSmall { .. }
            ));
        }

        // The original still works.
        let mut d = Desfire::new(&mut a);
        v.add(Kind::Text, "only on a", b"x", 2).unwrap();
        v.save(&mut d).unwrap();
    }

    #[test]
    fn backup_file_restores_to_an_empty_card() {
        let rk = RecoveryKey::generate();
        let mut a = MockCard::new(8192);
        let file = {
            let mut d = Desfire::new(&mut a);
            let mut v = create(
                &mut d,
                &[
                    (pw_slot(1), Factor::Password(b"pw")),
                    (SlotKind::Recovery { salt: [2; 16] }, Factor::Recovery(&rk)),
                ],
                None,
            )
            .unwrap();
            v.add(Kind::Text, "wifi", b"hunter2", 1).unwrap();
            v.set_slot_name(1, "paper").unwrap();
            v.save(&mut d).unwrap();
            v.backup()
        };
        // Damaged or foreign files are refused.
        assert!(Backup::parse(b"hello").is_err());
        let mut broken = file.clone();
        broken[40] ^= 1;
        assert!(Backup::parse(&broken).is_err(), "checksum");
        assert!(Backup::parse(&file[..file.len() - 1]).is_err(), "cut off");

        let b = Backup::parse(&file).unwrap();
        // Wrong password: no vault.
        assert!(b.header.find_slot(&Factor::Password(b"nope")).is_err());
        let opened = b.header.find_slot(&Factor::Recovery(&rk)).unwrap();
        let v = b.open(vec![opened]).unwrap();
        assert_eq!(v.entries().len(), 1);
        assert_eq!(v.slot_name(1), Some("paper"));

        // Onto a new, empty card: opens with the password there.
        let mut c = MockCard::new(8192);
        let mut d = Desfire::new(&mut c);
        v.clone_to(&mut d).unwrap();
        let CardState::Vault(h) = probe(&mut d).unwrap() else {
            panic!("vault expected")
        };
        let r = unlock(&mut d, h, &Factor::Password(b"pw")).unwrap();
        assert_eq!(r.reveal(r.entries()[0].id).unwrap().as_slice(), b"hunter2");
        // Not onto a card that is not empty.
        assert!(v.clone_to(&mut d).is_err());
    }

    /// The published test vectors of docs/CRYPTO.md still open as documented.
    #[test]
    fn published_test_vectors() {
        let rk = RecoveryKey::parse("HWOD-ATIE-N3UI-ZFPS-MFGE-FTGQ-UCAW-JMGJ-FV7A").unwrap();
        let pw = Factor::Password(b"correct horse battery staple");
        let b = Backup::parse(include_bytes!("../../../docs/vectors/single.dfvbak")).unwrap();
        let v = b.open(vec![b.header.find_slot(&pw).unwrap()]).unwrap();
        let e = v.entries();
        assert_eq!(e.len(), 3);
        assert_eq!(v.reveal(e[0].id).unwrap().as_slice(), &[0x7f; 16]);
        assert_eq!(v.reveal(e[1].id).unwrap().as_slice(), b"TREZOR");
        assert_eq!(
            v.reveal(e[2].id).unwrap().as_slice(),
            "Grüße – ünïcödé".as_bytes()
        );
        assert_eq!(v.slot_name(1), Some("paper in the drawer"));

        let b = Backup::parse(include_bytes!("../../../docs/vectors/two-factor.dfvbak")).unwrap();
        let p = b.header.find_slot(&pw).unwrap();
        assert!(matches!(b.open(vec![p]), Err(Error::NeedSecondMethod)));
        let v = b
            .open(vec![
                b.header.find_slot(&pw).unwrap(),
                b.header.find_slot(&Factor::Recovery(&rk)).unwrap(),
            ])
            .unwrap();
        assert_eq!(
            v.reveal(v.entries()[0].id).unwrap().as_slice(),
            b"needs both"
        );
    }

    #[test]
    fn rename_entry() {
        let mut card = MockCard::new(8192);
        let mut d = Desfire::new(&mut card);
        let mut v = create(&mut d, &[(pw_slot(1), Factor::Password(b"pw"))], None).unwrap();
        let id = v.add(Kind::Text, "old", b"x", 1).unwrap();
        assert!(v.rename(id, "  ").is_err());
        assert!(v.rename(id, &"x".repeat(65)).is_err());
        assert!(v.rename(id + 1, "new").is_err());
        v.rename(id, " new name ").unwrap();
        v.save(&mut d).unwrap();
        let CardState::Vault(h) = probe(&mut d).unwrap() else {
            panic!()
        };
        let v = unlock(&mut d, h, &Factor::Password(b"pw")).unwrap();
        assert_eq!(v.entries()[0].label, "new name");
        assert_eq!(v.reveal(id).unwrap().as_slice(), b"x");
    }

    #[test]
    fn switching_two_factor_keeps_every_method() {
        let small = Some(Layout {
            header: 768,
            body: 512,
        });
        let rk = RecoveryKey::generate();
        let mut card = MockCard::new(8192);
        let slots = [
            (pw_slot(1), Factor::Password(b"pw")),
            (pw_slot(2), Factor::Password(b"other")),
            (SlotKind::Recovery { salt: [2; 16] }, Factor::Recovery(&rk)),
        ];
        create(&mut Desfire::new(&mut card), &slots, small).unwrap();
        let header = |card: &mut MockCard| match probe(&mut Desfire::new(card)).unwrap() {
            CardState::Vault(h) => h,
            _ => panic!("no vault"),
        };
        // Unlocked with one password only: the others' KEKs come from the body.
        let h = header(&mut card);
        let mut v = unlock(
            &mut Desfire::new(&mut card),
            h.clone(),
            &Factor::Password(b"pw"),
        )
        .unwrap();
        assert!(v.slots_without_kek().is_empty());
        v.set_slot_name(2, "paper in the safe").unwrap();
        assert!(v.set_slot_name(2, &"x".repeat(40)).is_err());
        let a = h.find_slot(&Factor::Password(b"pw")).unwrap();
        let b = h.find_slot(&Factor::Password(b"other")).unwrap();
        v.change_slots(&mut Desfire::new(&mut card), |v| {
            v.set_threshold(2, &[a, b])
        })
        .unwrap();
        let h = header(&mut card);
        assert_eq!((h.threshold, h.slots.len()), (2, 3));
        // The recovery key was not entered, but still works (with a second one).
        let v = unlock_factors(
            &mut Desfire::new(&mut card),
            h.clone(),
            &[Factor::Recovery(&rk), Factor::Password(b"other")],
        )
        .unwrap();
        // KEKs survive a save and an unlock with other methods.
        drop(v);
        let mut v = unlock_factors(
            &mut Desfire::new(&mut card),
            h.clone(),
            &[Factor::Recovery(&rk), Factor::Password(b"pw")],
        )
        .unwrap();
        assert!(v.slots_without_kek().is_empty());
        // The name survived saving, two-factor and unlocking.
        assert_eq!(v.slot_name(2), Some("paper in the safe"));
        assert_eq!(v.slot_name(0), None);
        let a = h.find_slot(&Factor::Recovery(&rk)).unwrap();
        let b = h.find_slot(&Factor::Password(b"pw")).unwrap();
        v.change_slots(&mut Desfire::new(&mut card), |v| {
            v.set_threshold(1, &[a, b])
        })
        .unwrap();
        let h = header(&mut card);
        assert_eq!((h.threshold, h.slots.len()), (1, 3));
        unlock(&mut Desfire::new(&mut card), h, &Factor::Password(b"other")).unwrap();
    }
}
