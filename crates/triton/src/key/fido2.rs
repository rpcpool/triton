//! A FIDO2 security key over USB. Each signature needs the PIN of the key and a touch. The
//! handle is the credential ID: the key itself stores nothing.

use triton_approval::{Key, Signed, Statement};

use super::device::Device;
use super::ring::Entry;

#[cfg(feature = "fido2")]
mod usb {
    use anyhow::{anyhow, ensure};
    use ctap_hid_fido2::fidokey::{GetAssertionArgsBuilder, MakeCredentialArgsBuilder};
    use ctap_hid_fido2::public_key_credential_user_entity::PublicKeyCredentialUserEntity;
    use ctap_hid_fido2::{Cfg, FidoKeyHid, FidoKeyHidFactory, get_fidokey_devices};
    use triton_approval::{KeyType, RP_ID};
    use zeroize::Zeroizing;

    use super::*;
    use crate::key::device::refused;

    pub fn connected() -> bool {
        !get_fidokey_devices().is_empty()
    }

    /// Opens the one connected key. With two, the person could touch the wrong one.
    fn open() -> anyhow::Result<FidoKeyHid> {
        let count = get_fidokey_devices().len();
        ensure!(count > 0, "no security key is connected");
        ensure!(
            count == 1,
            "{count} security keys are connected. Connect one only"
        );
        let mut cfg = Cfg::init().with_keep_alive_msg_to_stderr(true);
        cfg.keep_alive_msg = "touch the security key".into();
        FidoKeyHidFactory::create(&cfg).map_err(|e| {
            anyhow!("open the security key: {e}. On Linux, a udev rule must give you access to it")
        })
    }

    fn pin() -> anyhow::Result<Zeroizing<String>> {
        let pin = Zeroizing::new(rpassword::prompt_password("PIN of the security key: ")?);
        ensure!(!pin.is_empty(), "no PIN");
        Ok(pin)
    }

    /// Adds what to do to the CTAP errors that a person meets.
    fn explain(e: &anyhow::Error) -> String {
        let text = e.to_string();
        let advice = [
            (
                "0x19",
                "this security key already has one of your keys. A backup needs another device",
            ),
            ("0x31", "the PIN is wrong"),
            ("0x32", "the PIN is blocked after too many wrong tries"),
            ("0x34", "the PIN is locked. Connect the security key again"),
            ("0x35", "the security key has no PIN. Set one first"),
        ];
        match advice.iter().find(|(code, _)| text.contains(code)) {
            Some((_, advice)) => (*advice).to_owned(),
            None => text,
        }
    }

    pub fn create(name: &str, known: &[Entry]) -> anyhow::Result<(Key, Vec<u8>)> {
        let device = open()?;
        let pin = pin()?;
        let user =
            PublicKeyCredentialUserEntity::new(Some(name.as_bytes()), Some(name), Some(name));
        let mut challenge = [0u8; 32];
        getrandom::fill(&mut challenge).map_err(|e| anyhow!("os random source: {e}"))?;
        let mut args = MakeCredentialArgsBuilder::new(RP_ID, &challenge)
            .pin(&pin)
            .user_entity(&user);
        for entry in known.iter().filter(|e| e.key.kind() == KeyType::Fido2P256) {
            if let Some(id) = &entry.handle {
                args = args.exclude_authenticator(id);
            }
        }
        let made = device
            .make_credential_with_args(&args.build())
            .map_err(|e| anyhow!("the security key made no key: {}", explain(&e)))?;
        let public = made.credential_publickey.der;
        ensure!(
            public.len() == 65 && public[0] == 4,
            "the security key made a key of another type than P-256"
        );
        let point = crate::key::compress(&public[1..])?;
        let text = format!("fido2-p256:{}", hex::encode(point));
        Ok((text.parse()?, made.credential_descriptor.id))
    }

    pub fn sign(
        device: &mut dyn Device,
        keys: &[&Entry],
        statement: &Statement,
    ) -> anyhow::Result<Signed> {
        loop {
            // The person can connect another key of the group and go on. Ctrl-C ends it.
            let problem = match try_sign(keys, statement) {
                Ok(signed) => return Ok(signed),
                Err(Problem::Connect(why)) => why,
                Err(Problem::Final(e)) => return Err(e),
            };
            let names: Vec<_> = keys.iter().map(|e| e.name.as_str()).collect();
            device.ask(&format!(
                "{problem}. Connect {}, then press Enter ",
                names.join(" or ")
            ))?;
        }
    }

    /// Signs with the connected key. None when that key cannot sign this, with a note.
    pub fn sign_once(keys: &[&Entry], statement: &Statement) -> anyhow::Result<Option<Signed>> {
        match try_sign(keys, statement) {
            Ok(signed) => Ok(Some(signed)),
            Err(Problem::Connect(why)) => {
                eprintln!("{why}. Touch ID signs instead");
                Ok(None)
            }
            Err(Problem::Final(e)) => Err(e),
        }
    }

    enum Problem {
        Connect(String),
        Final(anyhow::Error),
    }

    fn try_sign(keys: &[&Entry], statement: &Statement) -> Result<Signed, Problem> {
        let device = open().map_err(|e| Problem::Connect(e.to_string()))?;
        let pin = pin().map_err(Problem::Final)?;
        // The library sends the SHA-256 of these bytes as the clientDataHash.
        let mut args = GetAssertionArgsBuilder::new(RP_ID, statement.as_bytes()).pin(&pin);
        for id in keys.iter().filter_map(|e| e.handle.as_ref()) {
            args = args.add_credential_id(id);
        }
        let answers = device.get_assertion_with_args(&args.build()).map_err(|e| {
            if e.to_string().contains("0x2E") {
                return Problem::Connect("this security key holds none of these keys".into());
            }
            Problem::Final(refused(explain(&e)))
        })?;
        let answer = answers.first();
        let answer = answer.ok_or_else(|| Problem::Final(refused("no answer")))?;
        // A key may leave out the ID when it got only one.
        let by = match keys {
            [only] => Some(only),
            _ => keys
                .iter()
                .find(|e| e.handle.as_ref() == Some(&answer.credential_id)),
        };
        let by = by.ok_or_else(|| Problem::Final(refused("another key answered")))?;
        Signed::from_der(&by.key, &answer.signature, Some(&answer.auth_data))
            .map_err(|e| Problem::Final(e.into()))
    }
}

#[cfg(feature = "fido2")]
pub use usb::{connected, create, sign, sign_once};

#[cfg(not(feature = "fido2"))]
pub fn connected() -> bool {
    false
}

#[cfg(not(feature = "fido2"))]
pub fn create(_: &str, _: &[Entry]) -> anyhow::Result<(Key, Vec<u8>)> {
    super::device::unsupported("FIDO2 security keys")
}

#[cfg(not(feature = "fido2"))]
pub fn sign_once(_: &[&Entry], _: &Statement) -> anyhow::Result<Option<Signed>> {
    Ok(None)
}

#[cfg(not(feature = "fido2"))]
pub fn sign(_: &mut dyn Device, _: &[&Entry], _: &Statement) -> anyhow::Result<Signed> {
    super::device::unsupported("FIDO2 security keys")
}
