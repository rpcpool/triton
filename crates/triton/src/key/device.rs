//! The devices that hold customer keys, behind one trait.

use std::io::{BufRead as _, Write as _};

use anyhow::{Context as _, bail, ensure};
use triton_approval::{Key, KeyType, Signed, Statement};

use super::ring::Entry;

/// What a new key is made in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Make {
    Fido2,
    TouchId,
}

/// Makes keys, signs with them, and talks to the person who touches them.
pub trait Device {
    /// Fails when no person can type a PIN and touch a key.
    fn ready(&self) -> anyhow::Result<()>;
    /// Makes a key and returns its public half and its handle. `known` are the keys made before.
    fn create(&mut self, make: Make, name: &str, known: &[Entry])
    -> anyhow::Result<(Key, Vec<u8>)>;
    /// Signs `statement` with any one of `keys`. Each has a handle.
    fn sign(&mut self, keys: &[&Entry], statement: &Statement) -> anyhow::Result<Signed>;
    /// Asks a question and returns the line that the person types.
    fn ask(&mut self, question: &str) -> anyhow::Result<String>;

    fn confirm(&mut self, question: &str) -> anyhow::Result<bool> {
        let answer = self.ask(&format!("{question} [y/N] "))?;
        Ok(matches!(answer.trim(), "y" | "Y" | "yes" | "Yes" | "YES"))
    }
}

/// The keys of this computer: a FIDO2 security key, or Touch ID on a Mac.
pub struct Hardware;

impl Device for Hardware {
    fn ready(&self) -> anyhow::Result<()> {
        ensure!(
            terminal().is_ok(),
            "this command needs a signature with your key, and there is no terminal to ask for it on"
        );
        Ok(())
    }

    fn create(
        &mut self,
        make: Make,
        name: &str,
        known: &[Entry],
    ) -> anyhow::Result<(Key, Vec<u8>)> {
        match make {
            Make::Fido2 => super::fido2::create(name, known),
            Make::TouchId => super::enclave::create(),
        }
    }

    fn sign(&mut self, keys: &[&Entry], statement: &Statement) -> anyhow::Result<Signed> {
        let of = |kind: KeyType| -> Vec<&Entry> {
            keys.iter()
                .copied()
                .filter(|e| e.key.kind() == kind)
                .collect()
        };
        let names: Vec<_> = keys.iter().map(|e| e.name.as_str()).collect();
        eprintln!("sign with one of your keys: {}", names.join(", "));
        let (fido2, enclave) = (of(KeyType::Fido2P256), of(KeyType::EnclaveP256));
        // A Mac always has its own key at hand. A connected security key that can sign comes first.
        if let Some(entry) = enclave.first()
            && super::enclave::AVAILABLE
        {
            let signed = match fido2.is_empty() || !super::fido2::connected() {
                true => None,
                false => super::fido2::sign_once(&fido2, statement)?,
            };
            return match signed {
                Some(signed) => Ok(signed),
                None => super::enclave::sign(entry, statement),
            };
        }
        ensure!(
            !fido2.is_empty(),
            "this computer cannot sign with {}",
            names.join(", ")
        );
        super::fido2::sign(self, &fido2, statement)
    }

    fn ask(&mut self, question: &str) -> anyhow::Result<String> {
        let (mut input, mut output) = terminal()?;
        write!(output, "{question}")?;
        output.flush()?;
        let mut line = String::new();
        ensure!(input.read_line(&mut line)? > 0, "cancelled");
        Ok(line)
    }
}

type Terminal = (Box<dyn std::io::BufRead>, Box<dyn std::io::Write>);

/// The terminal of the process itself: stdin can be the pipe that holds a secret value.
#[cfg(unix)]
fn terminal() -> anyhow::Result<Terminal> {
    let mut open = std::fs::OpenOptions::new();
    let tty = open.read(true).write(true).open("/dev/tty");
    let tty = tty.context("open the terminal")?;
    let input = std::io::BufReader::new(tty.try_clone()?);
    Ok((Box::new(input), Box::new(tty)))
}

#[cfg(not(unix))]
fn terminal() -> anyhow::Result<Terminal> {
    use std::io::IsTerminal as _;
    ensure!(std::io::stdin().is_terminal(), "no terminal");
    let input = std::io::BufReader::new(std::io::stdin());
    Ok((Box::new(input), Box::new(std::io::stderr())))
}

/// A signature that the device refused or that the person did not give.
// Unused in a build without a device.
#[allow(dead_code)]
pub fn refused(why: impl std::fmt::Display) -> anyhow::Error {
    anyhow::anyhow!("the key gave no signature: {why}")
}

// Unused in a build with every device.
#[allow(dead_code)]
pub fn unsupported<T>(what: &str) -> anyhow::Result<T> {
    bail!("this build of triton has no support for {what}")
}

/// Keys in memory, for tests. No release build holds this type.
#[cfg(test)]
pub(crate) mod software {
    use p256::ecdsa::SigningKey;
    use p256::ecdsa::signature::Signer as _;
    use sha2::{Digest as _, Sha256};
    use triton_approval::RP_ID;

    use super::*;

    /// Signs as a FIDO2 key does. `refuse` stands for a person who does not touch the key.
    #[derive(Default)]
    pub(crate) struct Software {
        pub(crate) refuse: bool,
        pub(crate) answer: &'static str,
        pub(crate) touches: usize,
    }

    /// The key with the seed `seed`, as `keys.toml` holds it.
    pub(crate) fn entry(name: &str, seed: u8) -> Entry {
        let secret = SigningKey::from_slice(&[seed; 32]).unwrap();
        let point = secret.verifying_key().to_sec1_point(true);
        Entry {
            name: name.into(),
            key: format!("fido2-p256:{}", hex::encode(point.as_bytes()))
                .parse()
                .unwrap(),
            handle: Some(vec![seed]),
        }
    }

    impl Device for Software {
        fn ready(&self) -> anyhow::Result<()> {
            Ok(())
        }

        fn create(
            &mut self,
            _: Make,
            name: &str,
            known: &[Entry],
        ) -> anyhow::Result<(Key, Vec<u8>)> {
            let made = entry(name, 100 + known.len() as u8);
            Ok((made.key, made.handle.unwrap()))
        }

        fn sign(&mut self, keys: &[&Entry], statement: &Statement) -> anyhow::Result<Signed> {
            if self.refuse {
                return Err(refused("no touch"));
            }
            self.touches += 1;
            let seed = keys[0].handle.as_ref().unwrap()[0];
            let secret = SigningKey::from_slice(&[seed; 32]).unwrap();
            let mut data = Sha256::digest(RP_ID).to_vec();
            data.extend_from_slice(&[5, 0, 0, 0, 1]);
            let mut message = data.clone();
            message.extend_from_slice(&Sha256::digest(statement.as_bytes()));
            let signature: p256::ecdsa::Signature = secret.sign(&message);
            Ok(Signed::from_der(
                &keys[0].key,
                signature.to_der().as_bytes(),
                Some(&data),
            )?)
        }

        fn ask(&mut self, _: &str) -> anyhow::Result<String> {
            Ok(self.answer.to_owned())
        }
    }
}
