//! `seal <src-layout> <manifest-digest> <dst-layout> <kek-file> <owner> <tag>`: runs `encrypt_image`
//! exactly as `triton machine image push` does and prints the encrypted manifest digest.

use std::path::Path;
use std::process::ExitCode;

use triton_machine_image::Digest;
use triton_machine_image::encrypt::{Kek, KeyId, encrypt_image};

fn main() -> ExitCode {
    let a: Vec<String> = std::env::args().skip(1).collect();
    let [src, manifest, dst, kek, owner, tag] = a.as_slice() else {
        eprintln!("usage: seal <src-layout> <manifest-digest> <dst-layout> <kek-file> <owner> <tag>");
        return ExitCode::from(2);
    };
    let run = || -> Result<String, Box<dyn std::error::Error>> {
        let manifest: Digest = manifest.parse().map_err(|_| "bad manifest digest")?;
        let kek = Kek::from_slice(&std::fs::read(kek)?)?;
        // The key ID that `push` names: kbs:///<owner>/image-key/<name>.<fingerprint>. run.sh
        // passes that tag, computed from the key.
        let kid = KeyId::new(owner, "image-key", tag)?;
        let made = encrypt_image(Path::new(src), &manifest, Path::new(dst), &kek, &kid)?;
        Ok(made.digest.to_string())
    };
    match run() {
        Ok(d) => {
            println!("{d}");
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("seal: {e}");
            ExitCode::FAILURE
        }
    }
}
