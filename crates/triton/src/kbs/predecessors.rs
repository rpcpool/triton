//! `triton kbs predecessors`: write and check the list of KBS releases that may send an identity
//! to the next build. Every MEASUREMENT comes from the signed files of its release.

use std::path::{Path, PathBuf};

use anyhow::{Context as _, ensure};
use triton_attest::handoff::ReleaseTag;
use triton_attest::predecessors::{Predecessors, required};

use super::release;

#[derive(clap::Subcommand)]
pub enum Command {
    /// Write the list from the signed files of the named releases.
    Write(WriteArgs),
    /// Check that a list holds what its releases published and names the newest one.
    Check(CheckArgs),
}

#[derive(clap::Args)]
pub struct WriteArgs {
    /// A published release that may send an identity to the next build. Repeat it.
    #[arg(long = "from", value_name = "TAG", required = true)]
    from: Vec<String>,
    /// The list file.
    #[arg(long, default_value = "kbs/handoff/predecessors.json")]
    file: PathBuf,
    /// Folder of KBS release assets [default: ~/.cache/triton/kbs-releases].
    #[arg(long, env = "TRITON_KBS_MEASUREMENTS", value_name = "DIR")]
    measurements: Option<PathBuf>,
}

#[derive(clap::Args)]
pub struct CheckArgs {
    /// The tag that the build with this list gets.
    #[arg(long, value_name = "TAG")]
    release: String,
    /// The KBS tags that GitHub publishes, separated by commas.
    #[arg(long, value_delimiter = ',', required = true, value_name = "TAGS")]
    published: Vec<String>,
    /// The list file.
    #[arg(long, default_value = "kbs/handoff/predecessors.json")]
    file: PathBuf,
    /// Folder of KBS release assets [default: ~/.cache/triton/kbs-releases].
    #[arg(long, env = "TRITON_KBS_MEASUREMENTS", value_name = "DIR")]
    measurements: Option<PathBuf>,
}

pub async fn run(command: Command) -> anyhow::Result<()> {
    match command {
        Command::Write(a) => {
            let dir = release::dir_or_default(a.measurements.as_deref())?;
            let list = published(&dir, a.from.iter().map(String::as_str)).await?;
            std::fs::write(&a.file, list.to_json())
                .with_context(|| format!("write {}", a.file.display()))?;
            println!("wrote {}", a.file.display());
        }
        Command::Check(a) => {
            let dir = release::dir_or_default(a.measurements.as_deref())?;
            let text = std::fs::read_to_string(&a.file)
                .with_context(|| format!("read {}", a.file.display()))?;
            let list = Predecessors::parse(&text)?;
            check_names(&list, &a.release, &a.published)?;
            let signed = published(&dir, list.releases()).await?;
            ensure!(
                signed == list,
                "{} differs from the signed files of its releases. They give:\n{}",
                a.file.display(),
                signed.to_json()
            );
            for tag in list.releases() {
                println!("{tag} may hand over to {}", a.release);
            }
        }
    }
    Ok(())
}

/// The list that the signed files of `tags` give.
async fn published(dir: &Path, tags: impl Iterator<Item = &str>) -> anyhow::Result<Predecessors> {
    let mut list = Predecessors::default();
    for tag in tags {
        let signed = release::signed_or_fetch(dir, tag).await?;
        list.add(&ReleaseTag::parse(tag)?, &signed)?;
    }
    Ok(list)
}

/// The list names the newest stable release below `release`, and only published releases below it.
fn check_names(list: &Predecessors, release: &str, published: &[String]) -> anyhow::Result<()> {
    let own = ReleaseTag::parse(release)?;
    let published = published
        .iter()
        .map(|tag| ReleaseTag::parse(tag))
        .collect::<Result<Vec<_>, _>>()?;
    for tag in list.releases() {
        let below = published
            .iter()
            .any(|p| p.as_str() == tag && p.precedence(&own).is_lt());
        ensure!(below, "{tag} is not a published release below {release}");
    }
    if let Some(newest) = required(&own, &published) {
        ensure!(
            list.releases().any(|tag| tag == newest.as_str()),
            "the list does not name {0}, the newest release below {release}. Run: triton kbs \
             predecessors write --from {0}",
            newest.as_str()
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const PUBLISHED: &str = "../triton-release/testdata/kbs-v0.2.2";
    const TAG: &str = "kbs-v0.2.2";

    /// A cache with the published kbs-v0.2.2 files, and the path of a list file in it.
    fn cache() -> (tempfile::TempDir, PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let from = Path::new(env!("CARGO_MANIFEST_DIR")).join(PUBLISHED);
        release::import(dir.path(), TAG, &from).unwrap();
        let file = dir.path().join("list.json");
        (dir, file)
    }

    fn check(dir: &Path, file: &Path, published: &[&str]) -> CheckArgs {
        CheckArgs {
            release: "kbs-v0.2.3".into(),
            published: published.iter().map(|t| (*t).to_owned()).collect(),
            file: file.into(),
            measurements: Some(dir.into()),
        }
    }

    #[tokio::test]
    async fn a_written_list_holds_the_signed_measurements_and_passes_the_check() {
        let (dir, file) = cache();
        let write = WriteArgs {
            from: vec![TAG.into()],
            file: file.clone(),
            measurements: Some(dir.path().into()),
        };
        run(Command::Write(write)).await.unwrap();
        let text = std::fs::read_to_string(&file).unwrap();
        assert_eq!(Predecessors::parse(&text).unwrap().measurements().len(), 3);
        run(Command::Check(check(dir.path(), &file, &[TAG])))
            .await
            .unwrap();

        // One changed digit is no published MEASUREMENT.
        let changed = text.replacen("06e2c1", "06e2c2", 1);
        assert_ne!(changed, text);
        std::fs::write(&file, changed).unwrap();
        let err = run(Command::Check(check(dir.path(), &file, &[TAG])))
            .await
            .unwrap_err();
        assert!(err.to_string().contains("differs from the signed"), "{err}");
    }

    #[test]
    fn the_list_names_the_newest_release_and_only_published_ones_below_the_tag() {
        let newest = "kbs-v0.3.0";
        let mut named = Predecessors::default();
        let files = triton_attest::release::Measurements {
            measurements: vec![[1; 48]],
            policy: triton_attest::GuestPolicy(0x30000),
        };
        named
            .add(&ReleaseTag::parse(newest).unwrap(), &files)
            .unwrap();
        let published = |tags: &[&str]| tags.iter().map(|t| (*t).to_owned()).collect::<Vec<_>>();
        check_names(&named, "kbs-v99.0.0", &published(&[newest])).unwrap();
        let newer = published(&[newest, "kbs-v98.0.0"]);
        let err = check_names(&named, "kbs-v99.0.0", &newer).unwrap_err();
        assert!(err.to_string().contains("--from kbs-v98.0.0"), "{err}");
        // A release at or above the tag, or one that GitHub does not list, is no predecessor.
        assert!(check_names(&named, newest, &published(&[newest])).is_err());
        assert!(check_names(&named, "kbs-v99.0.0", &published(&["kbs-v0.0.1"])).is_err());
        let empty = Predecessors::default();
        assert!(check_names(&empty, "kbs-v99.0.0", &published(&[newest])).is_err());
        check_names(&empty, "kbs-v0.0.1", &published(&["kbs-v0.0.1"])).unwrap();
        // The committed list passes for the first release that can hand over.
        let json = include_str!("../../../../kbs/handoff/predecessors.json");
        let committed = Predecessors::parse(json).unwrap();
        check_names(
            &committed,
            newest,
            &published(&["kbs-v0.2.2", "kbs-v0.2.3"]),
        )
        .unwrap();
    }
}
