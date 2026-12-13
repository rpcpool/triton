//! Shows the filled Pod to the customer and takes their decision. The API serves the Pod
//! template, so this review is the check on what runs beside the image.

use std::io::{IsTerminal as _, Write as _};

use anyhow::bail;

/// What the customer decides on: the filled Pod, and the SHA-384 of the served template.
pub struct Review<'a> {
    pub pod: &'a str,
    pub template_sha384: &'a str,
}

/// Where the Pod is shown and the answer is read.
pub trait Terminal {
    /// True when a person can read the Pod and answer.
    fn interactive(&self) -> bool;
    /// Shows the Pod read-only.
    fn show(&mut self, pod: &str);
    fn note(&mut self, line: &str);
    /// Asks `question` and returns the line that the person types.
    fn ask(&mut self, question: &str) -> std::io::Result<String>;
}

/// The value parser of `--accept-pod`: 96 hex characters, in lower case.
pub fn parse_hash(s: &str) -> Result<String, String> {
    if s.len() != 96 || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("the pod template hash is 96 hex characters, a SHA-384".into());
    }
    Ok(s.to_ascii_lowercase())
}

/// Returns only when the Pod is accepted: by the pinned hash, or by a typed yes.
pub fn decide(r: &Review, pinned: Option<&str>, term: &mut dyn Terminal) -> anyhow::Result<()> {
    let hash = r.template_sha384;
    if let Some(pinned) = pinned {
        term.note(r.pod);
        if pinned != hash {
            bail!("the pod template of the API has the SHA-384 {hash}, not the accepted {pinned}");
        }
        term.note(&format!(
            "pod template SHA-384 {hash}: accepted by --accept-pod"
        ));
        return Ok(());
    }
    if !term.interactive() {
        term.note(r.pod);
        bail!(
            "no terminal to review the pod on. Review it above, then pass --accept-pod {hash}, \
             the SHA-384 of the pod template of the API"
        );
    }
    term.show(r.pod);
    term.note(&format!("pod template SHA-384 {hash}"));
    term.note("Pin it in a pipeline with --accept-pod.");
    let answer = term.ask("Create the machine from this pod? [y/N] ")?;
    if !matches!(answer.trim(), "y" | "Y" | "yes" | "Yes" | "YES") {
        bail!("the pod was not accepted");
    }
    Ok(())
}

/// The terminal of the process: a pager on stdout, notes on stderr, the answer from stdin.
pub struct Console;

impl Console {
    /// Runs `$PAGER`, or `less`, over `pod`. False when no pager showed it.
    #[cfg(unix)]
    fn page(pod: &str) -> bool {
        let pager = std::env::var("PAGER").ok().filter(|p| !p.trim().is_empty());
        let mut command = std::process::Command::new("sh");
        command.arg("-c").arg(pager.as_deref().unwrap_or("less"));
        let Ok(mut child) = command.stdin(std::process::Stdio::piped()).spawn() else {
            return false;
        };
        // A pager that quits early closes the pipe, which is no error.
        let _ = child.stdin.take().map(|mut i| i.write_all(pod.as_bytes()));
        child.wait().is_ok_and(|status| status.success())
    }

    #[cfg(not(unix))]
    fn page(_pod: &str) -> bool {
        false
    }
}

impl Terminal for Console {
    fn interactive(&self) -> bool {
        std::io::stdin().is_terminal() && std::io::stderr().is_terminal()
    }

    fn show(&mut self, pod: &str) {
        // A pager writes to stdout, which may be a pipe that takes the result of the command.
        if !std::io::stdout().is_terminal() || !Self::page(pod) {
            self.note(pod);
        }
    }

    fn note(&mut self, line: &str) {
        eprintln!("{}", line.trim_end_matches('\n'));
    }

    fn ask(&mut self, question: &str) -> std::io::Result<String> {
        eprint!("{question}");
        std::io::stderr().flush()?;
        let mut answer = String::new();
        std::io::stdin().read_line(&mut answer)?;
        Ok(answer)
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// A terminal that records what it shows and answers `answer`.
    #[derive(Default)]
    pub struct Script {
        pub interactive: bool,
        pub answer: &'static str,
        pub shown: Vec<String>,
        pub notes: Vec<String>,
        pub asked: usize,
    }

    impl Terminal for Script {
        fn interactive(&self) -> bool {
            self.interactive
        }
        fn show(&mut self, pod: &str) {
            self.shown.push(pod.to_owned());
        }
        fn note(&mut self, line: &str) {
            self.notes.push(line.to_owned());
        }
        fn ask(&mut self, _: &str) -> std::io::Result<String> {
            self.asked += 1;
            Ok(self.answer.to_owned())
        }
    }

    const HASH: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const REVIEW: Review = Review {
        pod: "{\"kind\": \"Pod\"}\n",
        template_sha384: HASH,
    };

    fn at_terminal(answer: &'static str) -> (anyhow::Result<()>, Script) {
        let mut term = Script {
            interactive: true,
            answer,
            ..Script::default()
        };
        (decide(&REVIEW, None, &mut term), term)
    }

    #[test]
    fn only_a_typed_yes_accepts_at_a_terminal() {
        for yes in ["y\n", "Y\n", "yes\n", " y \n"] {
            let (decision, term) = at_terminal(yes);
            decision.unwrap();
            assert_eq!(term.shown, [REVIEW.pod]);
            assert!(
                term.notes.iter().any(|n| n.contains(HASH)),
                "{:?}",
                term.notes
            );
        }
        for no in ["\n", "", "n\n", "no\n", "yy\n", "ok\n", "true\n"] {
            let (decision, term) = at_terminal(no);
            let err = decision.unwrap_err().to_string();
            assert!(err.contains("not accepted"), "{no:?}: {err}");
            assert_eq!((term.shown.len(), term.asked), (1, 1));
        }
    }

    #[test]
    fn without_a_terminal_only_the_pinned_hash_accepts() {
        let mut term = Script::default();
        let err = decide(&REVIEW, None, &mut term).unwrap_err().to_string();
        assert!(err.contains(&format!("--accept-pod {HASH}")), "{err}");
        // The pod is printed for the review, and nothing is asked.
        assert_eq!(
            (term.notes.as_slice(), term.asked),
            (&[REVIEW.pod.to_owned()][..], 0)
        );
        let mut term = Script::default();
        decide(&REVIEW, Some(HASH), &mut term).unwrap();
        assert_eq!(term.notes[0], REVIEW.pod);
        assert_eq!(term.asked, 0);
    }

    #[test]
    fn another_pinned_hash_refuses_even_at_a_terminal() {
        let other = "b".repeat(96);
        for interactive in [false, true] {
            let mut term = Script {
                interactive,
                answer: "y\n",
                ..Script::default()
            };
            let err = decide(&REVIEW, Some(&other), &mut term).unwrap_err();
            let err = err.to_string();
            assert!(err.contains(HASH) && err.contains(&other), "{err}");
            assert_eq!(term.asked, 0);
        }
    }

    #[test]
    fn the_flag_takes_a_sha384_in_hex() {
        assert_eq!(parse_hash(&"A".repeat(96)).unwrap(), "a".repeat(96));
        for bad in ["", "yes", &"a".repeat(95), &"a".repeat(97), &"g".repeat(96)] {
            assert!(parse_hash(bad).is_err(), "{bad:?}");
        }
    }
}
