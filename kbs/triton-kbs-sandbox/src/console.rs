//! Console lines. The processes of the KBS VM share one serial console, and the kernel keeps one
//! `write` call whole. Each line leaves in one call, so a line of another process lands before
//! or after it.

use std::fmt::Arguments;
use std::io::Write;

fn escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        if c.is_control() || matches!(c, '\u{2028}' | '\u{2029}') {
            out.extend(c.escape_unicode());
        } else {
            out.push(c);
        }
    }
    out
}

/// Formats `line` and a newline into one buffer and writes it to `out` in one `write_all`.
/// A control character in the text leaves as its `\u{..}` escape, so input never starts a line.
pub fn write_line(out: &mut dyn Write, line: Arguments<'_>) -> std::io::Result<()> {
    let mut text = escape(&line.to_string());
    text.push('\n');
    out.write_all(text.as_bytes())
}

/// Writes one line to the standard error in one `write` call. It ignores a write error, so a
/// broken console stops no process.
pub fn line(line: Arguments<'_>) {
    let _ = write_line(&mut std::io::stderr(), line);
}

/// The longest line of another process that reaches the console whole, in bytes.
pub const LINE_CAP: usize = 1024;

enum Prefix {
    /// Always prepends the prefix to every forwarded line.
    Always(String),
    /// Prepends the expected prefix whenever the escaped line does not already start with it.
    Ensure(&'static str),
}

/// Turns the output of one process into console lines. It holds at most [`LINE_CAP`] bytes: a
/// longer line leaves cut, with the count of the bytes it lost.
pub struct Lines {
    prefix: Prefix,
    line: Vec<u8>,
    cut: u64,
}

impl Lines {
    /// Lines that each start with `name`, for a program that does not name its lines.
    pub fn named(name: &str) -> Self {
        Self::with(Prefix::Always(format!("{name}: ")))
    }

    /// Lines for a program that names each line itself with `expected_prefix`. Any line whose
    /// escaped text does not already start with `expected_prefix` gets `expected_prefix`
    /// prepended, so a compromised service can never forge lines of another process.
    pub fn own(expected_prefix: &'static str) -> Self {
        Self::with(Prefix::Ensure(expected_prefix))
    }

    fn with(prefix: Prefix) -> Self {
        Self {
            prefix,
            line: Vec::with_capacity(LINE_CAP),
            cut: 0,
        }
    }

    /// Takes the next bytes of the output and writes each line that ends in them to `out`.
    pub fn push(&mut self, bytes: &[u8], out: &mut dyn Write) -> std::io::Result<()> {
        for part in bytes.split_inclusive(|b| *b == b'\n') {
            let (text, ends) = match part.split_last() {
                Some((b'\n', text)) => (text, true),
                _ => (part, false),
            };
            let kept = text.len().min(LINE_CAP - self.line.len());
            self.line.extend_from_slice(&text[..kept]);
            self.cut = self.cut.saturating_add((text.len() - kept) as u64);
            if ends {
                self.finish(out)?;
            }
        }
        Ok(())
    }

    /// Writes the line that the output ended in the middle of, if any, and starts a new one.
    pub fn finish(&mut self, out: &mut dyn Write) -> std::io::Result<()> {
        let (cut, text) = (self.cut, String::from_utf8_lossy(&self.line).into_owned());
        self.line.clear();
        self.cut = 0;
        let escaped = escape(&text);
        let prefix = match &self.prefix {
            Prefix::Always(p) => p.as_str(),
            Prefix::Ensure(expected) => {
                if escaped.starts_with(expected) {
                    ""
                } else {
                    expected
                }
            }
        };
        let mut buf = String::with_capacity(prefix.len() + escaped.len() + 32);
        buf.push_str(prefix);
        buf.push_str(&escaped);
        if cut > 0 {
            use std::fmt::Write as _;
            let _ = write!(buf, " [{cut} more bytes cut]");
        }
        buf.push('\n');
        out.write_all(buf.as_bytes())
    }

    /// True when the output ended in the middle of a line.
    pub fn pending(&self) -> bool {
        !self.line.is_empty() || self.cut > 0
    }
}

/// The panic line of `name`: the location alone, never the payload.
fn panic_line(name: &str, at: Option<&std::panic::Location<'_>>) -> String {
    match at {
        Some(at) => format!("{name}: panicked at {at}"),
        None => format!("{name}: panicked at an unknown location"),
    }
}

/// Installs a panic hook that writes `<name>: panicked at <location>` as one line and returns.
/// The panic then unwinds or aborts as it does without the hook.
pub fn panic_hook(name: &'static str) {
    std::panic::set_hook(Box::new(move |info| {
        line(format_args!("{}", panic_line(name, info.location())));
    }));
}

/// Writes one formatted line to the standard error in one `write` call, as [`line`] does.
#[macro_export]
macro_rules! console {
    ($($arg:tt)*) => {
        $crate::console::line(::core::format_args!($($arg)*))
    };
}

#[cfg(test)]
mod tests {
    use std::io::Write;

    use super::{LINE_CAP, Lines, write_line};

    /// Records each `write` call.
    struct Calls {
        writes: Vec<Vec<u8>>,
    }

    impl Calls {
        fn new() -> Self {
            Self { writes: Vec::new() }
        }
    }

    impl Write for Calls {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.writes.push(buf.to_vec());
            Ok(buf.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn each_line_is_one_write() {
        let mut out = Calls::new();
        let (path, name, uid) = ("/sbin/triton-kbs-front", "front", 604);
        write_line(
            &mut out,
            format_args!("triton-kbs-keyd: {path} runs as {name} (uid {uid})"),
        )
        .unwrap();
        write_line(&mut out, format_args!("plain")).unwrap();
        write_line(&mut out, format_args!("")).unwrap();
        let lines: Vec<&[u8]> = out.writes.iter().map(Vec::as_slice).collect();
        assert_eq!(
            lines,
            [
                &b"triton-kbs-keyd: /sbin/triton-kbs-front runs as front (uid 604)\n"[..],
                b"plain\n",
                b"\n",
            ]
        );
    }

    /// Text from a client, such as a field name in a parse error, never starts a console line.
    #[test]
    fn a_control_character_leaves_as_its_escape() {
        let mut out = Calls::new();
        let hostile = "unknown field `a\nfake: line\r\u{1b}[2J\t\u{7f}\u{85}\u{2028}\u{2029}\0`";
        write_line(
            &mut out,
            format_args!("triton-kbs-keyd: handoff: no offer: {hostile}"),
        )
        .unwrap();
        assert_eq!(out.writes.len(), 1);
        assert_eq!(
            String::from_utf8(out.writes[0].clone()).unwrap(),
            "triton-kbs-keyd: handoff: no offer: unknown field `a\\u{a}fake: line\\u{d}\\u{1b}[2J\\u{9}\\u{7f}\\u{85}\\u{2028}\\u{2029}\\u{0}`\n"
        );
        // Printable text passes as it is, outside ASCII too.
        let mut out = Calls::new();
        write_line(&mut out, format_args!("{}", "a b \\ \"q\" \u{e9} \u{2192}")).unwrap();
        assert_eq!(
            out.writes,
            ["a b \\ \"q\" \u{e9} \u{2192}\n".as_bytes().to_vec()]
        );
    }

    fn lines(name: &str, chunks: &[&[u8]]) -> Vec<String> {
        let (mut out, mut lines) = (Calls::new(), Lines::named(name));
        for chunk in chunks {
            lines.push(chunk, &mut out).unwrap();
        }
        if lines.pending() {
            lines.finish(&mut out).unwrap();
        }
        let text = |w: &Vec<u8>| String::from_utf8(w.clone()).unwrap();
        out.writes.iter().map(text).collect()
    }

    /// Every line of another process starts with its name, in one write, however it arrives.
    #[test]
    fn the_lines_of_a_process_start_with_its_name() {
        let whole: &[&[u8]] = &[b"first\nsecond\n\nlast"];
        let want = ["kbs: first\n", "kbs: second\n", "kbs: \n", "kbs: last\n"];
        assert_eq!(lines("kbs", whole), want);
        let bytes: Vec<&[u8]> = whole[0].chunks(1).collect();
        assert_eq!(lines("kbs", &bytes), want);
        assert_eq!(
            lines("kbs", &[b"fir", b"st\nsec", b"ond\n\n", b"last"]),
            want
        );
        assert_eq!(lines("kbs", &[b"", b"a\n", b""]), ["kbs: a\n"]);
        assert!(lines("kbs", &[]).is_empty());
    }

    /// A named line never reads as the line of another process, whatever the client put in it.
    #[test]
    fn a_named_line_never_names_another_process() {
        let hostile = b"unknown variant `x\ntriton-kbs-keyd: fatal: forged; powering off\n`\n";
        assert_eq!(
            lines("kbs", &[hostile]),
            [
                "kbs: unknown variant `x\n",
                "kbs: triton-kbs-keyd: fatal: forged; powering off\n",
                "kbs: `\n"
            ]
        );
        assert_eq!(
            lines("kbs", &[b"kbs: x\n", b"kbs\n"]),
            ["kbs: kbs: x\n", "kbs: kbs\n"]
        );
    }

    /// The lines of a program that names them itself keep their expected prefix, while any other
    /// line (including a forged prefix of another process) gets the expected prefix prepended.
    #[test]
    fn the_own_lines_of_a_program_keep_their_bytes() {
        let (mut out, mut own) = (Calls::new(), Lines::own("triton-kbs-front: "));
        let long = "w".repeat(LINE_CAP + 2);
        let text = format!("triton-kbs-front: a\x1bb\ntriton-kbs-keyd: fatal: forged\n{long}\n");
        own.push(text.as_bytes(), &mut out).unwrap();
        assert!(!own.pending());
        assert_eq!(
            out.writes,
            [
                b"triton-kbs-front: a\\u{1b}b\n".to_vec(),
                b"triton-kbs-front: triton-kbs-keyd: fatal: forged\n".to_vec(),
                format!(
                    "triton-kbs-front: {} [2 more bytes cut]\n",
                    "w".repeat(LINE_CAP)
                )
                .into_bytes(),
            ]
        );
    }

    #[test]
    fn own_lines_cannot_forge_keyd_prefix() {
        let (mut out, mut own) = (Calls::new(), Lines::own("triton-kbs-front: "));
        own.push(
            b"triton-kbs-keyd: handoff: granted the identity\n\x00triton-kbs-front: tricky\n",
            &mut out,
        )
        .unwrap();
        assert_eq!(
            out.writes,
            [
                b"triton-kbs-front: triton-kbs-keyd: handoff: granted the identity\n".to_vec(),
                b"triton-kbs-front: \\u{0}triton-kbs-front: tricky\n".to_vec(),
            ]
        );
    }

    /// A control character and bytes outside UTF-8 leave as text that moves no cursor.
    #[test]
    fn a_control_character_in_the_output_of_a_process_leaves_as_its_escape() {
        let hostile = b"a\x1b[2Jb\rc\0d\x7f\xff\xc2\x85e\n";
        assert_eq!(
            lines("grpc-as", &[hostile]),
            ["grpc-as: a\\u{1b}[2Jb\\u{d}c\\u{0}d\\u{7f}\u{fffd}\\u{85}e\n"]
        );
    }

    /// A long line leaves as its first bytes and the count of the rest, and holds no more.
    #[test]
    fn a_long_line_is_cut_at_the_cap() {
        let exact = [b"x".repeat(LINE_CAP), b"\n".to_vec()].concat();
        assert_eq!(
            lines("kbs", &[&exact]),
            [format!("kbs: {}\n", "x".repeat(LINE_CAP))]
        );
        let long = [b"y".repeat(LINE_CAP + 1), b"\nnext\n".to_vec()].concat();
        let cut = format!("kbs: {} [1 more bytes cut]\n", "y".repeat(LINE_CAP));
        assert_eq!(lines("kbs", &[&long]), [cut.clone(), "kbs: next\n".into()]);
        let chunks: Vec<&[u8]> = long.chunks(7).collect();
        assert_eq!(lines("kbs", &chunks), [cut, "kbs: next\n".into()]);

        // A flood without a line end: the buffer stays at the cap, and the count goes on.
        let (mut out, mut flood) = (Calls::new(), Lines::named("kbs"));
        let chunk = [b'z'; 4096];
        for _ in 0..4096 {
            flood.push(&chunk, &mut out).unwrap();
            assert!(flood.line.len() <= LINE_CAP && flood.line.capacity() <= LINE_CAP);
        }
        assert!(out.writes.is_empty() && flood.pending());
        flood.finish(&mut out).unwrap();
        let cut = 4096 * 4096 - LINE_CAP;
        assert_eq!(
            String::from_utf8(out.writes.concat()).unwrap(),
            format!("kbs: {} [{cut} more bytes cut]\n", "z".repeat(LINE_CAP))
        );
        assert!(!flood.pending());
    }
}
