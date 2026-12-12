//! Console lines. The processes of the KBS VM share one serial console, and the kernel keeps one
//! `write` call whole. Each line leaves in one call, so a line of another process lands before
//! or after it.

use std::fmt::Arguments;
use std::io::Write;

/// Formats `line` and a newline into one buffer and writes it to `out` in one `write_all`.
/// A control character in the text leaves as its `\u{..}` escape, so input never starts a line.
pub fn write_line(out: &mut dyn Write, line: Arguments<'_>) -> std::io::Result<()> {
    let formatted = line.to_string();
    let mut text = String::with_capacity(formatted.len() + 1);
    for c in formatted.chars() {
        if c.is_control() || matches!(c, '\u{2028}' | '\u{2029}') {
            text.extend(c.escape_unicode());
        } else {
            text.push(c);
        }
    }
    text.push('\n');
    out.write_all(text.as_bytes())
}

/// Writes one line to the standard error in one `write` call. It ignores a write error, so a
/// broken console stops no process.
pub fn line(line: Arguments<'_>) {
    let _ = write_line(&mut std::io::stderr(), line);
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

    use super::{panic_line, write_line};

    /// Records each `write` call. `limit` caps the bytes one call takes.
    struct Calls {
        writes: Vec<Vec<u8>>,
        limit: usize,
    }

    impl Calls {
        fn new() -> Self {
            Self {
                writes: Vec::new(),
                limit: usize::MAX,
            }
        }
    }

    impl Write for Calls {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            let n = buf.len().min(self.limit);
            self.writes.push(buf[..n].to_vec());
            Ok(n)
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn a_line_with_arguments_is_one_write() {
        let mut out = Calls::new();
        let (path, name, uid) = ("/sbin/triton-kbs-front", "front", 604);
        write_line(
            &mut out,
            format_args!("triton-kbs-keyd: {path} runs as {name} (uid {uid})"),
        )
        .unwrap();
        assert_eq!(
            out.writes,
            [b"triton-kbs-keyd: /sbin/triton-kbs-front runs as front (uid 604)\n".to_vec()]
        );
    }

    #[test]
    fn each_line_is_one_write() {
        let mut out = Calls::new();
        let keys = ["a", "b"];
        write_line(&mut out, format_args!("plain")).unwrap();
        write_line(&mut out, format_args!("{} keys [{}]", 2, keys.join(" "))).unwrap();
        write_line(&mut out, format_args!("{:?}{}{:>4}", "q", 'c', 7)).unwrap();
        write_line(&mut out, format_args!("")).unwrap();
        let lines: Vec<&[u8]> = out.writes.iter().map(Vec::as_slice).collect();
        assert_eq!(
            lines,
            [&b"plain\n"[..], b"2 keys [a b]\n", b"\"q\"c   7\n", b"\n"]
        );
    }

    /// The control: the standard formatter hands the same line over in several calls.
    #[test]
    fn writeln_takes_several_writes_for_the_same_line() {
        let mut out = Calls::new();
        let (listen, keys) = (std::hint::black_box("a"), std::hint::black_box(1));
        writeln!(
            out,
            "triton-kbs-writer: listening on {listen} with {keys} keys"
        )
        .unwrap();
        assert!(out.writes.len() > 1, "{:?}", out.writes);
        assert_eq!(
            out.writes.concat(),
            b"triton-kbs-writer: listening on a with 1 keys\n"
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

    #[test]
    fn a_short_write_loses_no_byte() {
        let mut out = Calls::new();
        out.limit = 4;
        write_line(&mut out, format_args!("{}", "0123456789")).unwrap();
        assert_eq!(out.writes.concat(), b"0123456789\n");
    }

    #[test]
    fn a_write_error_is_returned() {
        struct Closed;
        impl Write for Closed {
            fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
                Err(std::io::ErrorKind::BrokenPipe.into())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let e = write_line(&mut Closed, format_args!("x")).unwrap_err();
        assert_eq!(e.kind(), std::io::ErrorKind::BrokenPipe);
    }

    #[test]
    fn the_panic_line_names_the_location_on_one_line() {
        let at = std::panic::Location::caller();
        let line = panic_line("triton-kbs-writer", Some(at));
        let expected = format!(
            "triton-kbs-writer: panicked at {}:{}:{}",
            file!(),
            at.line(),
            at.column()
        );
        assert_eq!(line, expected);
        assert!(!line.contains('\n'));
        assert_eq!(
            panic_line("triton-kbs-writer", None),
            "triton-kbs-writer: panicked at an unknown location"
        );
    }
}
