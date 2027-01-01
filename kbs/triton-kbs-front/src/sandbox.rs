//! The front's own sandbox, on top of the one that the key holder starts it in. The front
//! opens no file at all, connects only to the two loopback services, and after its start makes
//! only the system calls of [`calls`].

use triton_kbs_sandbox::fence::Rules;
use triton_kbs_sandbox::filter::{self, Call, Filter};

/// The Landlock rules: no file, no bind, and a TCP connection to Trustee or the writer.
pub fn rules() -> Rules {
    rules_for(false)
}

/// The Landlock rules for the front. In receive mode it connects to no loopback service.
pub fn rules_for(receive: bool) -> Rules {
    Rules {
        connect: if receive {
            Vec::new()
        } else {
            vec![crate::config::TRUSTEE.port(), crate::config::WRITER.port()]
        },
        ..Rules::default()
    }
}

/// Enters [`rules`]. Call it before any other thread starts.
pub fn fence() -> std::io::Result<()> {
    fence_for(false)
}

/// Enters [`rules_for`]. Call it before any other thread starts.
pub fn fence_for(receive: bool) -> std::io::Result<()> {
    rules_for(receive)
        .build()
        .map_err(std::io::Error::other)?
        .enter()
}

/// The system calls of the running front: it accepts on the listener it was given, connects to
/// the loopback services, and sends and receives on its sockets and its channel.
pub fn calls() -> Vec<Call> {
    filter::runtime()
}

/// Puts every thread under the allow filter of [`calls`]. Any other call kills the front.
pub fn seal() -> std::io::Result<()> {
    Filter::allow(&calls())
        .map_err(std::io::Error::other)?
        .enter_all_threads()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn receive_mode_omits_upstream_connect_ports() {
        assert_eq!(
            rules_for(false).connect,
            vec![crate::config::TRUSTEE.port(), crate::config::WRITER.port()]
        );
        assert!(rules_for(true).connect.is_empty());
    }
}
