//! The console lines of a release boot that the SNP hardware check reads. The check and its tests
//! take them from here.

use triton_attest::{Product, Tcb};

use crate::boot::Origin;
use crate::config::GuestNet;
use crate::endorse::Source;
use crate::seal::Contents;

/// Genesis starts on a blank data disk.
pub const GENESIS: &str = "triton-kbs-keyd: data disk header is blank: genesis";

/// The guest network is up.
pub fn network(net: &GuestNet) -> String {
    format!(
        "triton-kbs-keyd: network {} {}/{} via {}",
        net.interface, net.address, net.prefix, net.gateway
    )
}

/// The VCEK chains to a pinned root and signs the reports of this VM.
pub fn vcek(source: Source, product: Product, hw_id: &[u8], tcb: &Tcb) -> String {
    format!(
        "triton-kbs-keyd: VCEK from {source}: {product} chip {} tcb {tcb}",
        hex::encode(hw_id)
    )
}

/// The data disk is open: what it is, and where its content comes from.
pub fn opened(release: &str, contents: &Contents, origin: Origin) -> String {
    format!("triton-kbs-keyd: {release} {contents:?}: {origin:?}")
}

/// The hash of the genesis doc that this boot serves.
pub fn genesis(hash: &[u8]) -> String {
    format!("triton-kbs-keyd: genesis {}", hex::encode(hash))
}
