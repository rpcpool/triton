# KBS

The KBS VM holds one identity: the TMK that genesis made, sealed to the chip and the build in two header slots of its data disk.

## Seal floor

Each build keeps a floor file on the encrypted data area: `seal-floor-<measurement prefix>.json`, with the highest handoff generation and grant count that it sealed on this disk. The key holder writes the floor after the header slot is durable and before it sends any ciphertext.

- A boot whose newest openable slot is below the floor stops with `rollback refused`. The disk stays as it is.
- A torn slot write before the floor moved boots from the older slot, because that slot meets the floor.
- To recover a refused disk, hand the identity back to it from an instance that holds the identity.
- The floor protects against the loss of one header slot. A host that rolls back the whole disk is out of scope.

## Handoff

The host picks the boot mode with the fw_cfg file `opt/one.triton/boot-mode`.

- `receive`: the VM opens no data disk. The front serves only the offer and accept routes. The key holder checks one grant, returns the transfer seal in the accept answer and powers off.
- `genesis-prerelease`: genesis may run under a pre-release tag. Without it, genesis needs a stable tag.
- No file: the VM serves the identity of its data disk.

The driver relays four messages: the sender's nonce, the receiver's offer, the sender's grant and the receiver's acceptance. It then boots the receiver on a copy of the identity's data disk with `opt/one.triton/adopt-seal`: `TKBSADPT`, the seal length as u32 LE, the seal, and the chain JSON with the new record. The boot adopts the seal when it opens on this chip and build and holds a later generation than every slot. It checks the chain from genesis, stores it as `chain.json` and serves it at `/.well-known/triton-kbs/chain`.

The host supplies the sender address and the genesis id. The receiver trusts neither: it checks the sender's report, chip, TCB floor and build, and it checks that the received TMK derives the keys of the genesis record.
