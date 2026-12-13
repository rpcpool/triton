# KBS

The KBS VM holds one series: the TMK that genesis made, sealed to the chip and the build in two header slots of its data disk.

## Series

A series is one TMK and everything descended from it. It starts at a genesis record and stays separate from every other series. One release serves any number of series.

- The host names the series once, at the genesis boot, with the fw_cfg item `opt/one.triton/series`. `triton-kbs-launch --series a` passes it.
- The label is a lowercase letter, then at most seven lowercase letters or digits.
- Genesis writes the label into the genesis record, so the genesis hash covers it. A blank disk with no label powers off.
- On every later boot the label comes from the genesis record. A host label that differs powers the VM off.
- The RA-TLS leaf names `kbs-<series>.ontriton.io` alone. The writer accepts a ticket whose `aud` is that name.
- The label is a name only. Clients pin the genesis hash.

A generation is one VM that holds the key of the series. Each handoff raises it by one.

## Seal floor

Each build keeps a floor file on the encrypted data area: `seal-floor-<measurement prefix>.json`, with the highest handoff generation and grant count that it sealed on this disk. The key holder writes the floor after the header slot is durable and before it sends any ciphertext.

- A boot whose newest openable slot is below the floor stops with `rollback refused`. The disk stays as it is.
- A torn slot write before the floor moved boots from the older slot, because that slot meets the floor.
- A grant count whose slot write landed and reported a failure is written to its slot again. The floor follows, and only then the sender names the count.
- To recover a refused disk, hand the identity back to it from an instance that holds the identity.
- The floor protects against the loss of one header slot. A host that rolls back the whole disk is out of scope.

## Writer index

The writer keeps one marker file for each resource name on the data disk, under `<owner>/<type>/` in its index directory. The marker of an image key holds the key's fingerprint. Every other marker is empty. The types are `image-key`, `registry` and `secret`.

- A put of a new name makes the pending marker `.<tag>`, stores the value in Trustee and then replaces the marker with the listed marker `<tag>`.
- A delete deletes the value in Trustee and then removes the marker. The marker stays as it is until Trustee confirms the delete.
- Trustee writes a value to a temporary file, syncs it and renames it over the stored one. It confirms a put or a delete after it synced the directory. A stop of the VM leaves the old value or the new one.
- Trustee's store and the index share the data disk. After Trustee confirms a put or a delete, the writer syncs that file system, which also covers a directory that Trustee just made. It changes the marker and answers 204 after the sync.
- The list returns the listed names alone. A name appears in it only after Trustee stored its value.
- A failed put of a new name leaves it pending. A put of the name stores and lists it, and a delete removes it.
- A failed delete leaves a stored name listed, because Trustee may still serve its value. A repeated delete removes it.
- A pending name counts toward the limit of 1000 resources for each owner, because Trustee may store its value.
- An `image-key` value is exactly 32 bytes. A put of any other length stores nothing. The writer answers 400. It reads no body that declares more than 32 bytes, and it stops at the first frame that passes 32 bytes of a body without a length. The front answers 413 to a body over 64 KiB of any type, before the writer sees it. The limit, the list and the release to the owner's guests are the same for every type.
- An `image-key` name is made once. Under the owner's lock the writer compares the fingerprint of the put with the one in the marker. A put of another value to a name that has a marker, pending or listed, stores nothing. The writer answers 412 and logs `reason=image_key_exists`. A put of the same value answers 204: a listed key is left as it is, and a pending key goes to Trustee again and is listed. A delete frees the name. A new key takes a new tag. Two puts of different values to one new name give one 204 and one 412.
- The key check comes before the owner limit, so 409 means only that the owner holds 1000 names. A `registry` or `secret` value is replaced by a put, as before.
- The fingerprint is the first 8 bytes of SHA-384 over `triton image key fingerprint v1` and the key, as 16 lowercase hex characters. The list returns it as `fingerprint` in the entry of an image key: `{"type":"image-key","tag":"default","fingerprint":"e191b4cb135aa45d"}`. An image key is 32 random bytes, so 64 bits of a hash of it help no search for it. The writer computes a fingerprint for an image key only. A secret or a registry value can be short or guessable, and its entry stays `{"type":"secret","tag":"db"}`.
- An image key that an earlier writer stored has an empty marker. It lists without `fingerprint`, and every put to it answers 412 until a delete. A pending marker without a fingerprint is a put that got no 204, so the next put is its first.
- At each start the writer reads Trustee's name list once. It lists each stored name and removes each marker that has no resource.

## Handoff

The host picks the boot mode with the fw_cfg file `opt/one.triton/boot-mode`.

- `receive`: the VM opens no data disk and holds no series. Its leaf carries no evidence and names `kbs-receive-mode.ontriton.io`. The front serves only the offer and accept routes. The key holder checks one grant, returns the transfer seal in the accept answer and powers off. With a series label from the host it refuses the genesis record of another series.
- `genesis-prerelease`: genesis may run under a pre-release tag. Without it, genesis needs a stable tag.
- No file: the VM serves the identity of its data disk.

The driver relays four messages: the sender's nonce, the receiver's offer, the sender's grant and the receiver's acceptance. It then boots the receiver on a copy of the identity's data disk with `opt/one.triton/adopt-seal`: `TKBSADPT`, the seal length as u32 LE, the seal, and the chain JSON with the new record. The boot adopts the seal when it opens on this chip and build and holds a later generation than every slot. It checks the chain from genesis, stores it as `chain.json` and serves it at `/.well-known/triton-kbs/chain`. Its leaf names the series of the genesis record on that disk.

The host supplies the sender address and the genesis id. The receiver trusts neither: it checks the sender's report, chip, TCB floor and build, and it checks that the received TMK derives the keys of the genesis record.

## Release tag

`kbs/RELEASE` holds the tag of the next release. The Nix build compiles it into every binary that has no test or diagnostic feature, so the MEASUREMENT binds the tag. A build outside Nix calls itself `kbs-v0.0.0-dev`.

- A release candidate and its stable release are two builds with two MEASUREMENTs. Each one needs its own tag in `kbs/RELEASE`.
- To release, merge a change that sets `kbs/RELEASE` to the tag. Then push a signed annotated tag of that name on the tip of main.
- The release workflow stops when the pushed tag differs from `kbs/RELEASE`.
- The build stops when a release binary holds `kbs-v0.0.0-dev`. A build with a test or diagnostic feature stops when `TRITON_KBS_RELEASE` is set.
