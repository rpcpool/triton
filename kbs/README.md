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

## Release policy

Trustee releases a resource to a guest on a listed chip whose reported TCB and launch TCB both meet the floor of its generation. `kbs/trustee/launch-tcb-claims.patch` adds the launch TCB to Trustee's SNP claims.

## Writer

The writer stores customer resources in Trustee through its loopback admin API. Trustee's store is the only store. The writer keeps pending guest grants in memory. It cannot read stored values.

- `PUT /triton/v1/resource/<owner>/<type>/<tag>` stores the body under that name. `DELETE` on the same path removes it. `GET /triton/v1/resource/<owner>` lists the owner's names: `{"resources":[{"type":"secret","tag":"db"}]}`, sorted by type and tag.
- Except for a guest secret PUT, every request carries a scheduler ticket for the owner in the path. A ticket of another owner gets 403. `kbs/trustee/ticket-keys.json` holds the public ticket keys of the build: the machine API's ticket signing key.
- `<owner>` is the lowercase account UUID. `<type>` and `<tag>` each match `[a-z0-9][a-z0-9._-]{0,62}`. Any other path gets 404. The KBS gives no meaning to a type, and it puts no rule on a value.
- One bound applies to the request body: 256 KiB, in the front and in the writer. A larger body gets 413. Trustee refuses a request over 1 MiB.
- A put stores the value under a free name and replaces the value of a stored name. Both get 204, for the same bytes too. A reader gets the old value or the new one whole, never a mix.
- Trustee writes a value to a temporary file, syncs it, renames it into place and syncs the directory before it answers. The init makes and syncs the `repository` directory at boot. A 204 acknowledges that durable write.
- Two concurrent puts to one name can both get 204. The last rename into place sets the stored value.
- A put gets 502 when Trustee fails or takes over 10 seconds. Its outcome is unknown, and the client can retry.
- An earlier put that got 502 can still finish and replace the value under the same name after a later put gets 204.
- A stop of the VM between Trustee's write and the 204 leaves the value stored.
- A delete gets 204 for a stored name and for a missing one. After a 502 the list shows whether the name is still stored.
- At most 64 puts and deletes run at a time. A put or a delete keeps its place until Trustee answers, also when its client goes away. One more gets 503 and changes nothing.
- The writer reads Trustee's list as a stream and keeps a page of valid names for the owner. Each page is at most 1 MiB.
- If another page exists, the response includes `next` with the last name in the page, such as `"secret/db"`. Pass it as `?after=secret/db` on the same list path. The next page starts strictly after that type and tag. The final page omits `next`.
- Each page reads the current store. Names added at or before the cursor and names deleted before their page are skipped. The Triton CLI follows the cursors and also accepts single-page responses from earlier releases.
- The operator stores one name for each owner: the registry credential `triton-op/<owner>/registry-auth`, with `PUT` and `DELETE /triton/v1/resource/triton-op/<owner>/registry-auth`. Any other name under `triton-op` gets 404, and no list shows the name.
- A ticket has one role in its `scope` claim. `kbs:write` is the customer role: it changes and lists `<owner>/...`. `kbs:op:registry-auth` is the operator role: it changes `triton-op/<owner>/registry-auth` for the owner in `sub`. A ticket with both values or with neither gets 401. Other scope values are ignored.
- A ticket in the other role's namespace gets 403. The machine API issues the operator role to its own scheduler alone.
- A guest reads `kbs:///triton-op/<owner>/registry-auth` under the checks of its owner's resources: the platform checks and the owner in its init-data.
- Each request logs one line with the operation, the owner, the type, the tag, the size in bytes, the ticket ID and the status. An operator change logs `op-put` or `op-delete`, with `triton-op` as the type. It never logs a value.

### Attested guest writes

A guest requests `kbs:///triton-guest/<owner>/<name>` through CDH. Trustee checks the platform and the measured owner as it does for reads. Every attested guest can create or replace any valid secret name in its own account. An account ticket alone cannot fetch a value or a write key. The launcher and scheduler must enforce account ownership when they set init-data. This grant applies to the whole guest.

Trustee asks the writer for a fresh key on a separate loopback listener. Landlock permits only Trustee to connect there. The public proxy cannot reach it. Trustee encrypts the key to the guest. The writer holds up to 1024 pending grants. Each key expires after 60 seconds and authorizes one PUT to the exact account and secret name on that KBS instance.

The guest sends `Authorization: Triton-Guest <id>.<mac>` over the verified KBS connection. The ID is the first 16 characters of the 64-character lowercase hexadecimal key. The MAC is the lowercase hexadecimal HMAC-SHA256 of the raw request body with all 64 ASCII characters as the key. The writer consumes the grant before it stores the value. A retry needs a fresh grant.

## Handoff

The host picks the boot mode with the fw_cfg file `opt/one.triton/boot-mode`.

- `receive`: the VM opens no data disk and holds no series. Its leaf carries no evidence and names `kbs-receive-mode.ontriton.io`. Port 443 stays closed. The front serves only the offer and accept routes, on the handoff listener. The key holder checks one grant, returns the transfer seal in the accept answer and powers off. With a series label from the host it refuses the genesis record of another series.
- `genesis-prerelease`: genesis may run under a pre-release tag. Without it, genesis needs a stable tag.
- No file: the VM serves the identity of its data disk.

The driver `triton kbs handoff` relays four messages: the sender's nonce, the receiver's offer, the sender's grant and the receiver's acceptance. The receiver then boots on a copy of the identity's data disk with `opt/one.triton/adopt-seal`: `TKBSADPT`, the seal length as u32 LE, the seal, and the chain JSON with the new record. The boot adopts the seal when it opens on this chip and build and holds a later generation than every slot. It checks the chain from genesis, stores it as `chain.json` and serves it at `/.well-known/triton-kbs/chain`. Its leaf names the series of the genesis record on that disk.

The four handoff routes are on a listener of their own, port 444 in the VM. The public listener answers them with 404, and `triton kbs verify` needs none of them: it reads the genesis record, the chain and the evidence on port 443. `triton-kbs-launch` forwards port 444 to `127.0.0.1` on the host, and no option changes that address. In a container this is the loopback of the container. An operator reaches it through a tunnel to the host. Do not publish it: the image is public, so any genuine SEV-SNP machine that reaches the sender's handoff routes can ask for a grant.

The certificates of this listener are those of the public one. The driver takes no trust from them: an attestation report binds every offer, grant and acceptance.

The host supplies the sender address and the genesis id. The receiver trusts neither: it checks the sender's report, TCB floor and build, and it checks that the received TMK derives the keys of the genesis record.

### Who may hold an identity

Every host runs the VM with the same vCPU model, `vcpu_type` in `kbs/image/launch.json`. A release therefore has one MEASUREMENT on every CPU generation.

- **Same release:** the sender grants to a VM with its own MEASUREMENT, policy and handoff authority. No human signature is needed.
- **Another release:** the sender needs a successor entry with the offline approval signature. The entry names the identity, the release, its MEASUREMENT and its policy. The receiver takes a sender of another release only from its predecessor list.
- **Always:** the peer's report chains to AMD, binds the message and comes from VMPL 0. Its reported and committed TCB meet the firmware minimum of its real CPU.

`triton kbs entry approve` checks that the release workflow signed the files of the release before it writes the bytes to sign. `triton kbs entry verify` checks that signature and the approval. A client checks both again when it walks the handoff chain. The KBS VM checks the approval.

### Move a series to another host

A move to another release needs an approved successor entry. `triton kbs entry` writes it. A move of the same release needs none: leave out `--entry` and `--approval`.

1. Start a receiver on the new host: `triton-kbs-launch run --image <image> --receive`. It takes no data disk.
2. Open a tunnel to port 444 on the loopback of each host.
3. Check the move: `triton kbs handoff --series <label> --sender <tunnel> --receiver <tunnel> --entry <entry> --approval <signature> --out <folder>`. The command verifies the sender and the receiver, prints the plan and changes nothing.
4. Run the same command with `--grant`. The sender counts the grant for good and gives no other for 120 seconds. A refused grant changes nothing. On success the folder holds `adopt.bin`, and the receiver powers off.
5. Stop the sender. Copy its whole data disk to the new host. The sealed key state moves in `adopt.bin`; the secret store moves with the disk.
6. Start the new VM on the copy: `triton-kbs-launch run --image <image> --disk <copy> --adopt adopt.bin`. The launcher and the key holder both refuse a blank disk.
7. Point the host name of the series at the new VM. `triton kbs verify --series <label>` shows the next generation.
8. Keep the old disk off. It still opens on the old chip at the generation before. Raise `min_generation` of the series in the trust document, so that clients refuse that generation.

Run the command again after a failure. It continues with the grant in the folder while the same receiver runs, also when the sender is stopped. A receiver that stopped before it accepted loses that grant: move the folder away and start again with a new receiver.

The later boots need no `--adopt`. The launcher may keep passing it: the boot ignores a seal that is no newer than the disk.

### Test the move

An ignored test of the CLI boots a sender and a receiver under QEMU without SEV-SNP and moves the identity with the driver. It needs one folder with the `kbs-image` files and the test initrd, and the test launcher:

```sh
image=$(nix build --no-link --print-out-paths .#kbs-image)
test_initrd=$(nix build --no-link --print-out-paths .#kbs-test-initrd)
mkdir -p target/kbs-image && cp "$image"/* target/kbs-image/ && cp "$test_initrd/initrd.cpio" target/kbs-image/test-initrd.cpio
cargo build -p triton-kbs-launch --features triton-kbs-launch/insecure-tcg
TRITON_KBS_TEST_IMAGE=$PWD/target/kbs-image TRITON_KBS_TEST_LAUNCH=$PWD/target/debug/triton-kbs-launch-test \
  cargo test -p triton --bin triton -- --ignored handoff::live
```

### Lists in the build

- `kbs/handoff/predecessors.json` lists the releases that may send an identity to this build, with every MEASUREMENT that each one published. A receiver takes a sender of another release only when the list holds its MEASUREMENT.
- `triton kbs predecessors write --from kbs-v0.2.3` writes the list from the signed files of the named releases. Repeat `--from` for more releases.
- The release workflow runs `triton kbs predecessors check` before it builds. The list must equal the signed files of its releases, and it must name the newest stable release below the tag.
- `measurements.json` repeats the list, so the signed release files show which releases can hand over to it.

## Release tag

`kbs/RELEASE` holds the tag of the next release. The Nix build compiles it into every binary that has no test or diagnostic feature, so the MEASUREMENT binds the tag. A build outside Nix calls itself `kbs-v0.0.0-dev`.

- A release candidate and its stable release are two builds with two MEASUREMENTs. Each one needs its own tag in `kbs/RELEASE`.
- To release, merge a change that sets `kbs/RELEASE` to the tag and refreshes the predecessor list. Push a signed annotated tag of that name on the tip of main.
- The release workflow checks the tag against `kbs/RELEASE`. Pull requests and manual runs create this tag only in the runner checkout.
- Each run creates a local numeric tag at the same commit for GoReleaser. For example, `kbs-v0.2.2` yields `0.2.2`. GoReleaser validates that tag and writes it to its metadata. Its asset names are fixed. The measured binaries, image tags and release notes use the full KBS tag.
- Pull requests run GoReleaser on sample assets to check the tag, package metadata, filenames and checksums. They skip the Nix build hook.
- To rehearse the full release, dispatch the KBS release workflow with the tag from `kbs/RELEASE`. It builds twice, compares the outputs, checks the archives, pushes the images to a local registry, and tests signatures and attestations with a temporary key. It checks the release files, digests, notes and CLI flags.
- Only a tag push checks the remote tag and its signature, uses the release registry and workload identity, signs through Fulcio and Rekor, creates GitHub attestations and writes the GitHub release.
- The build stops when a release binary holds `kbs-v0.0.0-dev`. A build with a test or diagnostic feature stops when `TRITON_KBS_RELEASE` is set.
