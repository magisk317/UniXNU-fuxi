# Policy headers - ios-27.3.1-24C101-v57ap: RESOLVED

Re-anchored 2026-12-27 to our own signing key (decision record 2026-12-27).
This note replaces the former POLICY-TODO.md blocker inventory, preserved in
git history at f6513a83.

## What is committed here
Per root window (OS/, SystemOS/):
- manifest.header.bin  544 B  VROOT01 v1, generation 1, RSA3072-PKCS1v1.5-SHA256
- trusted-key.bin      395 B  sha256
  81ce17152355e2b5c6c2a053edbca0033f5674e0d0e0eb6d75a42ec18a2ec5f7
  (identical in both windows; single shared anchor, script self-asserted)
- verification.json    byte-exact against profile.toml pins:
  OS        10,716,446,720 B   2,616,320 blocks  sha256 84e69ddf25093af4f3fe367ee7d9cfb15170446c04f7617bf3b0d78b0dec06f9  uuid 1DD6F320-34A7-4B1A-B69D-BF660102D5DA
  SystemOS   6,499,074,048 B   1,586,688 blocks  sha256 bc07afdbdc74fa386f5dc121c0898c30103f1e3219e7ae14a73b1ccde673eb80  uuid 6F91529E-A601-4E4F-844D-66F0D84D650F

The C host verifier PASSed on every block of both windows at signing time, and a
`prepare-fuxi-root-policies.py --build-tables` re-run verified the committed headers
against the cached decrypted DMGs (OS.vroot 83,722,240 B; SystemOS.vroot 50,774,016 B).

## Key lineage decision
The 24A446 in-tree headers remain anchored on
03241b47256d147a84cc081028a3b613361460f70c88d49f68fa4b44a1924cbf (upstream Mrioosts
lineage; the private half is unrecoverable - retired 2026-12-27).
From this profile on, roots re-anchor to our own key: owner.pem dated 2026-11-06,
anchor 81ce17152355e2b5c6c2a053edbca0033f5674e0d0e0eb6d75a42ec18a2ec5f7, whose public
half embeds only into our own kernel.macho (self-contained trust chain; no external
verifier). The private key is archived in the maintainer credential vault.
NEVER commit the PEM to any repo. Boot for 24C101 images pins the new anchor;
whether 24A446 boot stays on the old anchor is a separate maintainer decision.

## Reproduction
From a board checkout of this profile, with our owner.pem pre-placed (0600) at
<UNIXNU_OUT>/fuxi/ios-27.3.1-24C101-v57ap/fuxi/tree/build/verified-root-host/keys/owner.pem
(kits/VerifiedRoot tests/check.py reuses an existing owner.pem and derives
owner-public.pem from it - if the sha of the placed key is not fd8ff43c... or the file
is ever regenerated, stop and investigate):

    python3 scripts/prepare-fuxi-root-policies.py --os ios-27.3.1-24C101-v57ap \
        --keep-dmg --raw-dir <scratch>

then copy <UNIXNU_OUT>/fuxi/ios-27.3.1-24C101-v57ap/fuxi/fuxi-root/policies/
ios-27.3.1-24C101-v57ap/{OS,SystemOS}/{manifest.header.bin,trusted-key.bin,
verification.json} to this directory.
