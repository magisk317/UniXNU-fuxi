# Boot-menu EFI applications

Two small standalone PE32+ EFI applications staged into the payload volume by
`payload.py` (`[payload.extra_files]`) and offered as tagged menu entries
(`[payload.extra_entries]`, badges rendered by the loader `tag` support).

## fuxi-hyperos — boot-slot toggle to the other Android (R-A1)

The ABL picks the A/B slot from the GPT before the loader runs, so steering the
*next* boot means flipping the boot-control pair in the primary GPT, exactly the
same byte operation the AOSP boot-control HAL performs:

1. Enumerate the partition entries through EFI DiskIo (backup-first discipline:
   the full entry array and header are read into memory before any write).
2. Pair entries whose names share a `_<letter>` slot suffix; for every pair
   whose priorities are exactly `{0xf, 0xb}` (attributes byte 0x36), swap the
   priority nibbles and swap the two 16-byte `PartitionUniqueGUID`s — except the
   `init_boot` pair, which the HAL leaves alone. Vendor `{4, 0}` pairs are
   skipped.
3. Refuse (return, menu redraws, nothing written) unless the observed state is
   exactly one active + one successful pair set.
4. Recompute `EntriesCRC32` and `HeaderCRC32`, write the primary GPT, read it
   back and byte-verify; on any mismatch restore the RAM stash and return
   without rebooting. The swap is an involution: running the entry again flips
   back. A cold reboot only happens after the full verification, and lands in
   ABL — the loader is bypassed for that boot.

The flip rule is host-proven against real device captures: see
`tests/gpt-flip/` (byte-exact g0→g1 reproduction and involution).

## fuxi-boot-fastboot — reboot to fastboot (R-B)

Port of the proven in-kernel `BootResetCore` route: write the Qualcomm
restart-mode record through SDAM (PPID 0x071, cell 0x48, mask 0xfe, shift 1,
value 2 = `EmemBootModeBootloader`) over raw SPMI MMIO, then `ResetSystem`
cold. No flash writes of any kind. MMIO/SPMI bases and cell geometry proven by
FuxiKeyInputDxe lineage; fastboot entry then answers on USB as usual.

## Building (macOS build host)

`build-efi-apps.sh` compiles each app to COFF with brew clang
(`--target=aarch64-pc-windows-msvc`, `-D__GNUC__=13 -DMDE_CPU_AARCH64`,
Mu-vendored MdePkg headers from `uefi-fuxi`) and links PE32+ with brew lld
(`/ENTRY:EfiMain /SUBSYSTEM:EFI_APPLICATION`). Verify identity after building:
`llvm-readobj --headers` must show machine `0xAA64`, PE32+ `0x20B`, subsystem
`EFI_APPLICATION 0xA`. The outputs are committed next to their sources; rebuild
only in an owner build window, then re-run the host fixture test if `gpt_flip.h`
changed.
