# GPT boot-slot flip fixture test

`../host_gpt_flip.c` applies the loader app's flip rule
(`../../apps/fuxi-hyperos/gpt_flip.h`) to a captured primary-GPT region and
requires a byte-for-byte reproduction of the second capture produced by the
device's own boot-control HAL, then re-applies (involution) and requires a
return to the first capture. Fixtures are 24 KiB head captures (protective MBR,
header LBA 1, entry array LBA 2-5) of `/dev/block/sde` on fuxi,
sector size 4096:

- `g0-sde-head.bin` — captured while slot a was active (entry CRC `0x5212038`).
- `g1-sde-head.bin` — captured after a HAL boot-select flip to slot b
  (entry CRC `0xcf91e24b`), i.e. the HAL's own byte-level output.

Run (from the repository root):

```
cc -o /tmp/host_gpt_flip tests/host_gpt_flip.c
/tmp/host_gpt_flip tests/gpt-flip/g0-sde-head.bin tests/gpt-flip/g1-sde-head.bin
```

Exit 0 prints the PASS lines; any other exit means the mirror premise broke and
the HyperOS menu entry must not ship. Re-run whenever `gpt_flip.h` changes.
