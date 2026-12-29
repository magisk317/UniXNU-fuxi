/* SPDX-License-Identifier: MIT */
/*
 * host_gpt_flip.c - the R-A1 precondition test.
 *
 * Applies gpt_flip_apply() to the captured g0 GPT copy (slot a active) and
 * requires a BYTE-FOR-BYTE reproduction of the captured g1 copy (slot b
 * active, written by the device's own boot-control HAL), then flips again
 * (the operation is an involution) and requires a return to g0. Also checks
 * that the recomputed CRCs equal the CRCs the HAL stored in g1's header.
 *
 * Exit 0 = the mirror is byte-exact; any other exit = R-A1 must not ship.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

#include "../apps/fuxi-hyperos/gpt_flip.h"

#define SEC 4096

static uint8_t *read_file (const char *path, size_t *len)
{
  FILE *f = fopen (path, "rb");
  if (f == NULL) {
    fprintf (stderr, "cannot open %s\n", path);
    exit (2);
  }
  fseek (f, 0, SEEK_END);
  long n = ftell (f);
  fseek (f, 0, SEEK_SET);
  uint8_t *buf = malloc ((size_t)n);
  if (buf == NULL || fread (buf, 1, (size_t)n, f) != (size_t)n) {
    fprintf (stderr, "cannot read %s\n", path);
    exit (2);
  }
  fclose (f);
  *len = (size_t)n;
  return buf;
}

int main (int argc, char **argv)
{
  size_t h0len, h1len;
  if (argc != 3) {
    fprintf (stderr, "usage: %s <g0/sde-head.bin> <g1/sde-head.bin>\n", argv[0]);
    return 2;
  }
  uint8_t *g0 = read_file (argv[1], &h0len);
  uint8_t *g1 = read_file (argv[2], &h1len);
  if (h0len != h1len) {
    fprintf (stderr, "dump sizes differ: %zu vs %zu\n", h0len, h1len);
    return 2;
  }

  /* the dumps start at LBA 0: primary header at LBA 1, entries at pelba */
  const uint8_t *hdr0 = g0 + SEC;
  uint64_t pelba = (uint64_t)gpt_le32 (hdr0 + 72);
  uint32_t nument = gpt_le32 (hdr0 + 80), esz = gpt_le32 (hdr0 + 84);
  if (h0len < (pelba + 1) * SEC + (size_t)nument * esz) {
    fprintf (stderr, "dump does not contain the full entry array\n");
    return 2;
  }
  const uint8_t *ent0 = g0 + pelba * SEC;
  const uint8_t *hdr1 = g1 + SEC;
  const uint8_t *ent1 = g1 + pelba * SEC;

  /* CRC theory must hold on the untouched g0 copy first: if the standard
   * CRC32 does not reproduce g0's stored CRCs, the whole mirror premise is
   * wrong and nothing here may ship. */
  int rc0 = gpt_crc_check (hdr0, 92, ent0, nument * esz);
  printf ("g0 crc check: %d\n", rc0);
  if (rc0 != 0) {
    fprintf (stderr, "FAIL: standard GPT CRC32 does not reproduce the g0 copy\n");
    return 1;
  }

  /* g0 is consistent, g1 is HAL-written: check g1's CRCs are the standard
   * ones too (they are what the firmware expects on readback). */
  int rc1 = gpt_crc_check (hdr1, 92, ent1, nument * esz);
  printf ("g1 crc check: %d\n", rc1);
  if (rc1 != 0) {
    fprintf (stderr, "FAIL: g1 (HAL-written) CRCs are not standard GPT CRC32\n");
    return 1;
  }

  /* apply: work on copies so the dumps stay pristine */
  uint8_t *hdr = malloc (92);
  uint8_t *ent = malloc ((size_t)nument * esz);
  uint8_t *ent_bak = malloc ((size_t)nument * esz);
  memcpy (hdr, hdr0, 92);
  memcpy (ent, ent0, (size_t)nument * esz);

  struct gpt_flip_report rep;
  static uint32_t pair_a[GPT_MAX_PAIRS], pair_b[GPT_MAX_PAIRS];
  int rc = gpt_flip_apply (hdr, 92, ent, nument * esz, pair_a, pair_b, &rep);
  printf ("flip #1 rc=%d pairs=%u guid_swaps=%u entry_crc=%08x header_crc=%08x a_to_b=%d\n",
          rc, rep.pairs, rep.guid_swaps, rep.entry_crc, rep.header_crc, rep.slot_a_to_b);
  if (rc != GPT_OK) {
    fprintf (stderr, "FAIL: gpt_flip_apply refused g0 (rc=%d)\n", rc);
    return 1;
  }

  if (memcmp (ent, ent1, (size_t)nument * esz) != 0) {
    size_t first = (size_t)nument * esz;
    for (size_t i = 0; i < (size_t)nument * esz; ++i) {
      if (ent[i] != ent1[i]) {
        first = i;
        break;
      }
    }
    fprintf (stderr, "FAIL: flipped entries differ from g1; first diff at entry byte 0x%zx (entry %zu offset 0x%02zx): got %02x want %02x\n",
             first, first / esz, first % esz, ent[first], ent1[first]);
    return 1;
  }
  printf ("entries byte-for-byte == g1\n");

  /* the header must match g1 except fields that legitimately differ per copy
   * position - primary vs primary: everything. Compare the CRC fields and
   * attrs-carrying nothing else changes: compare the full 92 bytes. */
  if (memcmp (hdr, hdr1, 92) != 0) {
    for (int i = 0; i < 92; ++i) {
      if (hdr[i] != hdr1[i]) {
        fprintf (stderr, "FAIL: header byte 0x%02x got %02x want %02x\n", i, hdr[i], hdr1[i]);
      }
    }
    return 1;
  }
  printf ("header byte-for-byte == g1 (incl. recomputed CRCs)\n");

  /* involution: flipping the result must return exactly g0 */
  memcpy (ent_bak, ent, (size_t)nument * esz);
  struct gpt_flip_report rep2;
  rc = gpt_flip_apply (hdr, 92, ent, nument * esz, pair_a, pair_b, &rep2);
  if (rc != GPT_OK) {
    fprintf (stderr, "FAIL: second flip refused (rc=%d) - flipped state not recognized\n", rc);
    return 1;
  }
  if (memcmp (ent, ent0, (size_t)nument * esz) != 0 || memcmp (hdr, hdr0, 92) != 0) {
    fprintf (stderr, "FAIL: double flip did not restore g0\n");
    return 1;
  }
  printf ("double flip restores g0 exactly (involution)\n");
  printf ("GPT-FLIP-HOST-TEST PASS: mirror is byte-exact against the HAL's own bytes\n");
  return 0;
}
