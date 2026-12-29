/* SPDX-License-Identifier: MIT */
/*
 * gpt_flip.h - pure byte-level mirror of the Qualcomm boot-control HAL's
 * `set_active_boot_slot` write on fuxi's /dev/block/sde (276 GiB UFS LUN).
 *
 * The operation is derived from the captured device dumps g0 (slot a active)
 * and g1 (slot b active) taken around a bootctl set-active-boot-slot flip
 * (seat AJ Q1 phase, Q1-VERDICT.md): for every `<name>_a`/`<name>_b` pair the
 * HAL swaps the priority nibble stored in attrs byte 0x36 (15 = 0xf active,
 * 11 = 0xb inactive; the upper nibble 0x3 is untouched) and swaps the two
 * PartitionUniqueGUIDs - except for init_boot, whose pair flips the nibble
 * only. Both GPT copies receive identical entry bytes; the PartitionEntryCRC32
 * and each header's HeaderCRC32 are recomputed. No other byte moves.
 *
 * Pure code: operates on caller-owned buffers, no I/O, no allocation, so a
 * host test (tests/host_gpt_flip.c) can apply it to g0 and byte-compare g1.
 */
#ifndef GPT_FLIP_H_
#define GPT_FLIP_H_

#include <stdint.h>

enum {
  GPT_OK = 0,
  GPT_BAD_SIGNATURE = 1,      /* not "EFI PART"                                   */
  GPT_BAD_GEOMETRY = 2,       /* entry size / count / header size out of range    */
  GPT_NO_BOOT_PAIR = 3,       /* boot_a or boot_b absent                          */
  GPT_STATE_MISMATCH = 4,     /* pair priorities are not the clean {f,b} pattern  */
  GPT_TOO_FEW_PAIRS = 5,      /* sanity floor not reached                         */
  GPT_SIZE_MISMATCH = 6,      /* buffer smaller than header implies               */
  GPT_NAME_UNSAFE = 7         /* a pair name would be ambiguous (defensive)       */
};

/* Names whose pair gets the nibble swap but NOT the GUID swap. */
#define GPT_FLIP_NO_GUID_SWAP_COUNT 1
static const char *const gpt_flip_no_guid_swap[] = { "init_boot" };

/* Deliberate cap: bounds gpt_flip_apply's stack frame (EFI app stacks are
 * small) and fuxi's real table manages 27 pairs. */
#define GPT_MAX_PAIRS 128

struct gpt_flip_report {
  uint32_t pairs;             /* pairs touched (attrs swapped)                    */
  uint32_t guid_swaps;        /* pairs whose GUIDs were swapped                   */
  uint32_t entry_crc;         /* recomputed PartitionEntryCRC32                   */
  uint32_t header_crc;        /* recomputed HeaderCRC32 of the given header       */
  int      slot_a_to_b;       /* 1 when the operation moved active a -> b         */
};

/* Standard GPT CRC32 (reflected, poly 0xEDB88320, init 0xFFFFFFFF, final xor). */
static inline uint32_t gpt_crc32 (const uint8_t *data, uint32_t len)
{
  uint32_t crc = 0xFFFFFFFFu;
  for (uint32_t i = 0; i < len; ++i) {
    crc ^= data[i];
    for (int k = 0; k < 8; ++k) {
      crc = (crc >> 1) ^ (0xEDB88320u & (~(crc & 1u) + 1u));
    }
  }
  return crc ^ 0xFFFFFFFFu;
}

static inline uint32_t gpt_le32 (const uint8_t *p) {
  return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static inline void gpt_put_le32 (uint8_t *p, uint32_t v) {
  p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8); p[2] = (uint8_t)(v >> 16); p[3] = (uint8_t)(v >> 24);
}

static inline uint64_t gpt_le64 (const uint8_t *p) {
  return (uint64_t)gpt_le32 (p) | ((uint64_t)gpt_le32 (p + 4) << 32);
}

/* Compare a UTF-16LE entry name (bytes 56..127) with an ASCII name, and
 * report whether it ends with "_a" or "_b" (suffix_len 2). Returns 1/0. */
static inline int gpt_name_eq_ascii (const uint8_t *entry, const char *ascii, int *stem_len_out)
{
  const uint8_t *name = entry + 56;
  int n = 0;
  while (ascii[n] != '\0') {
    if (name[2 * n] != (uint8_t)ascii[n] || name[2 * n + 1] != 0) {
      return 0;
    }
    ++n;
  }
  if (name[2 * n] != 0 || name[2 * n + 1] != 0) {
    return 0;   /* entry name is longer: not this name */
  }
  if (stem_len_out != 0) {
    *stem_len_out = n;
  }
  return 1;
}

/* Is the entry's PartitionUniqueGUID non-zero (entry in use)? */
static inline int gpt_entry_used (const uint8_t *entry)
{
  for (int i = 0; i < 16; ++i) {
    if (entry[i] != 0) {
      return 1;
    }
  }
  return 0;
}

/*
 * Apply the slot-priority flip to one GPT copy in place.
 *   header    : 92-byte GPT header (the stored sector's first 92 bytes)
 *   header_sz : bytes available at header (must be >= HeaderSize)
 *   entries   : PartitionEntryCount * PartitionEntrySize bytes
 *   entries_sz: bytes available at entries
 *   pair_a/pair_b: caller-owned scratch, GPT_MAX_PAIRS uint32_t each
 *                  (keeps this pure code free of big stack frames so EFI
 *                  apps - with their small stacks and MSVC stack probing -
 *                  can run it; the host test passes static arrays)
 * Refuses (non-zero, no mutation) unless the current state is exactly the
 * clean HAL pattern. On success recomputes the entry CRC in the header and
 * the header CRC, fills report, returns GPT_OK.
 */
static inline int gpt_flip_apply (uint8_t *header, uint32_t header_sz, uint8_t *entries, uint32_t entries_sz,
                                  uint32_t *pair_a, uint32_t *pair_b, struct gpt_flip_report *report)
{
  uint32_t nument, esz, hsz;

  if (header_sz < 92 || header[0] != 'E' || header[1] != 'F' || header[2] != 'I' || header[3] != ' ') {
    return GPT_BAD_SIGNATURE;
  }
  hsz = gpt_le32 (header + 12);
  esz = gpt_le32 (header + 84);
  nument = gpt_le32 (header + 80);
  if (esz != 128 || nument == 0 || nument > 512 || hsz != 92 || header_sz < 92) {
    return GPT_BAD_GEOMETRY;
  }
  if (nument > GPT_MAX_PAIRS * 2) {
    /* cannot even index the pair table safely */
    return GPT_BAD_GEOMETRY;
  }
  if (entries_sz < nument * esz) {
    return GPT_SIZE_MISMATCH;
  }

  /* Locate every `<stem>_a` entry and its `_b` mate. */
  uint32_t npairs = 0;
  int boot_found = 0;
  for (uint32_t i = 0; i < nument; ++i) {
    const uint8_t *e = entries + i * esz;
    const uint8_t *name = e + 56;
    /* names end with "_a": look for U+005F U+0061 before the terminator */
    int len = 0;
    while (len < 36 && (name[2 * len] != 0 || name[2 * len + 1] != 0)) {
      ++len;
    }
    if (len < 3 || name[2 * (len - 2)] != '_' || name[2 * (len - 2) + 1] != 0 || name[2 * (len - 1)] != 'a' || name[2 * (len - 1) + 1] != 0) {
      continue;
    }
    if (!gpt_entry_used (e)) {
      continue;
    }
    /* build the ASCII stem (name minus "_a") and find the same entry ending "_b" */
    char stem[64];
    if (2 * (len - 2) + 1 > (int)sizeof (stem)) {
      return GPT_NAME_UNSAFE;
    }
    for (int c = 0; c < len - 2; ++c) {
      if (name[2 * c + 1] != 0 || name[2 * c] < 0x20 || name[2 * c] > 0x7e) {
        return GPT_NAME_UNSAFE;   /* non-ASCII partition name: refuse          */
      }
      stem[c] = (char)name[2 * c];
    }
    stem[len - 2] = '\0';
    uint32_t mate = nument;
    for (uint32_t j = 0; j < nument; ++j) {
      if (j == i || !gpt_entry_used (entries + j * esz)) {
        continue;
      }
      /* the mate's name is stem (positions 0..len-3) + '_' + 'b' */
      const uint8_t *nm = entries + j * esz + 56;
      int l2 = 0;
      while (l2 < 36 && (nm[2 * l2] != 0 || nm[2 * l2 + 1] != 0)) {
        ++l2;
      }
      if (l2 != len) {
        continue;
      }
      int same = 1;
      for (int c = 0; c < len - 2; ++c) {
        if (nm[2 * c] != (uint8_t)stem[c] || nm[2 * c + 1] != 0) {
          same = 0;
          break;
        }
      }
      if (same && nm[2 * (len - 2)] == '_' && nm[2 * (len - 2) + 1] == 0 && nm[2 * (len - 1)] == 'b' && nm[2 * (len - 1) + 1] == 0) {
        mate = j;
        break;
      }
    }
    if (mate == nument) {
      continue;   /* half-pair (single-instance partition ending "_a"): leave   */
    }
    /* The HAL only manages pairs whose priority nibbles form the complementary
     * {15, 11} pattern. fuxi also carries vendor pairs (bk41, rticmpdata)
     * with nibbles {4, 0} that the HAL never touches: skip them exactly as
     * the HAL's own bytes (g0 -> g1) show it skipping them. */
    uint8_t na = (uint8_t)(e[54] & 0x0f);
    uint8_t nb = (uint8_t)(entries[mate * esz + 54] & 0x0f);
    if (!((na == 0x0f && nb == 0x0b) || (na == 0x0b && nb == 0x0f))) {
      continue;
    }
    if (npairs >= GPT_MAX_PAIRS) {
      return GPT_NAME_UNSAFE;
    }
    pair_a[npairs] = i;
    pair_b[npairs] = mate;
    ++npairs;
    if (gpt_name_eq_ascii (e, "boot_a", 0)) {
      boot_found = 1;
    }
  }

  if (!boot_found) {
    return GPT_NO_BOOT_PAIR;
  }
  if (npairs < 20) {
    return GPT_TOO_FEW_PAIRS;
  }

  /* All managed pairs must agree on which slot carries the marker: mixed
   * marker state is a torn or foreign-managed table the HAL never produces. */
  uint8_t a_nibble = (uint8_t)(entries[pair_a[0] * esz + 54] & 0x0f);
  for (uint32_t p = 1; p < npairs; ++p) {
    if ((entries[pair_a[p] * esz + 54] & 0x0f) != a_nibble) {
      return GPT_STATE_MISMATCH;
    }
  }

  /* Perform the swap. Byte 54 keeps its upper nibble; only the low nibble
   * exchanges. GUID swap covers every pair except the documented skips. */
  uint32_t guid_swaps = 0;
  for (uint32_t p = 0; p < npairs; ++p) {
    uint8_t *ea = entries + pair_a[p] * esz;
    uint8_t *eb = entries + pair_b[p] * esz;
    uint8_t na = (uint8_t)(ea[54] & 0x0f);
    uint8_t nb = (uint8_t)(eb[54] & 0x0f);
    ea[54] = (uint8_t)((ea[54] & 0xf0) | nb);
    eb[54] = (uint8_t)((eb[54] & 0xf0) | na);

    /* stem = boot_a name minus "_a": rebuild ASCII to test the skip list */
    const uint8_t *nm = ea + 56;
    int len = 0;
    while (len < 36 && (nm[2 * len] != 0 || nm[2 * len + 1] != 0)) {
      ++len;
    }
    char stem[64];
    for (int c = 0; c < len - 2; ++c) {
      stem[c] = (char)nm[2 * c];
    }
    stem[len - 2] = '\0';
    int skip = 0;
    for (uint32_t s = 0; s < GPT_FLIP_NO_GUID_SWAP_COUNT; ++s) {
      const char *ref = gpt_flip_no_guid_swap[s];
      int c = 0;
      for (; ref[c] != '\0'; ++c) {
        if (stem[c] != ref[c]) {
          break;
        }
      }
      if (ref[c] == '\0' && stem[c] == '\0') {
        skip = 1;
      }
    }
    if (!skip) {
      for (int b = 0; b < 16; ++b) {
        uint8_t t = ea[b];
        ea[b] = eb[b];
        eb[b] = t;
      }
      ++guid_swaps;
    }
  }

  /* Recompute CRCs. */
  uint32_t ecrc = gpt_crc32 (entries, nument * esz);
  gpt_put_le32 (header + 88, ecrc);
  header[16] = header[17] = header[18] = header[19] = 0;
  uint32_t hcrc = gpt_crc32 (header, hsz);
  gpt_put_le32 (header + 16, hcrc);

  if (report != 0) {
    report->pairs = npairs;
    report->guid_swaps = guid_swaps;
    report->entry_crc = ecrc;
    report->header_crc = hcrc;
    report->slot_a_to_b = (a_nibble == 0x0b);   /* _a side held the marker -> moving to b */
  }
  return GPT_OK;
}

/* Cross-check one GPT copy's stored CRCs against its bytes. 0 = consistent. */
static inline int gpt_crc_check (const uint8_t *header, uint32_t header_sz, const uint8_t *entries, uint32_t entries_sz)
{
  if (header_sz < 92 || header[0] != 'E') {
    return GPT_BAD_SIGNATURE;
  }
  uint32_t esz = gpt_le32 (header + 84), nument = gpt_le32 (header + 80), hsz = gpt_le32 (header + 12);
  if (esz != 128 || nument == 0 || nument > 512 || hsz != 92 || header_sz < 92 || entries_sz < nument * esz) {
    return GPT_BAD_GEOMETRY;
  }
  if (gpt_le32 (header + 88) != gpt_crc32 (entries, nument * esz)) {
    return 2;   /* entry CRC mismatch */
  }
  uint8_t tmp[92];
  for (uint32_t i = 0; i < 92; ++i) {
    tmp[i] = header[i];
  }
  tmp[16] = tmp[17] = tmp[18] = tmp[19] = 0;
  if (gpt_le32 (header + 16) != gpt_crc32 (tmp, 92)) {
    return 3;   /* header CRC mismatch */
  }
  return 0;
}

#endif /* GPT_FLIP_H_ */
