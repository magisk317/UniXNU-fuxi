/* SPDX-License-Identifier: MIT */
/*
 * fuxi-switch-hyperos - loader-menu entry "HyperOS" (seat AJ, route R-A1).
 *
 * Toggles the A/B slot marker in the GPT of the LUN that carries boot_a and
 * boot_b (fuxi: /dev/block/sde), byte-mirroring what the device's own
 * boot-control HAL writes on `bootctl set-active-boot-slot` (Q1 forensics:
 * Q1-VERDICT.md, host proof: tests/host_gpt_flip.c against the captured
 * g0/g1 dumps), then cold-resets. XBL/ABL reads GPT priorities long before
 * the UniXNU loader exists, so after the flip a plain reboot goes straight
 * to the other slot: with slot a active the device boots stock HyperOS and
 * the loader is bypassed; running it again comes back to the loader's slot.
 *
 * Everything around the pure flip code (gpt_flip.h) is read/verify/restore
 * discipline:
 *   - exactly one DiskIo may carry a boot_a/boot_b GPT;
 *   - both GPT copies must be CRC-consistent and their entry arrays
 *     byte-identical - the state the HAL leaves between its own flips;
 *   - the backup entry array is located by matching the backup header's own
 *     stored CRC, never by assumed geometry (fuxi parks it 4 LBAs below the
 *     backup header, not the textbook 3);
 *   - the backup copy is rewritten first and verified before the primary
 *     copy (the one ABL reads) is touched;
 *   - every write is followed by a readback comparison; any failure after
 *     the first write restores the stashed originals (best effort), prints
 *     the state, and returns WITHOUT rebooting, leaving the device exactly
 *     as it was found.
 */
#include <Uefi.h>
#include <Protocol/BlockIo.h>
#include <Protocol/DiskIo.h>

#include "gpt_flip.h"
#include "../efiprint.h"

EFI_SYSTEM_TABLE      *gSystemTable;
EFI_BOOT_SERVICES     *gBS;
EFI_RUNTIME_SERVICES  *gRT;

STATIC EFI_GUID  mDiskIoGuid  = EFI_DISK_IO_PROTOCOL_GUID;
STATIC EFI_GUID  mBlockIoGuid = EFI_BLOCK_IO_PROTOCOL_GUID;

#define BACKUP_WINDOW_LBAS  8
#define WIN                 L"  [ok] "
#define BAD                 L"  [NO] "

typedef struct {
  EFI_DISK_IO_PROTOCOL    *Disk;
  EFI_BLOCK_IO_PROTOCOL   *Bio;
  UINT32                  MediaId;
  UINT32                  BlockSize;
  EFI_LBA                 AltLba;             /* backup header LBA              */
  EFI_LBA                 EntriesLba;         /* primary entry array            */
  EFI_LBA                 BackupEntriesLba;   /* found by CRC, not arithmetic   */
  UINT32                  NumEntries;
  UINT32                  EntrySize;
  UINT32                  EntriesBytes;
  UINT8                   *PrimHdr;           /* full sector: primary header    */
  UINT8                   *BakHdr;            /* full sector: backup header     */
  UINT8                   *Ent;               /* primary entry array            */
  UINT8                   *Window;            /* LBAs AltLba-8 .. AltLba-1      */
  UINT8                   *PrimHdrOrig;       /* stashed originals              */
  UINT8                   *BakHdrOrig;
  UINT8                   *EntOrig;
} GPT_DISK;

static VOID *
Pool (
  IN  UINTN  Bytes
  )
{
  VOID  *P;

  if (gBS->AllocatePool (EfiLoaderData, Bytes, &P) != EFI_SUCCESS) {
    return NULL;
  }
  return P;
}

/* One DiskIo read of whole sectors. */
static EFI_STATUS
DiskRead (
  IN     GPT_DISK  *G,
  IN     EFI_LBA   Lba,
  IN     UINT32    Sectors,
  OUT    UINT8     *Buffer
  )
{
  if ((UINT64)Lba + Sectors > (UINT64)G->Bio->Media->LastBlock + 1) {
    return EFI_BAD_BUFFER_SIZE;
  }
  return G->Disk->ReadDisk (G->Disk, G->MediaId, (UINT64)Lba * G->BlockSize,
                            (UINTN)Sectors * G->BlockSize, Buffer);
}

static EFI_STATUS
DiskWrite (
  IN  GPT_DISK  *G,
  IN  EFI_LBA   Lba,
  IN  UINT32    Sectors,
  IN  UINT8     *Buffer
  )
{
  EFI_STATUS  Status;

  Status = G->Disk->WriteDisk (G->Disk, G->MediaId, (UINT64)Lba * G->BlockSize,
                               (UINTN)Sectors * G->BlockSize, Buffer);
  if (EFI_ERROR (Status)) {
    EfiPrint (L"    write LBA %u x%u failed %x\r\n", (unsigned)Lba, Sectors, (UINT64)Status);
  }
  return Status;
}

static EFI_STATUS
DiskWriteVerified (
  IN  GPT_DISK  *G,
  IN  EFI_LBA   Lba,
  IN  UINT32    Sectors,
  IN  UINT8     *Buffer,
  IN  UINT8     *Scratch
  )
{
  EFI_STATUS  Status;

  Status = DiskWrite (G, Lba, Sectors, Buffer);
  if (EFI_ERROR (Status)) {
    return Status;
  }
  Status = DiskRead (G, Lba, Sectors, Scratch);
  if (EFI_ERROR (Status)) {
    EfiPrint (L"    readback of LBA %u failed %x\r\n", (unsigned)Lba, (UINT64)Status);
    return Status;
  }
  if (!EfiMemEqual (Scratch, Buffer, (UINTN)Sectors * G->BlockSize)) {
    EfiPrint (L"    readback MISMATCH at LBA %u\r\n", (unsigned)Lba);
    return EFI_DEVICE_ERROR;
  }
  return EFI_SUCCESS;
}

static INTN
FindEntryByName (
  IN  CONST UINT8   *Entries,
  IN  UINT32        Num,
  IN  UINT32        Esz,
  IN  CONST CHAR8   *Name
  )
{
  UINT32  i;

  for (i = 0; i < Num; ++i) {
    if (gpt_entry_used (Entries + (UINTN)i * Esz) &&
        gpt_name_eq_ascii (Entries + (UINTN)i * Esz, Name, 0))
    {
      return (INTN)i;
    }
  }
  return -1;
}

/*
 * Locate the unique DiskIo whose LBA-1 GPT declares boot_a/boot_b, and pin
 * its geometry into G. Any ambiguity or absence is a refusal.
 */
static EFI_STATUS
FindBootDisk (
  OUT GPT_DISK  *G
  )
{
  EFI_STATUS             Status;
  UINTN                  Index;
  UINTN                  Count;
  EFI_HANDLE             *Handles;
  EFI_DISK_IO_PROTOCOL   *Disk;
  EFI_BLOCK_IO_PROTOCOL  *Bio;
  UINT8                  Head[92];
  UINT32                 Esz;
  UINT32                 Num;
  UINT64                 Pelba;
  UINT32                 Bytes;
  UINT8                  *Entries;
  EFI_LBA                AltLba;

  gBS->SetMem (G, sizeof (*G), 0);
  Handles    = NULL;
  Count      = 0;
  AltLba     = 0;

  Status = gBS->LocateHandleBuffer (ByProtocol, &mDiskIoGuid, NULL, &Count, &Handles);
  if (EFI_ERROR (Status)) {
    EfiPrint (L"  no DiskIo handles in this loader (%x)\r\n", (UINT64)Status);
    return EFI_UNSUPPORTED;
  }

  for (Index = 0; Index < Count; ++Index) {
    Disk = NULL;
    Bio  = NULL;
    if (EFI_ERROR (gBS->HandleProtocol (Handles[Index], &mDiskIoGuid, (VOID **)&Disk)) ||
        (Disk == NULL))
    {
      continue;
    }
    if (EFI_ERROR (gBS->HandleProtocol (Handles[Index], &mBlockIoGuid, (VOID **)&Bio)) ||
        (Bio == NULL) || !Bio->Media->MediaPresent)
    {
      continue;
    }
    if ((Bio->Media->BlockSize < 512) || (Bio->Media->BlockSize > 65536) ||
        ((Bio->Media->BlockSize & (Bio->Media->BlockSize - 1)) != 0))
    {
      continue;   /* not a sector size GPT geometry would use                   */
    }

    gBS->SetMem (Head, sizeof (Head), 0);
    Status = Disk->ReadDisk (Disk, Bio->Media->MediaId, Bio->Media->BlockSize, sizeof (Head), Head);
    if (EFI_ERROR (Status) ||
        (Head[0] != 'E') || (Head[1] != 'F') || (Head[2] != 'I') || (Head[3] != ' '))
    {
      continue;   /* no GPT at LBA 1                                            */
    }
    if (gpt_le64 (Head + 24) != 1) {
      continue;   /* the header says it is not the primary copy                 */
    }

    Num   = gpt_le32 (Head + 80);
    Esz   = gpt_le32 (Head + 84);
    if ((Esz != 128) || (Num == 0) || (Num > 512)) {
      continue;
    }
    Pelba = gpt_le64 (Head + 72);
    Bytes = Num * Esz;
    if (Pelba * Bio->Media->BlockSize + Bytes > ((UINT64)Bio->Media->LastBlock + 1) * Bio->Media->BlockSize) {
      continue;
    }

    Entries = Pool (Bytes);
    if (Entries == NULL) {
      gBS->FreePool (Handles);
      return EFI_OUT_OF_RESOURCES;
    }
    Status = Disk->ReadDisk (Disk, Bio->Media->MediaId, Pelba * Bio->Media->BlockSize, Bytes, Entries);
    if (!EFI_ERROR (Status) &&
        ((FindEntryByName (Entries, Num, Esz, "boot_a") < 0) ||
         (FindEntryByName (Entries, Num, Esz, "boot_b") < 0)))
    {
      Status = EFI_NOT_FOUND;   /* a GPT, but not the boot-slot disk           */
    }
    gBS->FreePool (Entries);
    if (EFI_ERROR (Status)) {
      continue;
    }

    if (G->Disk != NULL) {
      EfiPrint (L"  AMBIGUOUS: two disks carry a boot_a/boot_b GPT\r\n");
      gBS->FreePool (Handles);
      return EFI_UNSUPPORTED;
    }

    AltLba = (EFI_LBA)gpt_le64 (Head + 32);
    G->Disk             = Disk;
    G->Bio              = Bio;
    G->MediaId          = Bio->Media->MediaId;
    G->BlockSize        = Bio->Media->BlockSize;
    G->AltLba           = AltLba;
    G->EntriesLba       = (EFI_LBA)Pelba;
    G->NumEntries       = Num;
    G->EntrySize        = Esz;
    G->EntriesBytes     = Bytes;
  }

  gBS->FreePool (Handles);

  if (G->Disk == NULL) {
    EfiPrint (L"  no disk with a boot_a/boot_b GPT was found\r\n");
    return EFI_NOT_FOUND;
  }
  return EFI_SUCCESS;
}

/*
 * Fill the buffers and prove the disk is in exactly the state the flip
 * expects. Every refusal happens here, before any write.
 */
static EFI_STATUS
ReadAndValidate (
  IN OUT GPT_DISK  *G
  )
{
  EFI_STATUS  Status;
  UINT32      EntSectors;
  UINT32      WindowBytes;
  UINT32      Off;
  UINT32      Matches;
  UINT32      BackupEntryCrc;

  EntSectors  = (G->EntriesBytes + G->BlockSize - 1) / G->BlockSize;
  WindowBytes = BACKUP_WINDOW_LBAS * G->BlockSize;

  G->PrimHdr     = Pool ((UINTN)G->BlockSize);
  G->BakHdr      = Pool ((UINTN)G->BlockSize);
  G->Ent         = Pool (G->EntriesBytes);
  G->Window      = Pool (WindowBytes);
  G->PrimHdrOrig = Pool ((UINTN)G->BlockSize);
  G->BakHdrOrig  = Pool ((UINTN)G->BlockSize);
  G->EntOrig     = Pool (G->EntriesBytes);
  if ((G->PrimHdr == NULL) || (G->BakHdr == NULL) || (G->Ent == NULL) || (G->Window == NULL) ||
      (G->PrimHdrOrig == NULL) || (G->BakHdrOrig == NULL) || (G->EntOrig == NULL))
  {
    return EFI_OUT_OF_RESOURCES;
  }

  Status = DiskRead (G, 1, 1, G->PrimHdr);
  if (EFI_ERROR (Status)) {
    EfiPrint (L"  primary header read failed (%x)\r\n", (UINT64)Status);
    return Status;
  }
  if (gpt_le64 (G->PrimHdr + 32) != (UINT64)G->AltLba) {
    EfiPrint (L"  primary header moved under us\r\n");
    return EFI_VOLUME_CORRUPTED;
  }

  Status = DiskRead (G, G->AltLba, 1, G->BakHdr);
  if (EFI_ERROR (Status)) {
    EfiPrint (L"  backup header read failed (%x)\r\n", (UINT64)Status);
    return Status;
  }
  if ((G->BakHdr[0] != 'E') || (G->BakHdr[1] != 'F') || (G->BakHdr[2] != 'I') || (G->BakHdr[3] != ' ')) {
    EfiPrint (L"  no GPT header where the primary points the backup to\r\n");
    return EFI_VOLUME_CORRUPTED;
  }

  Status = DiskRead (G, G->EntriesLba, EntSectors, G->Ent);
  if (EFI_ERROR (Status)) {
    EfiPrint (L"  entry array read failed (%x)\r\n", (UINT64)Status);
    return Status;
  }

  /* Both copies must carry standard, consistent CRCs. */
  if (gpt_crc_check (G->PrimHdr, G->BlockSize, G->Ent, G->EntriesBytes) != 0) {
    EfiPrint (L"  primary copy CRCs do not check out\r\n");
    return EFI_VOLUME_CORRUPTED;
  }
  if (gpt_crc_check (G->BakHdr, G->BlockSize, G->Ent, G->EntriesBytes) != 0) {
    /* Both copies must store the same standard entry-array CRC over the very
     * bytes we just read, and the backup header's own CRC must fit it. */
    EfiPrint (L"  the backup header's CRCs do not match the primary entry array\r\n");
    return EFI_VOLUME_CORRUPTED;
  }

  /*
   * Find the backup entry array empirically: scan the LBAs below the backup
   * header for a sector-aligned window whose CRC32 is the backup header's
   * stored array CRC. Exactly one hit is required.
   */
  if ((UINT64)G->AltLba < BACKUP_WINDOW_LBAS + 1) {
    EfiPrint (L"  backup header too close to the start of the disk\r\n");
    return EFI_VOLUME_CORRUPTED;
  }
  Status = DiskRead (G, G->AltLba - BACKUP_WINDOW_LBAS, BACKUP_WINDOW_LBAS, G->Window);
  if (EFI_ERROR (Status)) {
    EfiPrint (L"  backup region read failed (%x)\r\n", (UINT64)Status);
    return Status;
  }

  BackupEntryCrc = gpt_le32 (G->BakHdr + 88);
  Matches        = 0;
  for (Off = 0; Off + G->EntriesBytes <= WindowBytes; Off += G->BlockSize) {
    if (gpt_crc32 (G->Window + Off, G->EntriesBytes) != BackupEntryCrc) {
      continue;
    }
    if (!EfiMemEqual (G->Window + Off, G->Ent, G->EntriesBytes)) {
      EfiPrint (L"  backup entry array differs from the primary one\r\n");
      return EFI_VOLUME_CORRUPTED;
    }
    G->BackupEntriesLba = G->AltLba - BACKUP_WINDOW_LBAS + (Off / G->BlockSize);
    ++Matches;
  }
  if (Matches != 1) {
    EfiPrint (L"  backup entry array not uniquely located (%u candidate windows)\r\n", Matches);
    return EFI_VOLUME_CORRUPTED;
  }
  if (gpt_crc_check (G->BakHdr, G->BlockSize, G->Window + ((G->BackupEntriesLba - (G->AltLba - BACKUP_WINDOW_LBAS)) * G->BlockSize), G->EntriesBytes) != 0) {
    EfiPrint (L"  backup copy CRCs do not check out\r\n");
    return EFI_VOLUME_CORRUPTED;
  }

  /* Stash the exact originals (restore material). */
  gBS->CopyMem (G->PrimHdrOrig, G->PrimHdr, G->BlockSize);
  gBS->CopyMem (G->BakHdrOrig, G->BakHdr, G->BlockSize);
  gBS->CopyMem (G->EntOrig, G->Ent, G->EntriesBytes);

  return EFI_SUCCESS;
}

static VOID
ReportSlot (
  IN  GPT_DISK  *G,
  IN  BOOLEAN   AfterCommit
  )
{
  INTN   A;
  UINT8  ANibble;

  A        = FindEntryByName (G->Ent, G->NumEntries, G->EntrySize, "boot_a");
  ANibble  = (UINT8)(G->Ent[(UINTN)A * G->EntrySize + 54] & 0x0f);
  if (AfterCommit) {
    EfiPrint (L"  now active slot: %s\r\n", (ANibble == 0x0f) ? L"a (HyperOS)" : L"b (UniXNU loader)");
  } else if (ANibble == 0x0f) {
    EfiPrint (L"  active slot: a (HyperOS) -> will switch to b (UniXNU loader)\r\n");
  } else {
    EfiPrint (L"  active slot: b (UniXNU loader) -> will switch to a (HyperOS)\r\n");
  }
}

EFI_STATUS
EFIAPI
EfiMain (
  IN EFI_HANDLE        ImageHandle,
  IN EFI_SYSTEM_TABLE  *SystemTable
  )
{
  EFI_STATUS          Status;
  GPT_DISK            G;
  struct gpt_flip_report  Rep;
  struct gpt_flip_report  Rep2;
  UINT32              EntSectors;
  UINT32              Rcb;
  UINT8               *Scratch;
  UINT8               *ScratchEnt;
  UINT32              *PairA;
  UINT32              *PairB;
  UINT32              BakEntryCrcBefore;
  BOOLEAN             BackupWritten;
  BOOLEAN             PrimaryWritten;
  BOOLEAN              TornDown;

  (void)ImageHandle;
  gSystemTable = SystemTable;
  gBS          = SystemTable->BootServices;
  gRT          = SystemTable->RuntimeServices;
  gBS->SetWatchdogTimer (0, 0, 0, NULL);   /* Mu-legacy 4-arg prototype; a 1-arg implementation ignores x1-x3 */

  EfiPrint (L"\r\nfuxi-switch-hyperos: A/B slot toggle (mirrors the boot-control HAL)\r\n");

  Status = FindBootDisk (&G);
  if (EFI_ERROR (Status)) {
    EfiPrint (L"  REFUSED: %x. Nothing touched.\r\n", (UINT64)Status);
    return Status;
  }
  EfiPrint (L"  slot disk found: sector %u bytes, last LBA %u, %u entries\r\n",
            G.BlockSize, (unsigned)G.Bio->Media->LastBlock, G.NumEntries);

  Status = ReadAndValidate (&G);
  if (EFI_ERROR (Status)) {
    EfiPrint (L"  REFUSED: the GPT is not in a toggleable state (%x). Nothing touched.\r\n",
              (UINT64)Status);
    return Status;
  }
  EfiPrint (L"  both GPT copies CRC-consistent; backup entries at LBA %u\r\n",
            (unsigned)G.BackupEntriesLba);

  EntSectors = (G.EntriesBytes + G.BlockSize - 1) / G.BlockSize;

  Scratch    = Pool (BACKUP_WINDOW_LBAS * G.BlockSize);
  ScratchEnt = Pool (G.EntriesBytes);
  PairA      = Pool (GPT_MAX_PAIRS * sizeof (UINT32));
  PairB      = Pool (GPT_MAX_PAIRS * sizeof (UINT32));
  if ((Scratch == NULL) || (ScratchEnt == NULL) || (PairA == NULL) || (PairB == NULL)) {
    return EFI_OUT_OF_RESOURCES;
  }

  ReportSlot (&G, FALSE);

  /* The flip, applied to the in-memory copies. */
  Rcb = gpt_flip_apply (G.PrimHdr, G.BlockSize, G.Ent, G.EntriesBytes, PairA, PairB, &Rep);
  if (Rcb != GPT_OK) {
    EfiPrint (L"  REFUSED: the flip rule rejected the table (rule code %u). Nothing touched.\r\n", Rcb);
    return EFI_UNSUPPORTED;
  }
  EfiPrint (L"  flip planned: %u pairs swapped, %u GUID pairs swapped, entry CRC -> %x\r\n",
            Rep.pairs, Rep.guid_swaps, (UINT64)Rep.entry_crc);

  /* Update the backup header the same way the HAL does: same array CRC, own
   * header CRC recomputed over its own 92 bytes. */
  BakEntryCrcBefore = gpt_le32 (G.BakHdrOrig + 88);
  gpt_put_le32 (G.BakHdr + 88, Rep.entry_crc);
  G.BakHdr[16] = 0;
  G.BakHdr[17] = 0;
  G.BakHdr[18] = 0;
  G.BakHdr[19] = 0;
  gpt_put_le32 (G.BakHdr + 16, gpt_crc32 (G.BakHdr, 92));
  (void)BakEntryCrcBefore;

  if (G.Bio->Media->MediaId != G.MediaId) {
    EfiPrint (L"  REFUSED: the disk media changed identity. Nothing touched.\r\n");
    return EFI_MEDIA_CHANGED;
  }

  /*
   * Commit: backup copy first, then the primary the firmware reads.
   * Any failure after the first write restores the originals and returns.
   */
  BackupWritten  = FALSE;
  PrimaryWritten = FALSE;
  TornDown       = FALSE;

  Status = DiskWriteVerified (&G, G.BackupEntriesLba, EntSectors, G.Ent, ScratchEnt);
  if (EFI_ERROR (Status)) {
    TornDown = TRUE;
    goto Done;
  }
  BackupWritten = TRUE;

  Status = DiskWriteVerified (&G, G.AltLba, 1, G.BakHdr, Scratch);
  if (EFI_ERROR (Status)) {
    TornDown = TRUE;
    goto Done;
  }

  Status = DiskWriteVerified (&G, G.EntriesLba, EntSectors, G.Ent, ScratchEnt);
  if (EFI_ERROR (Status)) {
    TornDown = TRUE;
    goto Done;
  }
  PrimaryWritten = TRUE;

  Status = DiskWriteVerified (&G, 1, 1, G.PrimHdr, Scratch);
  if (EFI_ERROR (Status)) {
    TornDown = TRUE;
    goto Done;
  }

  /* Final independent integrity pass: reread and check like the firmware. */
  Status = DiskRead (&G, 1, 1, Scratch);
  if (EFI_ERROR (Status)) {
    TornDown = TRUE;
    goto Done;
  }
  Status = DiskRead (&G, G.EntriesLba, EntSectors, ScratchEnt);
  if (EFI_ERROR (Status)) {
    TornDown = TRUE;
    goto Done;
  }
  if (gpt_crc_check (Scratch, G.BlockSize, ScratchEnt, G.EntriesBytes) != 0) {
    EfiPrint (L"  final check: primary copy unreadable as a GPT\r\n");
    TornDown = TRUE;
    goto Done;
  }

  /* The flip is an involution: re-applying to the new in-memory state must
   * reproduce the originals, which is the same rule ABL will live with. */
  {
    UINT8  *Ent2;
    UINT8  *Hdr2;

    Ent2 = Pool (G.EntriesBytes);
    Hdr2 = Pool (G.BlockSize);
    if ((Ent2 == NULL) || (Hdr2 == NULL)) {
      return EFI_OUT_OF_RESOURCES;
    }
    gBS->CopyMem (Ent2, G.Ent, G.EntriesBytes);
    gBS->CopyMem (Hdr2, G.PrimHdr, G.BlockSize);
    Rcb = gpt_flip_apply (Hdr2, G.BlockSize, Ent2, G.EntriesBytes, PairA, PairB, &Rep2);
    if ((Rcb != GPT_OK) ||
        (!EfiMemEqual (Ent2, G.EntOrig, G.EntriesBytes)) ||
        (!EfiMemEqual (Hdr2, G.PrimHdrOrig, 92)))
    {
      EfiPrint (L"  final check: the committed state is not cleanly reversible\r\n");
      gBS->FreePool (Ent2);
      gBS->FreePool (Hdr2);
      TornDown = TRUE;
      goto Done;
    }
    gBS->FreePool (Ent2);
    gBS->FreePool (Hdr2);
  }

Done:
  if (TornDown) {
    EfiPrint (L"  a GPT write failed - restoring the original bytes (best effort)\r\n");
    if (BackupWritten) {
      (VOID)DiskWrite (&G, G.BackupEntriesLba, EntSectors, G.EntOrig);
      (VOID)DiskWrite (&G, G.AltLba, 1, G.BakHdrOrig);
    }
    if (PrimaryWritten) {
      (VOID)DiskWrite (&G, G.EntriesLba, EntSectors, G.EntOrig);
      (VOID)DiskWrite (&G, 1, 1, G.PrimHdrOrig);
    }
    EfiPrint (L"  restore issued. NO reboot. The menu can be retried after\r\n");
    EfiPrint (L"  checking the device state from a shell.\r\n");
    return EFI_DEVICE_ERROR;
  }

  EfiPrint (L"  toggle committed and verified (entry CRC %x, both copies).\r\n", (UINT64)Rep.entry_crc);
  ReportSlot (&G, TRUE);   /* shows the committed marker state                  */
  EfiPrint (L"  cold reset in 2s; ABL will boot the newly active slot.\r\n");
  gBS->Stall (2000000);
  gRT->ResetSystem (EfiResetCold, EFI_SUCCESS, 0, NULL);

  EfiPrint (L"  ResetSystem returned - the platform refused the reset.\r\n");
  return EFI_DEVICE_ERROR;
}
