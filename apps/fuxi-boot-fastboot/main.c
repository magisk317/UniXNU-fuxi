/* SPDX-License-Identifier: MIT */
/*
 * fuxi-boot-fastboot - loader-menu entry "Reboot to fastboot".
 *
 * Writes the ABL's reboot-reason cell (PMIC SID 0 SDAM register 0x7100, byte
 * 0x48 bits 7:1 = 2 "bootloader") through the SPMI PMIC arbiter v7, exactly
 * the way the stock `adb reboot bootloader` path does, then issues the same
 * cold reset the loader's own "reset" action uses. On the next boot XBL/ABL
 * reads the cell and drops into fastboot instead of choosing a slot.
 *
 * The register facts and the arbiter access code are a verbatim port of
 * UniXNU-fuxi package/BootResetCore.h (seat AM's host-tested code); raw
 * MMIO at the arbiter bases is proven in this exact UEFI context by the
 * firmware's own FuxiKeyInputDxe (the loader's volume-key driver), which
 * touches the same core/observer registers the same way.
 *
 * Refuses to reset if any step (lookup, write, readback) fails.
 */
#include <Uefi.h>

#include "BootResetCore.h"
#include "../efiprint.h"

EFI_SYSTEM_TABLE      *gSystemTable;
EFI_BOOT_SERVICES     *gBS;
EFI_RUNTIME_SERVICES  *gRT;

#define SPMI_CORE_BASE    0x0C400000UL
#define SPMI_CNFG_BASE    0x0C42D000UL
#define SPMI_OBSRVR_BASE  0x0C440000UL
#define SPMI_CHNLS_BASE   0x0C500000UL

EFI_STATUS
EFIAPI
EfiMain (
  IN EFI_HANDLE        ImageHandle,
  IN EFI_SYSTEM_TABLE  *SystemTable
  )
{
  struct br_arbiter  Arbiter;
  struct br_found    Found;
  UINT8              Before;
  UINT8              After;
  int                Rc;

  (void)ImageHandle;
  gSystemTable = SystemTable;
  gBS          = SystemTable->BootServices;
  gRT          = SystemTable->RuntimeServices;

  gBS->SetWatchdogTimer (0, 0, 0, NULL);   /* Mu-legacy 4-arg prototype */

  EfiPrint (L"\r\nfuxi-boot-fastboot: asking the PMIC for reboot-reason=bootloader\r\n");

  Arbiter.core = (volatile UINT32 *)(UINTN)SPMI_CORE_BASE;
  Arbiter.cnfg = (volatile UINT32 *)(UINTN)SPMI_CNFG_BASE;
  Arbiter.ee   = 0;

  Rc = br_find (&Arbiter, &Found);
  EfiPrint (L"  arbiter version %x, apids %u, SDAM apid %d (EE %d owner %d)\r\n",
            (UINT64)(UINTN)Found.version, Found.apids, Found.apid, Arbiter.ee, Found.owner);
  if (Rc != 0) {
    EfiPrint (L"  REFUSED: SDAM peripheral not found (rc=%d). No reset issued.\r\n", Rc);
    return EFI_UNSUPPORTED;
  }

  Before = 0;
  After  = 0;
  Rc     = br_set_bootloader (
            (volatile UINT32 *)(UINTN)SPMI_OBSRVR_BASE,
            (volatile UINT32 *)(UINTN)SPMI_CHNLS_BASE,
            &Arbiter, Found.apid, &Before, &After);
  EfiPrint (L"  reboot-reason cell 0x%02x -> readback 0x%02x (rc=%d)\r\n",
            (UINT64)Before, (UINT64)After, Rc);
  if (Rc != 0) {
    EfiPrint (L"  REFUSED: the cell was not written and verified (rc=%d). No reset issued.\r\n", Rc);
    return EFI_DEVICE_ERROR;
  }

  EfiPrint (L"  cell armed; cold reset into fastboot in 2s...\r\n");
  gBS->Stall (2000000);
  gRT->ResetSystem (EfiResetCold, EFI_SUCCESS, 0, NULL);

  EfiPrint (L"  ResetSystem returned - the platform refused the reset.\r\n");
  return EFI_DEVICE_ERROR;
}
