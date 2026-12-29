/* SPDX-License-Identifier: MIT */
/*
 * efiprint.h - the tiny console printer both loader tools share.
 *
 * The tools are freestanding PE/COFF EFI applications linked against nothing,
 * so the BaseLib Print() is not available; this covers %s (CHAR16*), %u, %x,
 * %d and %c on ConOut only.
 */
#ifndef EFIPRINT_H_
#define EFIPRINT_H_

#include <Uefi.h>
#include <stdarg.h>

extern EFI_SYSTEM_TABLE  *gSystemTable;

static inline void EfiPuts (const CHAR16 *S)
{
  if ((gSystemTable != NULL) && (gSystemTable->ConOut != NULL)) {
    gSystemTable->ConOut->OutputString (gSystemTable->ConOut, (CHAR16 *)S);
  }
}

static inline void EfiPutChar (CHAR16 C)
{
  CHAR16  S[2];

  S[0] = C;
  S[1] = 0;
  EfiPuts (S);
}

static inline void EfiPutHex (UINT64 V)
{
  CHAR16  Digits[17];
  INTN    i;

  if (V == 0) {
    EfiPuts (L"0");
    return;
  }

  for (i = 0; V != 0; ++i) {
    Digits[i] = (CHAR16)((V & 0xF) < 10 ? L'0' + (V & 0xF) : L'A' + (V & 0xF) - 10);
    V >>= 4;
  }
  while (i > 0) {
    EfiPutChar (Digits[--i]);
  }
}

static inline void EfiPutDec (UINT64 V)
{
  CHAR16  Digits[21];
  INTN    i;

  if (V == 0) {
    EfiPuts (L"0");
    return;
  }

  for (i = 0; V != 0; ++i) {
    Digits[i] = (CHAR16)(L'0' + (V % 10));
    V /= 10;
  }
  while (i > 0) {
    EfiPutChar (Digits[--i]);
  }
}

static inline UINTN EfiStrLen (const CHAR16 *S)
{
  UINTN  n = 0;

  while (S[n] != 0) {
    ++n;
  }
  return n;
}

/* Equality test: this MdePkg's BootServices predates CompareMem. */
static inline BOOLEAN EfiMemEqual (CONST VOID *A, CONST VOID *B, UINTN Len)
{
  CONST UINT8  *a = A;
  CONST UINT8  *b = B;
  UINTN        i;

  for (i = 0; i < Len; ++i) {
    if (a[i] != b[i]) {
      return FALSE;
    }
  }
  return TRUE;
}

/*
 * Supports: %s (CHAR16*), %u / %d (INT32), %x / %X (UINT64), %p (UINT64),
 * %c (CHAR16). Anything else prints verbatim. Newlines become \r\n.
 */
static inline void EfiPrint (const CHAR16 *Fmt, ...)
{
  va_list  Ap;

  va_start (Ap, Fmt);
  while (*Fmt != 0) {
    if (*Fmt != L'%') {
      if (*Fmt == L'\n') {
        EfiPutChar (L'\r');
      }
      EfiPutChar (*Fmt++);
      continue;
    }
    ++Fmt;
    switch (*Fmt) {
      case L's':  EfiPuts (va_arg (Ap, CHAR16 *));           break;
      case L'u':  EfiPutDec (va_arg (Ap, unsigned int));     break;
      case L'd': {
        int  v = va_arg (Ap, int);
        if (v < 0) {
          EfiPutChar (L'-');
          EfiPutDec ((UINT64)(-v));
        } else {
          EfiPutDec ((UINT64)v);
        }
        break;
      }
      case L'x':
      case L'X':
      case L'p':  EfiPutHex (va_arg (Ap, UINT64));           break;
      case L'c':  EfiPutChar ((CHAR16)va_arg (Ap, int));     break;
      default:
        EfiPutChar (L'%');
        EfiPutChar (*Fmt);
        break;
    }
    if (*Fmt != 0) {
      ++Fmt;
    }
  }
  va_end (Ap);
}

#endif /* EFIPRINT_H_ */
