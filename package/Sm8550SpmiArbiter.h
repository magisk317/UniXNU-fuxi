/* SPDX-License-Identifier: BSD-2-Clause-Patent
 * Shim: upstream QcomPmicFlash (UniXNU/QcomPmicFlash @f57003d75081) includes
 * "Sm8550SpmiArbiter.h", which upstream maintains under kits/Sm8550Platform.
 * This tree vendors the same SM8550 SPMI Arbiter v7 register API in
 * BootResetCore.h: struct br_arbiter {core, cnfg, ee} plus br_find/br_read8/
 * br_write8 match the driver's use verbatim, so the driver sources stay
 * byte-identical to upstream and re-port cleanly.
 */
#ifndef FUXI_SM8550_SPMI_ARBITER_SHIM_H
#define FUXI_SM8550_SPMI_ARBITER_SHIM_H
#include "BootResetCore.h"
#endif /* FUXI_SM8550_SPMI_ARBITER_SHIM_H */
