/* SPDX-License-Identifier: BSD-2-Clause-Patent */
/* fuxi(73i): the board's host-tested QcomRpmh library compiled into the qcom-usb-debug
 * module with file-private symbol names. The kernel already links package/QcomRpmh.c
 * through libFuxiTouchHid.a, and ld rejects the same name from two archives; this
 * shim renames the five entry points so the USB module carries its own copy without
 * colliding. The library text is shared verbatim - no fork. */
#define qcom_cmd_db_find          fuxi_usb_qcom_cmd_db_find
#define qcom_rpmh_level_index     fuxi_usb_qcom_rpmh_level_index
#define qcom_rpmh_active_request  fuxi_usb_qcom_rpmh_active_request
#define qcom_rpmh_finish          fuxi_usb_qcom_rpmh_finish
#define qcom_rsc_layout           fuxi_usb_qcom_rsc_layout
#include "QcomRpmh.c"
