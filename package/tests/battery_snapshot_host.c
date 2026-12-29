/*
 * Host ASan/UBSan unit test for ShengBattmgr.c snapshot, MaximumCapacityPercent,
 * and AppleSmartBattery AdapterDetails description helpers.
 */
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "ShengBattmgr.h"

static void
put32_le(uint8_t *p, uint32_t v)
{
	p[0] = (uint8_t)(v & 0xffu);
	p[1] = (uint8_t)((v >> 8) & 0xffu);
	p[2] = (uint8_t)((v >> 16) & 0xffu);
	p[3] = (uint8_t)((v >> 24) & 0xffu);
}

static uint32_t
get32_le(const uint8_t *p)
{
	return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static void
feed_cycle(ShengBattmgr *bm, int status, int cap_centi, int uv, int ua_discharge_pos,
           int temp_centi, int usb_online, int usb_type, int usb_uv, int usb_ua,
           int full_uah, int design_uah, int cycles, int power_max_w, int pd_verified)
{
	sheng_battmgr_refresh(bm, 1);
	for (unsigned step = 0; step < 64; ++step) {
		uint8_t req[SHENG_BATTMGR_REQUEST_BYTES];
		uint32_t n = sheng_battmgr_next(bm, req);
		if (!n) break;
		uint32_t op = get32_le(req + 8);
		uint32_t prop = get32_le(req + 16);
		int32_t val = 0;
		if (op == SHENG_BATTMGR_OP_BATTERY_GET) {
			switch (prop) {
			case 0:  val = status; break;
			case 2:  val = 1; break;
			case 4:  val = cap_centi; break;
			case 7:  val = uv; break;
			case 9:  val = ua_discharge_pos; break;
			case 13: val = temp_centi; break;
			case 15: val = (full_uah / 100) * (cap_centi / 100); break;
			case 16: val = cycles; break;
			case 17: val = design_uah; break;
			case 18: val = full_uah; break;
			case 20: val = 2400; break; /* 40 min to full */
			case 21: val = 18000; break; /* 300 min to empty */
			default: val = 0; break;
			}
		} else if (op == SHENG_BATTMGR_OP_USB_GET) {
			switch (prop) {
			case 0: val = usb_online; break;
			case 1: val = usb_uv; break;
			case 3: val = usb_ua; break;
			case 4: val = usb_ua; break;
			case 5: val = 900000; break;
			case 6: val = usb_type; break;
			case 7: val = usb_type; break;
			default: val = 0; break;
			}
		} else if (op == SHENG_BATTMGR_OP_BOARD_GET) {
			switch (prop) {
			case 0x07: val = usb_type; break;
			case 0x18: val = pd_verified; break;
			case 0x33: val = power_max_w; break;
			default: val = 0; break;
			}
		}
		uint8_t rsp[24];
		put32_le(rsp + 0, SHENG_BATTMGR_OWNER);
		put32_le(rsp + 4, SHENG_BATTMGR_TYPE_REQUEST);
		put32_le(rsp + 8, op);
		put32_le(rsp + 12, prop);
		put32_le(rsp + 16, (uint32_t)val);
		put32_le(rsp + 20, 0);
		int r = sheng_battmgr_receive(bm, rsp, sizeof(rsp));
		if (r == BmCycleDone) break;
	}
}

int
main(void)
{
	/* 1. MaximumCapacityPercent rounding & clamping */
	assert(sheng_battmgr_max_capacity_percent(0, 4500) == 0);
	assert(sheng_battmgr_max_capacity_percent(2940, 0) == 0);
	assert(sheng_battmgr_max_capacity_percent(-10, 4500) == 0);
	assert(sheng_battmgr_max_capacity_percent(2940, 4500) == 65); /* Xiaomi 13 live hardware reading */
	assert(sheng_battmgr_max_capacity_percent(3483, 4500) == 77);
	assert(sheng_battmgr_max_capacity_percent(4500, 4500) == 100);
	assert(sheng_battmgr_max_capacity_percent(4700, 4500) == 100); /* clamped <= 100 */
	assert(sheng_battmgr_max_capacity_percent(1, 4500) == 1);      /* clamped >= 1 */

	/* 2. AdapterDetails.Description mapping */
	assert(strcmp(sheng_battmgr_adapter_description(0xe000400au), "pd charger") == 0);
	assert(strcmp(sheng_battmgr_adapter_description(0xe0004004u), "usb charger") == 0);
	assert(strcmp(sheng_battmgr_adapter_description(0xe0004009u), "usb charger") == 0);
	assert(strcmp(sheng_battmgr_adapter_description(0xe0004000u), "usb host") == 0);
	assert(strcmp(sheng_battmgr_adapter_description(0xe0004005u), "usb host") == 0);
	assert(strcmp(sheng_battmgr_adapter_description(0xe0004007u), "unknown") == 0);

	/* 3. End-to-end MiPPS 67W charging snapshot */
	ShengBattmgr bm;
	ShengBatterySnapshot s;
	sheng_battmgr_init(&bm);
	feed_cycle(&bm, 1, 5800, 4120000, -3200000, 2820, 1, 8, 11000000, 6100000,
	           2940000, 4500000, 1382, 67, 1);
	sheng_battmgr_snapshot(&bm, &s);
	assert(s.present == 1);
	assert(s.external == 1 && s.external_known == 1);
	assert(s.charging == 1 && s.fully_charged == 0);
	assert(s.percent == 58);
	assert(s.voltage_mv == 4120);
	assert(s.current_ma == 3200);
	assert(s.full_mah == 2940 && s.design_mah == 4500);
	assert(s.cycles == 1382);
	assert(s.adapter_family == 0xe000400au);
	assert(s.adapter_watts == 67);
	assert(s.time_to_full_min == 40);
	assert(sheng_battmgr_max_capacity_percent(s.full_mah, s.design_mah) == 65);
	assert(strcmp(sheng_battmgr_adapter_description(s.adapter_family), "pd charger") == 0);

	/* 4. Unplugged discharging snapshot */
	feed_cycle(&bm, 2, 1800, 3680000, 950000, 2950, 0, 0, 0, 0,
	           2940000, 4500000, 1382, 0, 0);
	sheng_battmgr_snapshot(&bm, &s);
	assert(s.external == 0 && s.charging == 0 && s.fully_charged == 0);
	assert(s.percent == 18 && s.critical == 0);
	assert(s.current_ma == -950);
	assert(s.time_to_empty_min == 300);
	assert(s.adapter_family == 0 && s.adapter_watts == 0);

	printf("PASS: battery_snapshot_host (34 checks)\n");
	return 0;
}
