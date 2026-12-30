// SPDX-License-Identifier: BSD-2-Clause-Patent
// fuxi (Xiaomi 13, SM8550) port of UniXNU-sheng 516a780 package/ButtonProbe.cpp: same PMK8550 PON / PM8550 GPIO 6 layout, boot argument
// buttons=1 (docs/zh/porting/input.md section 4); [fuxi-buttons] log lines are the probes.
// Power and volume buttons of Xiaomi 13 (boot argument buttons=1), delivered directly to our native in-kernel
// IOHIDEventService subclass (FuxiHidButtons.cpp) as Consumer Power (0x30), Volume Increment (0xe9), and Volume Decrement (0xea).
// The devicetree facts: power is the PMK8550 PON (SPMI SID 0, peripheral 0x13, interrupt 7 "pwrkey"), volume down its RESIN (interrupt 6),
// volume up the PM8550 GPIO 6 (SID 1, peripheral 0x8d, active low with a pull-up, gpio-keys). All three are PMIC peripheral interrupts the
// SPMI arbiter (spmi@c400000, EE 0) gathers into its "periph_irq", PDC pin 1, which the PDC forwards as SPI 481 (qcom,pdc-ranges 0 -> 480).
// Register layout as the mainline spmi-pmic-arb (version 7) and qcom-pdc (version 3.2: the enable bit sits in IRQ_i_CFG) drivers use it:
// per APID in the "chnls" window +0x100 ACC_ENABLE, +0x104 IRQ_STATUS, +0x108 IRQ_CLEAR; the owner's accumulated status words at "intr" +
// 0x1000 * EE + 4 * word; in the peripheral 0x10 RT_STS, 0x11 SET_TYPE, 0x12 POLARITY_HIGH, 0x13 POLARITY_LOW, 0x14 LATCHED_CLR, 0x15 EN_SET.
// The interrupt handler acknowledges and wakes one thread; the thread reads the three levels and reports a change. Nothing polls.
#include <IOKit/IOLib.h>
#include <IOKit/IOMemoryDescriptor.h>
#include <IOKit/IODeviceMemory.h>
#include <kern/thread.h>
#include <kern/clock.h>
#include <pexpert/pexpert.h>
extern "C" {
#include "BootResetCore.h"
}

extern "C" int armcpu_spi_attach(uint32_t, bool, void (*)(void *), void *, uint32_t *, uint64_t *) __attribute__((weak_import));
extern "C" void fuxi_cpufreq_display_power(bool on);
extern "C" void fuxi_gpu_display_power(bool on);
extern "C" void fuxi_wifi_display_power(bool on);
extern "C" bool fuxi_flash_available(void);
extern "C" int fuxi_flash_set_torch(uint32_t level_milli);
// [0] stage (1 mapped, 2 configured, 3 armed, -9 masked after an interrupt storm, other negatives: the step that failed), [1] interrupts, [2] reports, [3] pressed mask,
// [4] power APID, [5] GPIO APID, [6] interrupts of other APIDs cleared, [7] PDC version, [8] last error, [9] spurious interrupts
extern "C" {volatile int32_t native_buttons_stats[10];}
extern "C" unsigned int fuxi_qud_verdict[8];

namespace {
constexpr uint64_t kCore = 0xc400000, kObsrvr = 0xc440000, kChnls = 0xc500000, kIntr = 0xc4c0000, kCnfg = 0xc42d000, kPdc = 0xb220000;
constexpr uint32_t kPonPpid = 0x013, kGpioPpid = 0x18d;
constexpr uint8_t kPowerBit = 1u << 7, kResinBit = 1u << 6, kGpioBit = 1u << 0;
constexpr uint32_t kAccEnable = 0x100, kIrqStatus = 0x104, kIrqClear = 0x108;
constexpr uint8_t kRtSts = 0x10, kSetType = 0x11, kPolHigh = 0x12, kPolLow = 0x13, kLatchedClr = 0x14, kEnSet = 0x15;
constexpr uint32_t kPdcPin = 1, kSpi = 481, kPdcVersion = 0x1000, kPdcCfg = 0x110, kPdcEnableBank = 0x10;
// Report 2 bits (NativeHidInput): 1 Power, 2 Volume Increment, 3 Volume Decrement.
constexpr uint32_t kReportPower = 1u << 1, kReportVolumeUp = 1u << 2, kReportVolumeDown = 1u << 3;

struct Window {IOMemoryMap *map; volatile uint32_t *va;};
Window gCore, gCnfg, gObs, gChn, gIntr, gPdc;
br_arbiter gArb;
// stall-exit=1 (board.toml): a held VolDown or a stalled boot resets into fastboot without a key press.
bool gStallExit = false;
// fuxi(b2 T1): torch toggle state driven by the VolUp-held gesture below.
bool gTorchOn = false;
int gPon = -1, gGpio = -1;
uint32_t gApids;
volatile uint32_t gEvents;
// Report bits of the buttons whose interrupt fired since the thread last looked (both edges), so a press released before the thread
// runs is still reported (fuxi: the thread can be late under load; a level read alone lost short power presses).
volatile uint32_t gEdges;
uint32_t gMissed;
void (*volatile gSink)(void *, uint32_t);
void *volatile gSinkContext;

bool mapWindow(Window &w, uint64_t base, uint64_t size) {
    IODeviceMemory *memory = IODeviceMemory::withRange(base, size);
    w.map = memory ? memory->map(kIOMapAnywhere | kIOMapInhibitCache) : nullptr;
    if (memory) memory->release();
    w.va = w.map ? reinterpret_cast<volatile uint32_t *>(w.map->getVirtualAddress()) : nullptr;
    return w.va != nullptr;
}
volatile uint32_t *apidReg(int apid, uint32_t reg) {return gChn.va + (BR_CHNL_APID_STRIDE * (uint32_t)apid + reg) / 4;}
void fail(int step, int error) {native_buttons_stats[8] = error; native_buttons_stats[0] = -step; printf("[fuxi-buttons] setup failed step=%d error=%d\n", step, error);}

// The APID that serves ppid with its interrupts owned by this EE, as the mainline driver chooses it; -1 when there is none.
int findApid(uint32_t ppid) {
    int found = -1;
    for (uint32_t i = 0; i < gApids; ++i) {
        uint32_t map = gCore.va[(BR_APID_MAP + 4 * i) / 4];
        if (!map || ((map >> 8) & 0xfff) != ppid) continue;
        const bool irqOwner = (map >> 24) & 1;
        if (irqOwner && (gCnfg.va[(BR_CNFG_OWNER + 4 * i) / 4] & 7u) == gArb.ee) found = (int)i;
    }
    return found;
}
// Both edges of the given interrupt bits, latched state cleared, then enabled in the peripheral.
int armPeripheral(int apid, uint8_t bits) {
    uint8_t type = 0, high = 0, low = 0;
    int rc = br_read8(gObs.va, &gArb, apid, kSetType, &type);
    if (!rc) rc = br_read8(gObs.va, &gArb, apid, kPolHigh, &high);
    if (!rc) rc = br_read8(gObs.va, &gArb, apid, kPolLow, &low);
    if (!rc) rc = br_write8(gChn.va, apid, kSetType, type | bits);
    if (!rc) rc = br_write8(gChn.va, apid, kPolHigh, high | bits);
    if (!rc) rc = br_write8(gChn.va, apid, kPolLow, low | bits);
    if (!rc) rc = br_write8(gChn.va, apid, kLatchedClr, bits);
    if (!rc) rc = br_write8(gChn.va, apid, kEnSet, bits);
    if (!rc) *apidReg(apid, kAccEnable) = 1;
    return rc;
}

// Primary interrupt context: acknowledge in the arbiter and the peripheral, then wake the thread. An APID that is not ours but raised
// the line only gets its arbiter status cleared (mainline cleanup_irq): reading another APID's registers can end in a synchronous
// external abort (int-227 panicked reading ACC_ENABLE of APIDs it did not own).
void buttonsIrq(void *) {
    bool ours = false;
    for (uint32_t word = 0; word * 32 < gApids; ++word) {
        uint32_t pending = gIntr.va[word];
        while (pending) {
            const int apid = (int)(word * 32 + __builtin_ctz(pending));
            pending &= pending - 1;
            if (apid != gPon && apid != gGpio) {
                *apidReg(apid, kIrqClear) = 0xff;
                native_buttons_stats[6] = native_buttons_stats[6] + 1;
                continue;
            }
            const uint32_t status = *apidReg(apid, kIrqStatus);
            *apidReg(apid, kIrqClear) = status;
            if (status) br_write8(gChn.va, apid, kLatchedClr, (uint8_t)status);
            uint32_t edges = 0;
            if (apid == gPon) {if (status & kPowerBit) edges |= kReportPower; if (status & kResinBit) edges |= kReportVolumeDown;}
            else if (status & kGpioBit) edges |= kReportVolumeUp;
            __atomic_fetch_or(&gEdges, edges, __ATOMIC_RELEASE);
            ours = true;
        }
    }
    __asm__ volatile("dsb sy" ::: "memory");
    // A line that keeps firing without one of our peripherals behind it would hold this core in the handler: after 1000 such interrupts
    // in a row the PDC pin is masked, which drops the line, and stage -9 records it.
    static uint32_t idle;
    if (!ours) {
        native_buttons_stats[9] = native_buttons_stats[9] + 1;
        if (++idle >= 1000) {
            gPdc.va[(kPdcCfg + 4 * kPdcPin) / 4] = 4u;
            __asm__ volatile("dsb sy" ::: "memory");
            native_buttons_stats[0] = -9;
        }
        return;
    }
    idle = 0;
    native_buttons_stats[1] = native_buttons_stats[1] + 1;
    __atomic_fetch_add(&gEvents, 1, __ATOMIC_RELEASE);
    thread_wakeup((event_t)&gEvents);
}

uint32_t pressed() {
    uint8_t pon = 0, gpio = 0xff;
    uint32_t mask = 0;
    if (!br_read8(gObs.va, &gArb, gPon, kRtSts, &pon)) {
        if (pon & kPowerBit) mask |= kReportPower;
        if (pon & kResinBit) mask |= kReportVolumeDown;
    }
    if (gGpio >= 0 && !br_read8(gObs.va, &gArb, gGpio, kRtSts, &gpio) && !(gpio & kGpioBit)) mask |= kReportVolumeUp;
    return mask;
}

bool setup() {
    gArb.ee = 0;
    if (!mapWindow(gCore, kCore, 0x3000) || !mapWindow(gCnfg, kCnfg, 0x4000) || !mapWindow(gIntr, kIntr, 0x1000) || !mapWindow(gPdc, kPdc, 0x2000)) {
        fail(1, -12); return false;
    }
    gArb.core = gCore.va; gArb.cnfg = gCnfg.va;
    const uint32_t version = gCore.va[0];
    gApids = gCore.va[BR_FEATURES / 4] & BR_FEATURES_APIDS_MASK;
    if (version < BR_VERSION_V7_MIN || version >= BR_VERSION_V8_MIN || !gApids || gApids > 1024) {fail(2, (int)version); return false;}
    if (!mapWindow(gObs, kObsrvr, ((uint64_t)BR_OBS_APID_STRIDE * gApids + 0xfff) & ~0xfffull) ||
        !mapWindow(gChn, kChnls, (uint64_t)BR_CHNL_APID_STRIDE * gApids)) {fail(3, -12); return false;}
    native_buttons_stats[0] = 1;
    gPon = findApid(kPonPpid); gGpio = findApid(kGpioPpid);
    native_buttons_stats[4] = gPon; native_buttons_stats[5] = gGpio;
    if (gPon < 0) {fail(4, -2); return false;}
    int rc = armPeripheral(gPon, kPowerBit | kResinBit);
    if (!rc && gGpio >= 0) rc = armPeripheral(gGpio, kGpioBit);
    /* fuxi(a79 K-BTNR): a78 was the first boot in the lineage ever to
     * fail the arm (step=5 error=2 out of the read-modify-write) and
     * the plain `return` in buttonsThread then cost the whole boot its
     * power key, the stall-exit bell, the fastboot seat and the vol-down
     * leg (a78 log: zero armed/press rows, wake-census buttons=+0, the
     * owner could not lock the screen). No code on this path changed
     * between a72..a78, so treat the one observed shape as a bring-up
     * race against SPMI arbiter readiness and settle-retry the ARMING
     * only: armPeripheral is read-modify-write idempotent, the rest of
     * setup() stays single-pass (the SPI attach below must never run
     * twice). Same 250 ms settle shape as the proven kIOReturnNotReady
     * loop in this file; 40 tries = 10 s. The per-attempt witness line
     * keeps a deterministic failure reportable instead of silent. */
    for (unsigned artries = 1; rc && artries <= 40; ++artries) {
        printf("[fuxi-buttons] arm retry %u/40 rc=%d\n", artries, rc);
        IOSleep(250);
        rc = armPeripheral(gPon, kPowerBit | kResinBit);
        if (!rc && gGpio >= 0) rc = armPeripheral(gGpio, kGpioBit);
    }
    if (rc) {fail(5, rc); return false;}
    // PDC pin 1: level high, enabled.
    const uint32_t pdcVersion = gPdc.va[kPdcVersion / 4];
    native_buttons_stats[7] = (int32_t)pdcVersion;
    if (pdcVersion >= 0x30200) {
        gPdc.va[(kPdcCfg + 4 * kPdcPin) / 4] = (1u << 3) | 4u;
    } else {
        gPdc.va[(kPdcCfg + 4 * kPdcPin) / 4] = 4u;
        gPdc.va[(kPdcEnableBank + 4 * (kPdcPin / 32)) / 4] |= 1u << (kPdcPin % 32);
    }
    __asm__ volatile("dsb sy" ::: "memory");
    native_buttons_stats[0] = 2;
    if (!armcpu_spi_attach) {fail(6, -78); return false;}
    // The probe runs before the interrupt controller driver has started (int-228: kIOReturnNotReady at 4 s), so wait for it, up to a minute.
    for (unsigned tries = 0;; ++tries) {
        rc = armcpu_spi_attach(32 + kSpi, false, buttonsIrq, nullptr, nullptr, nullptr);
        if (rc != kIOReturnNotReady || tries == 240) break;
        IOSleep(250);
    }
    if (rc) {fail(6, rc); return false;}
    native_buttons_stats[0] = 3;
    printf("[fuxi-buttons] armed: arbiter=0x%x apids=%u pon_apid=%d gpio_apid=%d pdc=0x%x initial=0x%x\n", version, gApids, gPon, gGpio,
           (unsigned)native_buttons_stats[7], pressed());
    return true;
}

// Write the PMIC reboot-reason cell to "bootloader" through the arbiter this probe already mapped, then PSCI SYSTEM_RESET
// (the BootUsbDebugGlue qcom_reset_request conduit, inlined so no QUD build glue is required). ABL reads the cell and boots
// into fastboot. BootResetCore host tests cover the cell math; the conduit was proven on this device (QUD reboot, 12-22).
bool requestBootloader(const char *why) {
    br_found f;
    int rc = br_find(&gArb, &f);
    printf("[fuxi-stall-exit] %s: sdam apid=%d find_rc=%d\n", why, f.apid, rc);
    if (rc) return false;
    uint8_t before = 0, after = 0;
    rc = br_set_bootloader(gObs.va, gChn.va, &gArb, f.apid, &before, &after);
    printf("[fuxi-stall-exit] %s: cell 0x%02x -> 0x%02x set_rc=%d, resetting now\n", why, before, after, rc);
    if (rc) return false;
    __asm__ volatile(
        "msr daifset, #15\n"
        "movz w0, #9\n"
        "movk w0, #0x8400, lsl #16\n"
        "mov x1, xzr\n"
        "dsb sy\n"
        "smc #0\n"
        ::: "x0", "x1", "x2", "x3", "memory");
    for (;;) {
        __asm__ volatile("wfe" ::: "memory");
    }
}

// fuxi(73h): the same cell write as requestBootloader but WITHOUT the reset - a one-time ejection
// seat armed early in every boot. Whatever reset follows (panic restart, trap, PMIC gesture,
// watchdog), ABL consumes the seat and lands in fastboot instead of re-booting the same dead image.
void armFastbootSeat(const char *why) {
    br_found f;
    int rc = br_find(&gArb, &f);
    uint8_t before = 0, after = 0;
    if (!rc) rc = br_set_bootloader(gObs.va, gChn.va, &gArb, f.apid, &before, &after);
    printf("[fuxi-buttons] %s: fastboot seat cell 0x%02x -> 0x%02x rc=%d\n", why, before, after, rc);
}

// QUD control-channel REBOOT-FASTBOOT lands here through the board glue: the same SDAM-cell + reset
// path as the stall and held-VolDown legs. Returns non-zero only when the cell write was impossible
// (probe not armed yet), so the glue can fall back to the plain reset.
extern "C" int fuxi_request_bootloader(const char *why) {
    if (!gArb.core || !gObs.va || !gChn.va) return -1;
    return requestBootloader(why) ? 0 : -1;
}

uint64_t nowNs() {
    uint64_t ns = 0;
    absolutetime_to_nanoseconds(mach_absolute_time(), &ns);
    return ns;
}

void buttonsThread(void *, wait_result_t) {
    thread_set_thread_name(current_thread(), "fuxi-buttons");
    if (!setup()) return;
    unsigned se = 0;
    gStallExit = PE_parse_boot_argn("stall-exit", &se, sizeof se) && se == 1;
    if (gStallExit) printf("[fuxi-buttons] armed: snapshot trigger + vol-down hold 7s\n");
    /* fuxi(73h): arm the seat before anything below can hang - the pullback needs a live kernel
     * and a healthy session only pays one fastboot stop at its next reset. */
    armFastbootSeat("boot pre-arm");
    // fuxi(73c): a cold (power-button/ABL) boot that ran the QUD power-on
    // ladder but whose console never enumerated would leave the bench with
    // no channel at all. Land in fastboot by ourselves instead of waiting
    // for a held key: ladder bit 0x10 in verdict[6] says "cold shape",
    // bit 0x4 says the DWC3 host link came up. RAM boots and Android slot
    // A never set 0x10, so only the cold experiment shape triggers.
    /* fuxi(73g): t40 - the ladder can legitimately skip now, and an
     * un armed pullback is exactly what left the bench blind. Every
     * boot of this kernel arms the pullback: no QUD link within 120 s
     * lands in fastboot (rung-timed). Healthy boots link in seconds,
     * RAM and cold alike, so the normal path is untouched. */
    {
        bool qudLinked = false;
        for (unsigned i = 0; i < 120 && !qudLinked; ++i) {
            qudLinked = (__atomic_load_n(&fuxi_qud_verdict[6], __ATOMIC_ACQUIRE) & 0x4u) != 0;
            if (!qudLinked) IOSleep(1000);
        }
        if (qudLinked) {
            printf("[fuxi-buttons] QUD cold boot linked, ladder=0x%x gdscr-phy=0x%x gdscr-usb=0x%x verdict1=0x%x\n",
                   fuxi_qud_verdict[6], fuxi_qud_verdict[3], fuxi_qud_verdict[4], fuxi_qud_verdict[1]);
        } else {
            printf("[fuxi-buttons] QUD cold boot silent, ladder=0x%x err=%u: to fastboot\n",
                   fuxi_qud_verdict[6], fuxi_qud_verdict[1]);
            /* fuxi(73f): a silent cold boot has no console to hear the
             * printf above, so encode the ladder climb in the arrival
             * time: 8 s per rung completed (0 = died before rung 1).
             * Subtract the ~165 s t37 base to read the rung count. */
            unsigned ladder =
                __atomic_load_n(&fuxi_qud_verdict[6], __ATOMIC_ACQUIRE);
            unsigned rung = 0;
            for (unsigned r = 5; r < 18; r++) {
                if ((ladder >> r) & 1u) rung = r - 4;
            }
            /* fuxi(73j): second telemetry digit - 10 s per state-code
             * unit: bit0 ladder ran (0x10), bit1 refusal retry ran
             * (0x80000), bit2 rails voted (verdict[2] != 0), bit3 a
             * module fail() recorded (verdict[1]). */
            unsigned code = 0;
            /* fuxi(73o): the old bits 0x10/0x80000 are proven-always-
             * clear on cold (wasted); the digit now reads the vote's
             * own health marks instead. */
            /* fuxi(73q): marks proven alive on cold (t54 code 15);
             * the digit now reads the vote's first-death return code
             * (verdict[2] bits 8..10: 1 NoDb, 2 Missing, 3 Corrupt,
             * 5 Argument, 6 dead layout). */
            /* fuxi(73r): dense first-death code in bits 0..2
             * (raw 5->4, 6->5), mapok in bit 3 (mark 0x8000000).
             * The fail bit retires: constant 1 on every pull-back. */
            /* fuxi(73u): digit = power-path booleans in the CLEAN word
             * verdict[1] (zero other writers): b0 power_on called, b1 tcsr
             * alive, b2 retry-block call, b3 vote reached. The verdict[6]
             * marks retire: the retry block ORs (result<<24) over them -
             * t52..t61 cold mark reads were refusal-code ghosts. */
            /* fuxi(73w): digit = map-block alive booleans (verdict[1]
             * bits 8..11): eusb2, spmi-core, rsc, cmdb. Cold-clean word
             * (mirror worker never runs on refused boots); RAM reads of
             * verdict[1] are the status mirror - decode cold only. */
            /* fuxi(75): digit RETIRED - the mirror worker rewrites
             * verdict[1] with status.error on every completed init
             * (t70 final proof: Q74 wires show the map block ran and
             * every window alive, yet the probe still read 0). The
             * landing pins at 142 s; the SBU stream carries truth. */
            code |= 0u;
            /* fuxi(73k): rung term retired - t44's 263 s admitted no
             * (rung, code) solution, so the code digit alone modulates
             * the landing time now: base + 10 s x code. */
            /* fuxi(73m): third digit - 20 s per rails-receipt low
             * bit (ldoe1/ldoe3/ldob15, loop breaks on first miss so
             * patterns are 0/1/3/7): landings 222 or 282/322/402.
             * Receipts>0 with link still dead = rails theory
             * executed and killed; receipts=0 = maps/lookup/TCS
             * death upstream of a completed send. */
            (void)rung;
            IOSleep(10000u * code); /* fuxi(73u): landing = 142 + 10 s x (b0+2b1+4b2+8b3) */
            requestBootloader("fuxi-qud-cold-fail");
        }
    }
    uint32_t seen = gEvents, last = 0;
    uint64_t lastPressNs[4] = {};
    uint64_t lastReleaseNs[4] = {};
    constexpr uint64_t kBounceGuardNs = 40000000ULL;    // 40 ms guard so release contact bounce does not synthesize a phantom missed click.
    for (;;) {
        const uint64_t now = nowNs();
        const uint32_t mask = pressed();
        const uint32_t edges = __atomic_exchange_n(&gEdges, 0u, __ATOMIC_ACQUIRE);
        // A button released before and after but with an interrupt in between was a whole click the level read missed: report it,
        // unless that same button was just released within the contact-bounce window.
        uint32_t missed = edges & ~mask & ~last;
        for (unsigned bit = 1; bit < 4; ++bit) {
            if ((missed & (1u << bit)) && lastReleaseNs[bit] && (now - lastReleaseNs[bit] < kBounceGuardNs)) {
                missed &= ~(1u << bit);
            }
        }
        if (missed) {
            if (missed & kReportPower) {
                fuxi_cpufreq_display_power(true);
                fuxi_gpu_display_power(true);
                fuxi_wifi_display_power(true);
            }
            gMissed += __builtin_popcount(missed);
            void (*sink)(void *, uint32_t) = __atomic_load_n(&gSink, __ATOMIC_ACQUIRE);
            if (sink) {
                sink(gSinkContext, last | missed);
                IOSleep(10);
                sink(gSinkContext, last);
                native_buttons_stats[2] = native_buttons_stats[2] + 2;
            }
            const uint64_t done = nowNs();
            for (unsigned bit = 1; bit < 4; ++bit) {
                if (missed & (1u << bit)) lastReleaseNs[bit] = done;
            }
            printf("[fuxi-buttons] missed click 0x%x reported (missed=%u)\n", missed, gMissed);
        }
        if (mask != last) {
            const uint32_t newlyPressed = mask & ~last;
            const uint32_t released = last & ~mask;
            uint64_t heldMs = 0;
            for (unsigned bit = 1; bit < 4; ++bit) {
                if (newlyPressed & (1u << bit)) lastPressNs[bit] = now;
                if (released & (1u << bit)) {
                    if (lastPressNs[bit] && now > lastPressNs[bit]) {
                        const uint64_t held = (now - lastPressNs[bit]) / 1000000ULL;
                        if (held > heldMs) heldMs = held;
                    }
                    lastReleaseNs[bit] = now;
                }
            }
            if (newlyPressed & kReportPower) {
                fuxi_cpufreq_display_power(true);
                fuxi_gpu_display_power(true);
                fuxi_wifi_display_power(true);
            }
            if (gStallExit && (newlyPressed & kReportVolumeDown)) {
                // VolDown held 7 s = hand the device back to fastboot (7 s stays under the PMIC's RESIN force-off ~10 s).
                // Live level reads keep other buttons' edges latched instead of losing them.
                for (;;) {
                    IOSleep(250);
                    const uint64_t held = nowNs() - now;
                    if (!(pressed() & kReportVolumeDown)) break;
                    if (held >= 7000000000ULL) requestBootloader("vol-down held 7s");
                }
            }
            if (newlyPressed & kReportVolumeUp) {
                /* fuxi(b2 T1): VolUp held 3 s toggles the PM8550 torch. Hardware-path
                 * proof for B1: R281 rode showed the userland torch wiring never
                 * reached QcomPmicFlash (zero extMethod), so this gesture bypasses
                 * userland and drives the probe-proven FuxiFlashProbe gDev directly.
                 * Release cancels; the fire happens exactly once per hold. */
                for (;;) {
                    IOSleep(250);
                    const uint64_t held = nowNs() - now;
                    if (!(pressed() & kReportVolumeUp)) break;
                    if (held >= 3000000000ULL) {
                        const bool wantOn = !gTorchOn;
                        const int rc = fuxi_flash_set_torch(wantOn ? 500u : 0u);
                        if (!rc) gTorchOn = wantOn;
                        printf("[fuxi-buttons] vol-up held 3s: torch %s rc=%d avail=%d\n",
                               wantOn ? "ON(500)" : "OFF", rc, fuxi_flash_available() ? 1 : 0);
                        break;
                    }
                }
            }
            last = mask;
            native_buttons_stats[3] = (int32_t)mask;
            printf("[fuxi-buttons] mask=0x%x (power=%u up=%u down=%u) irqs=%d spurious=%d other=%d sink=%d missed=%u held=%llums\n",
                   mask, !!(mask & kReportPower), !!(mask & kReportVolumeUp), !!(mask & kReportVolumeDown),
                   native_buttons_stats[1], native_buttons_stats[9], native_buttons_stats[6],
                   gSink != nullptr, gMissed, (unsigned long long)heldMs);
            void (*sink)(void *, uint32_t) = __atomic_load_n(&gSink, __ATOMIC_ACQUIRE);
            if (sink) {sink(gSinkContext, mask); native_buttons_stats[2] = native_buttons_stats[2] + 1;}
        }
        assert_wait((event_t)&gEvents, THREAD_UNINT);
        if (gEvents != seen) clear_wait(current_thread(), THREAD_AWAKENED);
        else thread_block(THREAD_CONTINUE_NULL);
        seen = gEvents;
    }
}
}  // namespace

extern "C" void fuxi_buttons_set_sink(void (*sink)(void *, uint32_t), void *context) {
    gSinkContext = context;
    __atomic_store_n(&gSink, sink, __ATOMIC_RELEASE);
}

// Hardware buttons are delivered natively via FuxiHidButtons (IOHIDEventService), not NativeHidInput report 2.
extern "C" void native_buttons_set_sink(void (*)(void *, uint32_t), void *) {}

extern "C" int fuxi_buttons_sleep_should_wake(void) {
    if (!gIntr.va || !gChn.va || gPon < 0 || !gApids) return 0;
    int wake = 0;
    for (uint32_t word = 0; word * 32u < gApids; ++word) {
        uint32_t pending = gIntr.va[word];
        while (pending) {
            const int apid = static_cast<int>(word * 32u + __builtin_ctz(pending));
            pending &= pending - 1u;
            if (apid == gPon) {
                const uint32_t st = *apidReg(apid, kIrqStatus);
                if (st & kPowerBit) {
                    // Keep PON status latched so buttonsIrq delivers the power press after wake.
                    wake = 1;
                } else {
                    *apidReg(apid, kIrqClear) = st;
                    if (st) br_write8(gChn.va, apid, kLatchedClr, static_cast<uint8_t>(st));
                }
            } else if (apid == gGpio) {
                const uint32_t st = *apidReg(apid, kIrqStatus);
                *apidReg(apid, kIrqClear) = st;
                if (st) br_write8(gChn.va, apid, kLatchedClr, static_cast<uint8_t>(st));
            } else {
                *apidReg(apid, kIrqClear) = 0xffu;
            }
        }
    }
    __asm__ volatile("dsb sy" ::: "memory");
    return wake;
}

extern "C" void fuxi_buttons_probe(void) {
    unsigned enabled = 1;  // boot-args bake 2026-12-30: buttons=1 (the boot arg overrides; buttons=0 opts out)
    PE_parse_boot_argn("buttons", &enabled, sizeof enabled);
    if (enabled != 1 || native_buttons_stats[0]) return;
    native_buttons_stats[0] = 1;
    thread_t thread = nullptr;
    if (kernel_thread_start(buttonsThread, nullptr, &thread) == KERN_SUCCESS) thread_deallocate(thread);
    else fail(7, -12);
}

// BootProcessProbe's stall snapshot calls this: the same path as the held-VolDown gesture. It never returns when it works.
extern "C" void fuxi_stall_exit_request(const char *why) {
    if (gStallExit) requestBootloader(why);
}
