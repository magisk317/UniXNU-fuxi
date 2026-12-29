// SPDX-License-Identifier: BSD-2-Clause-Patent
// Panel brightness for fuxi (Xiaomi 13, boot argument backlight=1), after docs/zh/porting/display.md sections 3-5 and the OS-facing
// service of UniXNU-sheng package/AppleARMBacklight.cpp (main): the same published properties, requests, fade and AppleARMBacklight
// impersonation; only the transport differs.
//
// Transport: the panel ("xiaomi m3 38 0c 0a sec cmd mode dsc dsi panel" in the stock dtbo, on mdss_dsi_ctrl0@ae94000) takes the
// MIPI DCS command 0x51 (set_display_brightness), high byte first; 51 07 ff is the normal maximum, 51 0f ff HBM, so the level range is
// 0..0x7ff. The command goes through the DSI controller's TPG command-DMA FIFO, as the fuxi iPadOS 17 fix (fuxi-brightness-fix,
// verified on hardware: 359 requests, 359 DCS writes, 0 failures) and houji (SM8650, same DSI0 address) do; register names from
// Qualcomm dsi_ctrl_hw_cmn. Every send restores the DMA and TPG registers, so the display stream is never left on the TPG.
#include <IOKit/IOService.h>
#include <IOKit/IOLib.h>
#include <IOKit/IODeviceMemory.h>
#include <IOKit/IOMemoryDescriptor.h>
#include <IOKit/IOWorkLoop.h>
#include <IOKit/IOTimerEventSource.h>
#include <IOKit/IOPlatformExpert.h>
#include <libkern/c++/OSNumber.h>
#include <libkern/c++/OSDictionary.h>
#include <libkern/c++/OSData.h>
#include <libkern/c++/OSString.h>
#include <libkern/c++/OSCollectionIterator.h>
#include <libkern/c++/OSSymbol.h>
#include <string.h>
#include <kern/clock.h>
#include <pexpert/pexpert.h>

extern "C" uint64_t mach_continuous_time(void);
extern "C" void fuxi_cpufreq_display_power(bool on);
extern "C" void fuxi_cpufreq_wake(void);
extern "C" void fuxi_gpu_dcvs_wake(void);
extern "C" void fuxi_gpu_display_power(bool on);
extern "C" void fuxi_wifi_display_power(bool on);
extern "C" void fuxi_touch_display_power(bool on);
extern "C" void fuxi_sensors_display_power(int on);
extern "C" void fuxi_gnss_display_power(bool on) __attribute__((weak_import));
static volatile uint32_t gLastLit = 0x43e;
static volatile bool gDisplayPowered = true;
static volatile uint64_t gDisplayOnTs = 0;
static volatile bool gSliderAuthoritative = false;
static volatile bool gReqScheduled = false;
static volatile bool gForceSend = false;
static uint32_t gLastSentLevel = 0xffffffffu;

// [0] stage (1 mapped, 2 DSI host checked, 3 published, 4 published as AppleARMBacklight, negative: the step that failed),
// [1] brightness requests, [2] last level written, [3] DSI hardware version, [4] DSI CTRL, [5] TRIG_CTRL, [6] DMA base left by the
// boot loader, [7] commands sent, [8] command timeouts, [9] last error, [10] longest command (us), [11] command buffer physical address
extern "C" {volatile int32_t native_backlight_stats[16];}
// a63 wake-census observers (DEFINED in LegacyDisplayProbe.cpp / FuxiButtonProbe.cpp;
// global-scope data there is the single definition. extern-keyword DECLARATIONS only -
// the brace-block form would emit a definition here and duplicate-link (a63 attempt-1).)
extern "C" volatile uint32_t native_legacy_swap_accepted_count;
extern "C" volatile int32_t native_buttons_stats[10];
extern "C" volatile uint32_t native_legacy_direct[14];  // a64: [0]=flips (LegacyDisplayProbe owns the definition)
extern "C" bool fuxi_intf1_frame_count(uint32_t &fc);    // a64: INTF1 fc accessor (same file)
// a67 KNIFE-A: ON-edge counter (DEFINED right here; the probe side declares it only -
// a63 duplicate-link lesson) + submitter dict DECLARATIONS (definitions live in
// LegacyDisplayProbe.cpp; identical struct layout, same token sequence).
extern "C" volatile uint32_t fuxi_power_on_edges;
struct FuxiSwapWho { int pid; char comm[20]; uint64_t n; };
extern "C" FuxiSwapWho fuxi_swap_who[24];
extern "C" uint32_t fuxi_swap_who_count;
extern "C" uint64_t fuxi_swap_in_win, fuxi_swap_out_win;
volatile uint32_t fuxi_power_on_edges = 0;

namespace {
constexpr uint64_t kDsi0 = 0xae94000;
constexpr uint32_t kCtrl = 0x04, kStatus = 0x08, kDmaCtrl = 0x3c, kDmaLen = 0x4c, kDmaTrigger = 0x90, kIntCtrl = 0x110, kTpgCtrl = 0x15c,
                   kTpgFifo = 0x17c, kTpgFifoReset = 0x1ec, kDmaSchedule = 0x390;
constexpr uint32_t kIntError = 1u << 24, kIntDmaDone = 1u << 0;
// INT_CTRL mixes write-1-to-clear status bits with enables; only these are status.
constexpr uint32_t kIntStatusBits = 0x55115501u;
// Xiaomi 13 Samsung E6 OLED (m3-38-0c-0a) DCS 0x51 is 12-bit linear DBV: 0x002 is minimum lit, 0x7ff normal max, 0xfff HBM peak.
// Cap normal slider at 0xbff (3071) with a smooth blended perceptual curve (0.06*t + 0.30*t^2 + 0.64*t^3) so indoor low-lux
// auto-brightness (e.g. 30-50 lux, slider ~0.08-0.15) stays legible instead of collapsing to near-black minimum 0x2.
// fuxi(a56): floor 4 -> 0x80. Both generations collapse to the raw lit-minimum when
// auto-brightness parks the slider at 0 (a54 fed lux=18, era identical) and every lock-screen
// wake then restores 0x4 = physically black. Awake requests, pre-lock dim and power-on restore
// all flow through kMinLevel; true-off stays gated on (!value && !powered) unchanged.
constexpr uint32_t kMinLevel = 0x80, kMaxLevel = 0xbff, kStepMs = 16;
// a57: power-ON restore floor. The a56 kMinLevel lift made ALS-near-dark values
// legal gLastLit (0x82 ~ 2 nits), so a wake press restored a visually black panel
// while swipes (later HEM-driven updates) lit fine. Every ON transition whose
// restore value sits below this floor is lifted to it (~16 nits, the legacy
// default); ALS/HEM resume normal control from their next update.
constexpr uint32_t kWakeFloor = 0x43e;
// The range CoreBrightness works in (sheng's values: the panel's luminance is not measured, these set the slider's scale).
constexpr uint32_t kMinNits = 2, kMidNits = 140, kMaxNits = 500;

// Blended perceptual curve: maps normalized t in [0..65536] monotonically onto [kMinLevel..kMaxLevel].
static uint32_t curveLevel(uint32_t t) {
    if (t > 65536u) t = 65536u;
    const uint64_t t2 = ((uint64_t)t * t + 32768ull) >> 16;
    const uint64_t t3 = (t2 * t + 32768ull) >> 16;
    const uint64_t blend = (6ull * t + 30ull * t2 + 64ull * t3 + 50ull) / 100ull;
    const uint32_t level = kMinLevel + (uint32_t)((blend * (kMaxLevel - kMinLevel) + 32768ull) >> 16);
    return level < kMinLevel ? kMinLevel : level > kMaxLevel ? kMaxLevel : level;
}

IOMemoryMap *gDsiMap;
volatile uint32_t *gDsi;
volatile uint64_t gRequest;
uint64_t gQuietUntil;   // after an uncertain transfer, no sends until this time (was: no sends for the rest of the boot)

uint32_t rd(uint32_t reg) {return gDsi[reg / 4];}
void wr(uint32_t reg, uint32_t value) {gDsi[reg / 4] = value; __asm__ volatile("dsb sy" ::: "memory");}
void fail(int step, int error) {
    native_backlight_stats[9] = error; native_backlight_stats[0] = -step;
    printf("[fuxi-backlight] setup failed step=%d error=%d\n", step, error);
}

// One packet of 1 or 2 FIFO words (header word flags << 24 | type << 16 | word count, then the payload padded with 0xff) through
// the TPG command-DMA FIFO; 0 when the link took it, else 1 not command mode, 2 DMA busy, 3 TPG in use, 4 DSI error before,
// 5 error after, 6 timeout. dsiWaitIdle (a66) reports -1 = host never idled within its bound: the send was skipped,
// which is NOT a wire rc -- it is the a65 permanent-wedge signature and must never be read as one.
int dsiSend(uint32_t w0, uint32_t w1, unsigned count) {
    if ((rd(kCtrl) & 5u) != 5u) return 1;
    if (rd(kStatus) & 2u) return 2;
    if (rd(kTpgCtrl)) return 3;
    if (rd(kIntCtrl) & kIntError) return 4;
    const uint32_t dma = rd(kDmaCtrl), schedule = rd(kDmaSchedule), length = rd(kDmaLen);
    wr(kIntCtrl, (rd(kIntCtrl) & ~kIntStatusBits) | kIntDmaDone);
    wr(kTpgCtrl, 0x30006);
    wr(kTpgFifo, w0);
    wr(kTpgFifo, count == 2 ? w1 : 0);
    wr(kDmaCtrl, (dma & 0x2bffffffu) | 0x10000000u);
    wr(kDmaSchedule, schedule & ~2u);
    wr(kDmaLen, count * 4);
    wr(kDmaTrigger, 1);
    int rc = 6;
    uint32_t status = 0;
    unsigned us = 0;
    for (; us < 50000; us += 10) {
        status = rd(kIntCtrl);
        if (status & kIntError) {rc = 5; break;}
        if (status & kIntDmaDone) {rc = 0; break;}
        IODelay(10);
    }
    wr(kIntCtrl, (status & ~kIntStatusBits) | kIntDmaDone);
    wr(kTpgCtrl, 0);
    wr(kTpgFifoReset, 1);
    wr(kTpgFifoReset, 0);
    wr(kDmaCtrl, dma);
    wr(kDmaSchedule, schedule);
    wr(kDmaLen, length);
    if ((int32_t)us > native_backlight_stats[10]) native_backlight_stats[10] = (int32_t)us;
    return rc;
}

// a66: bounded wait for the TPG command-DMA to go idle (kStatus bit1 clear AND kTpgCtrl
// clear) before firing a ladder packet. a64 forensics showed the +300 ms slot lands inside
// the wake burst; a65 then wedged the host on an illegal packet and every later send hit
// rc=2. Poll with a hard bound; -1 = still busy at the bound (send skipped, permanent-wedge
// evidence). Callers already sit on a timer thread and IODelay here is the same sleep class
// the ladder itself performs.
int dsiWaitIdle(int boundMs = 1500) {
    for (int waited = 0; waited < boundMs; waited += 10) {
        if (!(rd(kStatus) & 2u) && !rd(kTpgCtrl)) return waited;
        IODelay(10000);
    }
    return -1;
}

// DCS long write 51 <hi> <lo>: last + long packet, type 0x39, 3 bytes.
int sendLevel(uint32_t level) {
    if (gQuietUntil && mach_absolute_time() < gQuietUntil) return -1;
    const int rc = dsiSend(0xc0390003u, 0xff000051u | (level & 0xff) << 16 | ((level >> 8) & 0xff) << 8, 2);
    if (rc) {
        native_backlight_stats[8] = native_backlight_stats[8] + 1;
        native_backlight_stats[9] = rc;
        printf("[fuxi-backlight] level 0x%x not sent: %d (ctrl=0x%x status=0x%x int=0x%x)\n", level, rc, rd(kCtrl), rd(kStatus), rd(kIntCtrl));
        // An uncertain transfer (error or timeout after the trigger): no more writes this boot.
        // An uncertain transfer (error or timeout after the trigger): wait a second before the next one. Stopping for the rest of the
        // boot left brightness dead after the screen went off and on (the link is busy or powered down around display sleep).
        if (rc >= 5) {uint64_t delta = 0; nanoseconds_to_absolutetime(NSEC_PER_SEC, &delta); gQuietUntil = mach_absolute_time() + delta;}
        return rc;
    }
    native_backlight_stats[7] = native_backlight_stats[7] + 1;
    native_backlight_stats[2] = (int32_t)level;
    const int32_t sent = native_backlight_stats[7];
    static uint32_t lastSent = 1;
    if (sent <= 5 || sent % 100 == 0 || level <= kMinLevel || level >= kMaxLevel - 16 || lastSent <= kMinLevel)
        printf("[fuxi-backlight] level 0x%x sent (commands=%d longest=%dus)\n", level, sent, native_backlight_stats[10]);
    lastSent = level;
    return 0;
}
}  // namespace

class FuxiBacklight : public IOService {
    OSDeclareDefaultStructors(FuxiBacklight)
    IOWorkLoop *loop = nullptr;
    IOTimerEventSource *fade = nullptr, *request = nullptr, *retry = nullptr, *sleepPower = nullptr, *wakeProbe = nullptr;
    IOTimerEventSource *ladder = nullptr;   // a65: sleep-exit ladder after a power-key ON edge
    uint32_t censusSwap = 0, censusRestore = 0;
    int32_t censusButton = 0;
    uint32_t censusFlips = 0, censusFc = 0;  // a64: wake-window baselines
    int32_t censusButtonOff = 0;             // a64: count at the last OFF edge (pre-delta base)
    unsigned retries = 0;
    uint32_t level = 0, from = 0, to = 0;
    uint64_t start = 0, period = 0;

    static uint64_t now() {return mach_absolute_time();}
    void setLevel(uint32_t value) {
        // Allow DCS 0x51 00 00 (true OLED off) when the display is powered down; clamp awake requests to kMinLevel..kMaxLevel.
        const bool powered = __atomic_load_n(&gDisplayPowered, __ATOMIC_ACQUIRE);
        const uint32_t clamped = (!value && !powered) ? 0u : (value < kMinLevel ? kMinLevel : value > kMaxLevel ? kMaxLevel : value);
        const bool force = __atomic_exchange_n(&gForceSend, false, __ATOMIC_ACQ_REL);
        if (!force && clamped == gLastSentLevel) {
            retries = 0;
            retry->cancelTimeout();
            return;
        }
        if (sendLevel(clamped)) {
            if (retries++ < 50) retry->setTimeoutMS(200);
            else printf("[fuxi-backlight] level 0x%x given up after %u retries\n", clamped, retries);
        } else {
            gLastSentLevel = clamped;
            if (retries) printf("[fuxi-backlight] level 0x%x sent after %u retries\n", clamped, retries);
            retries = 0;
            retry->cancelTimeout();
        }
    }
    static void retryFired(OSObject *owner, IOTimerEventSource *) {
        if (FuxiBacklight *self = static_cast<FuxiBacklight *>(owner)) self->setLevel(self->level);
    }
    // a66 WAKE-LADDER v2 (a65 verdict, continuation 71): the round-1 bet header 0x80050001
    // (type 0x05 = short write claiming 2 params) is wire-ILLEGAL for the no-param commands
    // 0x42/0x11 -- the host ACCEPTED the malformed packet (rc=0 means DMA done, not panel
    // accept) and the TPG never freed again: dcs frozen at 125, every later send rc=2, INTF1
    // scan engine dead while swaps/flips kept drawing to a dead scanout. NEVER bet on the
    // wire. v2 fires only the boot-proven long family (type 0x39, 1 byte) for both power-up
    // commands (Sleep Out 0x42, wait >=120 ms, Display On 0x11 per spec -- still unread on
    // wire: a65's long forms were all refused rc=2 behind the wedge), each behind a bounded
    // idle wait so a busy wake-burst host defers rather than poisons or collides; wait=-1
    // means the host was permanently busy and the send was skipped. No-op-safe: both
    // commands are documented no-ops on a panel that is not sleeping / already on.
    static void ladderFired(OSObject *owner, IOTimerEventSource *) {
        if (FuxiBacklight *self = static_cast<FuxiBacklight *>(owner)) {
            int wso = dsiWaitIdle();
            int so = wso < 0 ? -1 : dsiSend(0xc0390001u, 0xffffff42u, 2);
            IODelay(130000);
            int wdn = dsiWaitIdle();
            int dn = wdn < 0 ? -1 : dsiSend(0xc0390001u, 0xffffff11u, 2);
            IODelay(20000);
            __atomic_store_n(&gForceSend, true, __ATOMIC_RELEASE);
            self->setLevel(self->level);
            printf("[fuxi-backlight] wake-ladder: so=%d don=%d wait=%d/%d level=0x%x\n", so, dn, wso, wdn, self->level);
        }
    }
    static void fadeStep(OSObject *owner, IOTimerEventSource *sender) {
        FuxiBacklight *self = static_cast<FuxiBacklight *>(owner);   // see impersonate()
        if (!self) return;
        const uint64_t elapsed = now() - self->start;
        uint32_t next = self->to;
        if (elapsed < self->period)
            next = (uint32_t)((int64_t)self->from + ((int64_t)self->to - (int64_t)self->from) * (int64_t)elapsed / (int64_t)self->period);
        if (next != self->level || __atomic_load_n(&gForceSend, __ATOMIC_ACQUIRE)) {self->level = next; self->retries = 0; self->setLevel(next);}
        if (next != self->to) sender->setTimeoutMS(kStepMs);
    }
    void beginFade(uint32_t goal, uint32_t milliseconds) {
        fade->cancelTimeout();
        from = level; to = goal; start = now();
        nanoseconds_to_absolutetime((uint64_t)milliseconds * NSEC_PER_MSEC, &period);
        fadeStep(this, fade);
    }
    static void requestFired(OSObject *owner, IOTimerEventSource *) {
        FuxiBacklight *self = static_cast<FuxiBacklight *>(owner);
        if (!self) return;
        __atomic_store_n(&gReqScheduled, false, __ATOMIC_RELEASE);
        const uint64_t req = __atomic_exchange_n(&gRequest, 0ull, __ATOMIC_ACQUIRE);
        if (req >> 63) self->beginFade((uint32_t)(req >> 16) & 0xffff, (uint32_t)req & 0xffff);
    }
    static void sleepPowerFired(OSObject *, IOTimerEventSource *) {
        if (!__atomic_load_n(&gDisplayPowered, __ATOMIC_ACQUIRE)) {
            fuxi_cpufreq_display_power(false);
            fuxi_gpu_display_power(false);
            fuxi_wifi_display_power(false);
        }
    }
    static void wakeProbeFired(OSObject *owner, IOTimerEventSource *) {
        FuxiBacklight *self = static_cast<FuxiBacklight *>(owner);   // see impersonate()
        if (!self) return;
        // a64 (a63 rode SWAP-DRAWN: frames were accepted, panel stayed dark):
        // fc = INTF1 frame counter = panel-side scanout liveness; flips = our commit
        // accounting. Pre-registered fork on a DARK power-key wake:
        //   FC-LIVE  fc >= ~100 in the 2 s probe => panel scanning => convict band is
        //            downstream (DCS/backlight -> panel electrical).
        //   FC-FLAT  fc ~0 => scanout/pipe never resumed => convict native_legacy_pm /
        //            sleepPowerFired OFF-path.
        // fc_ok=0 => register read failed, ignore fc. swaps/buttons semantics a63.
        // Design-blind fix (a63): the causing press lands between OFF and ON, so the
        // a63 ON-edge baseline never saw it (all rows buttons=+0). buttons_pre spans
        // OFF->ON (the causing press), buttons_post spans ON->probe (extra presses).
        uint32_t fcNow = 0;
        const bool fcOk = fuxi_intf1_frame_count(fcNow);
        printf("[fuxi-backlight] wake-census: swaps=+%u flips=+%u fc=+%u fc_ok=%d buttons_pre=%+d buttons_post=%+d restore=0x%x dcs=%d\n",
               (unsigned)(native_legacy_swap_accepted_count - self->censusSwap),
               (unsigned)(native_legacy_direct[0] - self->censusFlips),
               fcOk ? (unsigned)(fcNow - self->censusFc) : 0u, fcOk ? 1 : 0,
               (int)(self->censusButton - self->censusButtonOff),
               (int)(native_buttons_stats[2] - self->censusButton),
               self->censusRestore, (int)native_backlight_stats[7]);
        // a67 KNIFE-A: the presenter NAMES behind the wake-window counts above.
        printf("[fuxi-backlight] swap-who: in=%llu out=%llu n=%u\n",
               (unsigned long long)fuxi_swap_in_win, (unsigned long long)fuxi_swap_out_win,
               (unsigned)fuxi_swap_who_count);
        {
            uint32_t nsw = fuxi_swap_who_count;
            for (uint32_t wi = 0; wi < nsw; wi++) {
                printf("[fuxi-swapwho] %s[%d]=%llu\n", fuxi_swap_who[wi].comm, fuxi_swap_who[wi].pid,
                       (unsigned long long)fuxi_swap_who[wi].n);
            }
        }
    }
    void publish(uint32_t value) {
        OSDictionary *brightness = OSDictionary::withCapacity(3), *milliNits = OSDictionary::withCapacity(3), *parameters = OSDictionary::withCapacity(2);
        OSNumber *min = OSNumber::withNumber(0ULL, 32), *max = OSNumber::withNumber(kMaxLevel, 32), *current = OSNumber::withNumber(value, 32);
        OSNumber *minMilli = OSNumber::withNumber(kMinNits * 1000ULL, 32), *maxMilli = OSNumber::withNumber(kMaxNits * 1000ULL, 32);
        OSNumber *currentMilli = OSNumber::withNumber((uint64_t)value * kMaxNits * 1000 / kMaxLevel, 32);
        if (brightness && milliNits && parameters && min && max && current && minMilli && maxMilli && currentMilli) {
            brightness->setObject("min", min); brightness->setObject("max", max); brightness->setObject("value", current);
            milliNits->setObject("min", minMilli); milliNits->setObject("max", maxMilli); milliNits->setObject("value", currentMilli);
            parameters->setObject("brightness", brightness);
            parameters->setObject("BrightnessMilliNits", milliNits);
            setProperty("IODisplayParameters", parameters);
        }
        OSSafeReleaseNULL(min); OSSafeReleaseNULL(max); OSSafeReleaseNULL(current); OSSafeReleaseNULL(minMilli); OSSafeReleaseNULL(maxMilli);
        OSSafeReleaseNULL(currentMilli); OSSafeReleaseNULL(brightness); OSSafeReleaseNULL(milliNits); OSSafeReleaseNULL(parameters);
    }
    void publishCalibration() {
        const int32_t table[] = {(int32_t)(kMinNits << 16), (int32_t)(kMidNits << 16), (int32_t)(kMaxNits << 16)};
        if (OSData *marketing = OSData::withBytes(table, sizeof table)) {setProperty("backlight-marketing-table", marketing); marketing->release();}
        if (OSData *value = OSData::withBytes(&table[2], sizeof table[2])) {setProperty("LmaxProduct", value); value->release();}
        const struct {const char *key; uint32_t nits;} products[] = {{"LminProduct", kMinNits}, {"LmidProduct", kMidNits}};
        for (const auto &product : products)
            if (OSNumber *value = OSNumber::withNumber(product.nits, 32)) {setProperty(product.key, value); value->release();}
        OSDictionary *calibration = OSDictionary::withCapacity(6);
        if (!calibration) return;
        const struct {const char *key; uint32_t nits;} fields[] = {{"lMinProduct", kMinNits}, {"lMidProduct", kMidNits}, {"lMaxProduct", kMaxNits},
                                                                   {"lMinPanel", kMinNits}, {"lMidPanel", kMidNits}, {"lMaxPanel", kMaxNits}};
        for (const auto &field : fields)
            if (OSNumber *number = OSNumber::withNumber((uint64_t)field.nits << 16, 32)) {calibration->setObject(field.key, number); number->release();}
        setProperty("backlight-calibration-parameters", calibration);
        calibration->release();
    }
public:
    // See sheng's AppleARMBacklight.cpp: CoreBrightness takes the service for the built-in display only when it conforms to
    // AppleARMBacklight, and backboardd's sandbox allows the brightness keys on that class (plus the NativeSandboxGrantProcess grant).
    static inline const OSMetaClass *gAppleClass = nullptr;
    static inline bool gImpersonating = false;
    static inline FuxiBacklight *volatile gInstance = nullptr;
    bool impersonate() {
        const OSSymbol *name = OSSymbol::withCString("AppleARMBacklight");
        gAppleClass = name ? OSMetaClass::getMetaClassWithName(name) : nullptr;
        OSSafeReleaseNULL(name);
        if (!gAppleClass) return false;
        __atomic_store_n(&gImpersonating, true, __ATOMIC_RELEASE);
        return true;
    }
    bool startBacklight() {
        loop = IOWorkLoop::workLoop();
        fade = IOTimerEventSource::timerEventSource(this, &FuxiBacklight::fadeStep);
        request = IOTimerEventSource::timerEventSource(this, &FuxiBacklight::requestFired);
        retry = IOTimerEventSource::timerEventSource(this, &FuxiBacklight::retryFired);
        sleepPower = IOTimerEventSource::timerEventSource(this, &FuxiBacklight::sleepPowerFired);
        wakeProbe = IOTimerEventSource::timerEventSource(this, &FuxiBacklight::wakeProbeFired);
        ladder = IOTimerEventSource::timerEventSource(this, &FuxiBacklight::ladderFired);
        if (!loop || !fade || !request || !retry || !sleepPower || !wakeProbe || !ladder || loop->addEventSource(fade) ||
            loop->addEventSource(request) || loop->addEventSource(retry) || loop->addEventSource(sleepPower) ||
            loop->addEventSource(wakeProbe) || loop->addEventSource(ladder)) return false;
        // The panel's level cannot be read back here: start from the middle of the normal range (the first request moves it).
        level = to = kMaxLevel / 2;
        uint32_t control = 1;
        PE_parse_boot_argn("backlight-control", &control, sizeof control);
        const bool impersonated = control == 1 && impersonate();
        if (impersonated) {
            setProperty("NativeSandboxGrantProcess", "backboardd");
            setProperty("backlight-control", true);
            const uint8_t force = 1;
            if (OSData *data = OSData::withBytes(&force, sizeof force)) {
                setProperty("force-brightness-control", data);
                data->release();
            }
        }
        publishCalibration();
        publish(level);
        const uint64_t bootTs = mach_continuous_time();
        __atomic_store_n(&gDisplayOnTs, bootTs, __ATOMIC_RELEASE);
        setProperty("displayOnContinuousTimestamp", (unsigned long long)bootTs, 64);
        __atomic_store_n(&gInstance, this, __ATOMIC_RELEASE);
        registerService();
        native_backlight_stats[0] = impersonated ? 4 : 3;
        printf("[fuxi-backlight] published (stage %d, AppleARMBacklight %s)\n", native_backlight_stats[0], impersonated ? "yes" : "no");
        return true;
    }
    void onDisplayPower(bool on) {
        const bool wasOn = __atomic_exchange_n(&gDisplayPowered, on, __ATOMIC_ACQ_REL);
        if (on) {
            if (sleepPower) sleepPower->cancelTimeout();
            fuxi_touch_display_power(true);
            fuxi_sensors_display_power(1);
            if (&fuxi_gnss_display_power) fuxi_gnss_display_power(true);
            fuxi_cpufreq_display_power(true);
            fuxi_power_on_edges = fuxi_power_on_edges + 1;  // a67: open a swap wake-window
            fuxi_gpu_display_power(true);
            // Wake the DVFS governors immediately (same trio as tap-to-wake):
            // the *_display_power legs only manage power domains; without the
            // wake calls the CPU/GPU governors can idle in idlePoll and the
            // first post-wake frames stall (dark panel after power-key ON).
            fuxi_cpufreq_wake();
            fuxi_gpu_dcvs_wake();
            fuxi_wifi_display_power(true);
            uint32_t restore = __atomic_load_n(&gLastLit, __ATOMIC_ACQUIRE);
            if (restore < kWakeFloor) {
                printf("[fuxi-backlight] wake floor raised: 0x%x -> 0x%x\n", restore, kWakeFloor);
                restore = kWakeFloor;
            }
            if (!wasOn || !__atomic_load_n(&gDisplayOnTs, __ATOMIC_ACQUIRE)) {
                const uint64_t wakeTs = mach_continuous_time();
                __atomic_store_n(&gDisplayOnTs, wakeTs, __ATOMIC_RELEASE);
                setProperty("displayOnContinuousTimestamp", (unsigned long long)wakeTs, 64);
            }
            publish(restore);
            __atomic_store_n(&gForceSend, true, __ATOMIC_RELEASE);
            __atomic_store_n(&gRequest, 1ull << 63 | (uint64_t)restore << 16, __ATOMIC_RELEASE);
            __atomic_store_n(&gReqScheduled, true, __ATOMIC_RELEASE);
            request->setTimeoutUS(1);
            if (!wasOn) printf("[fuxi-backlight] display power ON: restoring level 0x%x +governors-woken\n", restore);
            if (!wasOn && ladder) ladder->setTimeoutMS(300);   // a65: sleep-exit ladder after the DBV restore
            if (!wasOn && wakeProbe) {
                censusSwap = native_legacy_swap_accepted_count;
                censusButton = native_buttons_stats[2];
                censusFlips = native_legacy_direct[0];
                uint32_t fc0 = 0;
                censusFc = fuxi_intf1_frame_count(fc0) ? fc0 : 0u;
                censusRestore = restore;
                wakeProbe->setTimeoutMS(2000);
            }
        } else {
            censusButtonOff = native_buttons_stats[2];  // a64: baseline for the next wake census's pre-delta
            fuxi_touch_display_power(false);
            fuxi_sensors_display_power(0);
            if (&fuxi_gnss_display_power) fuxi_gnss_display_power(false);
            // Do not downclock CPU/L3/GPU immediately on DisplayBrightnessFactor=0: keep full clocks until
            // SpringBoard finishes entering powerstate 0 (native_legacy_pm_observed), with a 1500 ms fallback
            // timer so an early wake press never lands in a starved mid-lock window.
            if (sleepPower) sleepPower->setTimeoutMS(1500);
            const uint32_t fadeMs = wasOn ? 185u : 0u;
            __atomic_store_n(&gForceSend, true, __ATOMIC_RELEASE);
            __atomic_store_n(&gRequest, 1ull << 63 | (uint64_t)fadeMs, __ATOMIC_RELEASE);
            __atomic_store_n(&gReqScheduled, true, __ATOMIC_RELEASE);
            request->setTimeoutUS(1);
            if (wasOn) printf("[fuxi-backlight] display power OFF (fade=%ums lastLit=0x%x)\n", fadeMs, __atomic_load_n(&gLastLit, __ATOMIC_ACQUIRE));
        }
    }
    using IOService::copyProperty;
    OSObject *copyDisplayTimestamp() const {
        uint64_t ts = __atomic_load_n(&gDisplayOnTs, __ATOMIC_ACQUIRE);
        if (!ts) {
            ts = mach_continuous_time();
            __atomic_store_n(&gDisplayOnTs, ts, __ATOMIC_RELEASE);
        }
        return OSNumber::withNumber((unsigned long long)ts, 64);
    }
    OSObject *copyProperty(const char *aKey) const override {
        if (aKey && !strcmp(aKey, "displayOnContinuousTimestamp")) return copyDisplayTimestamp();
        return IOService::copyProperty(aKey);
    }
    OSObject *copyProperty(const OSSymbol *aKey) const override {
        if (aKey && !strcmp(aKey->getCStringNoCopy(), "displayOnContinuousTimestamp")) return copyDisplayTimestamp();
        return IOService::copyProperty(aKey);
    }
    static uint32_t levelForNits(int32_t fixed) {
        if (fixed <= 0) return 0;
        const int64_t minFixed = (int64_t)kMinNits << 16;
        const int64_t maxFixed = (int64_t)kMaxNits << 16;
        if (fixed <= minFixed) return kMinLevel;
        if (fixed >= maxFixed) return kMaxLevel;
        const uint32_t t = (uint32_t)(((uint64_t)(fixed - minFixed) << 16) / (uint64_t)(maxFixed - minFixed));
        return curveLevel(t);
    }
    static uint32_t levelForSlider(uint32_t pos) {
        const uint32_t clamped = pos > 0xffffu ? 0xffffu : pos;
        const uint32_t t = (uint32_t)(((uint64_t)clamped * 65536ull + 0x7fffu) / 0xffffu);
        return curveLevel(t);
    }
    IOReturn setProperties(OSObject *properties) override {
        OSDictionary *dictionary = OSDynamicCast(OSDictionary, properties);
        if (!dictionary) return kIOReturnBadArgument;
        // Direct display-power notification from backboardd's CoreBrightness hook (DisplayMode / DisplayBrightnessFactor).
        if (OSNumber *pwr = OSDynamicCast(OSNumber, dictionary->getObject("fuxi-display-power"))) {
            onDisplayPower(pwr->unsigned32BitValue() != 0);
            return kIOReturnSuccess;
        }
        // Pre-lock auto-dim factor (0..65535) from SpringBoard/CoreBrightness DisplayBrightnessFactor:
        // temporarily dims hardware OLED level without mutating gLastLit or Control Center's slider.
        if (OSNumber *dim = OSDynamicCast(OSNumber, dictionary->getObject("fuxi-dim-factor"))) {
            if (!__atomic_load_n(&gDisplayPowered, __ATOMIC_ACQUIRE)) return kIOReturnSuccess;
            uint32_t factor = dim->unsigned32BitValue();
            if (factor > 65535u) factor = 65535u;
            uint32_t base = __atomic_load_n(&gLastLit, __ATOMIC_ACQUIRE);
            if (base < kMinLevel) base = 0x43e;
            uint32_t target = factor >= 65535u ? base : (uint32_t)(((uint64_t)base * factor + 32767ull) / 65535ull);
            if (target < kMinLevel) target = kMinLevel;
            const uint32_t fadeMs = factor >= 65535u ? 120u : 300u;
            __atomic_store_n(&gRequest, 1ull << 63 | (uint64_t)target << 16 | fadeMs, __ATOMIC_RELEASE);
            if (!__atomic_exchange_n(&gReqScheduled, true, __ATOMIC_ACQ_REL)) {
                request->setTimeoutUS(1);
            }
            return kIOReturnSuccess;
        }
        // Bounded CoreBrightness runtime diagnostics from backboardd (capped so serial never floods).
        if (OSString *diag = OSDynamicCast(OSString, dictionary->getObject("fuxi-bl-diag"))) {
            static uint32_t diagCount = 0;
            if (__atomic_fetch_add(&diagCount, 1u, __ATOMIC_RELAXED) < 80u) {
                printf("[fuxi-backlight] diag: %s\n", diag->getCStringNoCopy());
            }
            return kIOReturnSuccess;
        }
        uint32_t goal;
        uint64_t milliseconds = 0;
        const char *source = "";
        // Once backboardd's CoreBrightness hook delivers fuxi-slider, use it as the sole authoritative brightness source so
        // CoreBrightness's lagged/stuck brightness-nits writes never fight the slider before or after lock/wake.
        if (OSNumber *fuxiSlider = OSDynamicCast(OSNumber, dictionary->getObject("fuxi-slider"))) {
            __atomic_store_n(&gSliderAuthoritative, true, __ATOMIC_RELEASE);
            goal = levelForSlider(fuxiSlider->unsigned32BitValue());
            source = " (fuxi-slider)";
            if (!__atomic_load_n(&gDisplayPowered, __ATOMIC_ACQUIRE)) {
                __atomic_store_n(&gDisplayPowered, true, __ATOMIC_RELEASE);
                if (sleepPower) sleepPower->cancelTimeout();
                fuxi_touch_display_power(true);
                fuxi_sensors_display_power(1);
                if (&fuxi_gnss_display_power) fuxi_gnss_display_power(true);
                fuxi_cpufreq_display_power(true);
                fuxi_power_on_edges = fuxi_power_on_edges + 1;  // a67: open a swap wake-window
                fuxi_gpu_display_power(true);
                // Wake the DVFS governors immediately (same trio as tap-to-wake):
                // the *_display_power legs only manage power domains; without the
                // wake calls the CPU/GPU governors can idle in idlePoll and the
                // first post-wake frames stall (dark panel after power-key ON).
                fuxi_cpufreq_wake();
                fuxi_gpu_dcvs_wake();
                fuxi_wifi_display_power(true);
                const uint64_t wakeTs = mach_continuous_time();
                __atomic_store_n(&gDisplayOnTs, wakeTs, __ATOMIC_RELEASE);
                setProperty("displayOnContinuousTimestamp", (unsigned long long)wakeTs, 64);
            }
        } else if (__atomic_load_n(&gSliderAuthoritative, __ATOMIC_ACQUIRE)) {
            return kIOReturnSuccess;
        } else if (OSNumber *nits = OSDynamicCast(OSNumber, dictionary->getObject("brightness-nits"))) {
            goal = levelForNits((int32_t)nits->unsigned32BitValue());
            source = " (nits)";
            if (goal && !__atomic_load_n(&gDisplayPowered, __ATOMIC_ACQUIRE)) onDisplayPower(true);
        } else if (OSNumber *brightness = OSDynamicCast(OSNumber, dictionary->getObject("brightness"))) {
            OSNumber *fadePeriod = OSDynamicCast(OSNumber, dictionary->getObject("FadePeriod"));
            const int32_t requested = (int32_t)brightness->unsigned32BitValue();
            goal = requested < 0 ? 0 : (uint32_t)requested > kMaxLevel ? kMaxLevel : (uint32_t)requested;
            milliseconds = fadePeriod ? ((uint64_t)fadePeriod->unsigned32BitValue() * 1000) >> 16 : 0;
            if (milliseconds > 5000) milliseconds = 5000;
        } else {
            return kIOReturnSuccess;
        }
        // Never allow a stale zero-nit request to blank an awake display; true dark happens via display power OFF.
        const bool powered = __atomic_load_n(&gDisplayPowered, __ATOMIC_ACQUIRE);
        if (goal == 0 && powered) {
            uint32_t keep = __atomic_load_n(&gLastLit, __ATOMIC_ACQUIRE);
            if (keep < kMinLevel) keep = 0x43e;
            publish(keep);
            return kIOReturnSuccess;
        }
        native_backlight_stats[1] = native_backlight_stats[1] + 1;
        const int32_t n = native_backlight_stats[1];
        if (n <= 5 || n % 100 == 0 || goal <= kMinLevel || goal >= kMaxLevel - 16)
            printf("[fuxi-backlight] request #%d level 0x%x fade %llu ms%s\n", n, goal, milliseconds, source);
        if (goal) __atomic_store_n(&gLastLit, goal, __ATOMIC_RELEASE);
        __atomic_store_n(&gRequest, 1ull << 63 | (uint64_t)goal << 16 | milliseconds, __ATOMIC_RELEASE);
        // Coalesce rapid slider updates to one DSI DCS 0x51 write per 16 ms frame (60 Hz).
        if (!__atomic_exchange_n(&gReqScheduled, true, __ATOMIC_ACQ_REL)) {
            request->setTimeoutMS(goal == 0 ? 1 : kStepMs);
        }
        publish(goal ? goal : __atomic_load_n(&gLastLit, __ATOMIC_ACQUIRE));
        return kIOReturnSuccess;
    }
};
#if __has_feature(ptrauth_calls)
FuxiBacklight::MetaClass FuxiBacklight::gMetaClass;
const OSMetaClass * const FuxiBacklight::metaClass = &FuxiBacklight::gMetaClass;
const OSMetaClass * const FuxiBacklight::superClass = &IOService::gMetaClass;
FuxiBacklight::FuxiBacklight(const OSMetaClass *meta) : IOService(meta) {}
FuxiBacklight::~FuxiBacklight() {}
const OSMetaClass *FuxiBacklight::getMetaClass() const
{
    return __atomic_load_n(&gImpersonating, __ATOMIC_ACQUIRE) && gAppleClass ? gAppleClass : &gMetaClass;
}
OSMetaClassConstructorInit(FuxiBacklight, IOService, )
OSDefineDefaultStructors(FuxiBacklight, IOService)
#else
OSDefineMetaClassAndStructors(FuxiBacklight, IOService)
#endif

extern "C" void fuxi_backlight_display_power(bool on) {
    __atomic_store_n(&gDisplayPowered, on, __ATOMIC_RELEASE);
    if (FuxiBacklight *instance = __atomic_load_n(&FuxiBacklight::gInstance, __ATOMIC_ACQUIRE)) {
        instance->onDisplayPower(on);
    }
}

extern "C" void fuxi_backlight_start(void) {
    IODeviceMemory *memory = IODeviceMemory::withRange(kDsi0, 0x1000);
    gDsiMap = memory ? memory->map(kIOMapAnywhere | kIOMapInhibitCache) : nullptr;
    if (memory) memory->release();
    gDsi = gDsiMap ? reinterpret_cast<volatile uint32_t *>(gDsiMap->getVirtualAddress()) : nullptr;
    if (!gDsi) {fail(1, -12); return;}
    native_backlight_stats[0] = 1;
    const uint32_t ctrl = rd(kCtrl), status = rd(kStatus), tpg = rd(kTpgCtrl), intr = rd(kIntCtrl);
    native_backlight_stats[4] = (int32_t)ctrl;
    printf("[fuxi-backlight] DSI0 ctrl=0x%x status=0x%x tpg=0x%x int=0x%x dma_ctrl=0x%x schedule=0x%x\n", ctrl, status, tpg, intr,
           rd(kDmaCtrl), rd(kDmaSchedule));
    if ((ctrl & 5) != 5) {fail(3, (int)ctrl); return;}
    native_backlight_stats[0] = 2;
    FuxiBacklight *backlight = OSTypeAlloc(FuxiBacklight);
    if (!backlight || !backlight->init() || !backlight->attach(IOService::getPlatform()) || !backlight->startBacklight()) {
        if (backlight) backlight->release();
        fail(7, -19); return;
    }
    backlight->release();
}
