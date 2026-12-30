// SPDX-License-Identifier: BSD-2-Clause-Patent
// Xiaomi 13 (fuxi) GOP framebuffer and AppleKeyStore display probe for iOS 27 (24A446).
#include <IOKit/IOPlatformExpert.h>
#include <IOKit/IOBufferMemoryDescriptor.h>
#include <IOKit/IODeviceMemory.h>
#include <IOKit/IODeviceTreeSupport.h>
#include <IOKit/IOLib.h>
#include <IOKit/IOUserClient.h>
#include <libkern/c++/OSMetaClass.h>
#include <libkern/c++/OSSerialize.h>
#include <libkern/c++/OSData.h>
#include <kern/task.h>
#include <kern/thread.h>
#include <sys/proc.h>
#include <pexpert/pexpert.h>
#include <libkern/libkern.h>
#include <string.h>
#include <mach/kmod.h>
#include <machine/machine_routines.h>
#include <QcomUsbScreenshot.h>
extern "C" {
#include <QcomXnuUsbDebug.h>
}
extern "C" unsigned int fuxi_qud_verdict[8];
extern "C" void fuxi_sbu_log(const char *line);  // fuxi(64): SBU rack mirror sink (BootProcessProbe.c), fuse-bounded
extern "C" void fuxi_uart_cmd_poll(void);        // fuxi(64): RX command channel drain + FXRB match (BootProcessProbe.c)
extern "C" void fuxi_panic_hook_install(void);   // fuxi(67): chain panic-string TX onto the SBU mirror (BootProcessProbe.c)

extern "C" kmod_info_t g_kernel_kmod_info;
extern "C" void native_legacy_display_static_init(void) __asm__("__GLOBAL__sub_I_NativeLegacyDisplay.cpp");
extern "C" IOService *native_legacy_display_allocate(void);
extern "C" void native_gop_presenter_static_init(void) __asm__("__GLOBAL__sub_I_NativeGOPPresenter.cpp");
extern "C" IOService *native_gop_presenter_create(void);
extern "C" bool native_gop_gpu_offer(IOService *, void *display, IOMemoryDescriptor *, uint64_t stride, uint32_t width, uint32_t height, uint32_t format);
extern "C" void native_gop_presenter_set_source(IOService *presenter, IOService *nub);
extern "C" int boot_progress_pulse_anchor(uintptr_t, uint64_t, unsigned, unsigned, unsigned);
extern "C" int boot_progress_prepare_scanout(void);
extern "C" void boot_progress_cancel_scanout(void);
extern "C" void boot_progress_stage(const char *);
extern "C" const unsigned native_legacy_request_layout[6];
extern "C" void sheng_software_aes_probe(void);
extern "C" volatile int sheng_software_aes_state;
extern "C" volatile uint32_t native_aes_registered, native_aes_kat_status, native_aes_nonce_key_uses, native_aes_completed;
extern "C" void fuxi_network_stack_probe(void);
extern "C" volatile int fuxi_netstack_state;
extern "C" volatile uint32_t fuxi_netstack_opens, fuxi_netstack_props;
extern "C" void native_keystore_probe(void);
extern "C" void sheng_thermal_probe(void);
extern "C" void sheng_cpufreq_probe(void);
extern "C" void sheng_thermal_level_probe(void);
extern "C" void sheng_gpu_power_probe(void);
extern "C" void fuxi_backlight_display_power(bool on);
extern "C" void fuxi_cpufreq_display_power(bool on);
extern "C" void fuxi_gpu_display_power(bool on);
extern "C" void fuxi_wifi_display_power(bool on);
extern "C" void native_touch_probe(void);
extern "C" void native_hid_input_probe(void);
extern "C" void fuxi_cam_sensor_probe(void);
extern "C" volatile uint32_t native_gpu_power_stage, native_gpu_metal_stage, native_gpu_probe_done;
extern "C" int32_t native_gpu_zap[8];
extern "C" volatile int native_gpu_addon_stage, native_gpu_addon_status;
extern "C" char boot_progress_ext[8][48];
extern "C" kern_return_t OSKextLoadKextWithIdentifier(const char *);
extern "C" volatile uint32_t native_keyevents_stage, native_aks_opens, native_aks_calls;
extern "C" volatile int native_keyevents_status;
extern "C" volatile int sheng_watchdog_policy_status;
extern "C" boolean_t disableConsoleOutput;
extern "C" void proc_name(int pid, char *buf, int size);
extern "C" int proc_selfpid(void);                  // a67: kernel symbol, declared locally
extern "C" volatile uint32_t fuxi_power_on_edges;   // a67: DEFINED in FuxiBacklight.cpp
extern "C" void qcom_usb_debug_set_screenshot_buffer(uint8_t *buffer, size_t bytes);
extern "C" volatile uint32_t native_ufs_dpu_smmu[24];
extern "C" volatile uint32_t native_ufs_dpu_state;
extern "C" volatile uint32_t native_ufs_dpu_check[8];
extern "C" uint32_t native_ufs_dpu_live(unsigned reg);
extern "C" volatile uint32_t native_legacy_direct[14];

// fuxi(173) G6: sticky display-ack witness for screenshot provenance (E-17).
// Latched from the knife-171 flush-witness counters (fw/fbr/fpar = native_
// dpu_direct_info slots 16/18/20) on the [fuxi-snap-io] beat below; read by the
// QUD SCREENSHOT meta emitter (scripts/build-fuxi-usb-debug.py fuxi(173)) so
// every shot self-reports "taken under flips=N, ack=A".
extern "C" volatile uint32_t fuxi_display_ack_seen = 0;
extern "C" volatile uint32_t native_legacy_formats[10];
// fuxi(a68): validate provenance written by the GopFramebuffer driver.
extern "C" volatile uint32_t gFuxiValSite[2];
extern "C" volatile uint32_t gFuxiValDpy[4];
extern "C" volatile uint32_t gFuxiValSrf[2];
extern "C" volatile uint32_t gFuxiValLeg;
extern "C" volatile uint32_t gFuxiValSub;
extern "C" volatile uint32_t gFuxiValSubRaw[4];
extern "C" volatile uint32_t gFuxiValEdrSeen;
extern "C" volatile uint32_t native_dpu_direct_info[24]; // fuxi(171): slots 16..20 = glue flush-witness
extern "C" volatile uint64_t native_legacy_e1_stats[16];
extern "C" volatile uint32_t native_gpu_dcvs[15];
extern "C" volatile uint32_t native_gpu_dcvs_windows[8];
extern "C" volatile uint64_t native_adreno_fence_wake[8];
extern "C" void native_legacy_direct_snapshot(void);
extern "C" volatile uint32_t native_data_persist_state, native_data_persist_header, native_data_write_back;
extern "C" volatile uint64_t native_data_persist_pages, native_data_persist_writes, native_data_persist_syncs,
                             native_data_persist_errors, native_data_persist_first_lba;
extern "C" volatile int native_staged_apps_stage, native_staged_apps_dirs, native_staged_apps_files,
                        native_staged_apps_mib, native_staged_apps_failed, native_staged_apps_error;
extern "C" volatile int native_staged_union_stage, native_staged_union_status,
                        native_ls_store_status, native_gestalt_cache_status;
extern "C" volatile int native_audio_hal_stage, native_audio_hal_status;
extern "C" volatile int native_appsync_lib_stage, native_appsync_lib_status,
                        native_appsync_sb_stage, native_appsync_sb_status;
extern "C" uint32_t cs_text_fixup_parsed, cs_text_fixup_applied;
extern "C" volatile int32_t native_audio_stats[16], native_audio_service[10],
                            native_mic_stats[16], native_mic_capture[8];
#include "ShengAudioAbi.h"
extern "C" const ShengAudioDiag *sheng_audio_diag(void);
extern "C" void native_source_storage_mark_internal(void);
extern "C" void fuxi_stall_diag_tick(unsigned sec);
extern "C" {extern volatile uint32_t native_wifi_stats[29]; extern volatile uint32_t native_wifi_ep[16]; extern volatile uint32_t native_wifi_mhi[16];}
extern "C" volatile uint32_t native_touch_contacts, native_touch_hid_reports, native_touch_irq_stats[4];
extern "C" volatile int native_touch_last_x, native_touch_last_y;
extern "C" volatile int32_t native_haptics_stats[10];

static IOService *pendingLegacyDisplay;
static IOService *activeGOPPresenter, *activeGOPNub;
static IOService *gpuHandoffPresenter;
static IOService *activeLegacyDisplay;
static IOMemoryMap *diagnosticAnchorMapping;
static IOMemoryMap *usbScreenshotMapping;
static IOBufferMemoryDescriptor *usbScreenshotBuffer;
static struct qcom_usb_framebuffer usbScreenshotFb;

static int fuxiUsbScreenshotCapture(void *cookie, uint8_t *rgb, size_t capacity,
                                    uint32_t *width, uint32_t *height) {
    const auto *fb = static_cast<const struct qcom_usb_framebuffer *>(cookie);
    if (!fb || !fb->pixels || !rgb || !width || !height || !fb->width || !fb->height) return 0;
    const size_t rgbBytes = (size_t)fb->width * (size_t)fb->height * 3u;
    if (capacity < rgbBytes || fb->stride < fb->width * 4u ||
        (size_t)fb->height * (size_t)fb->stride > fb->bytes) return 0;
    // When DPU direct scanout is active, copy the live IOSurface into boot memory first.
    native_legacy_direct_snapshot();
    uint8_t *dst = rgb;
    for (uint32_t y = 0; y < fb->height; ++y) {
        const volatile uint8_t *row = fb->pixels + (size_t)y * fb->stride;
        for (uint32_t x = 0; x < fb->width; ++x) {
            const uint8_t b = row[x * 4u + 0u];
            const uint8_t g = row[x * 4u + 1u];
            const uint8_t r = row[x * 4u + 2u];
            *dst++ = r;
            *dst++ = g;
            *dst++ = b;
        }
    }
    *width = fb->width;
    *height = fb->height;
    return 1;
}
static IORegistryEntry *unitScaleChosen;
static bool unitScaleAdded, unitRotationAdded;

static void finishUnitScalePolicy(bool keep) {
    if (unitScaleChosen && !keep) {
        if (unitScaleAdded) unitScaleChosen->removeProperty("display-scale");
        if (unitRotationAdded) unitScaleChosen->removeProperty("display-rotation");
    }
    OSSafeReleaseNULL(unitScaleChosen);
    unitScaleAdded = false;
    unitRotationAdded = false;
}

static bool publishOrMatchWord(IORegistryEntry *entry, const char *key, uint32_t value, bool &added) {
    OSObject *previous = entry->getProperty(key);
    if (previous) {
        OSData *data = OSDynamicCast(OSData, previous);
        uint32_t word = 0;
        if (!data || data->getLength() != sizeof(word)) return false;
        memcpy(&word, data->getBytesNoCopy(), sizeof(word));
        return word == value;
    }
    OSData *data = OSData::withBytes(&value, sizeof(value));
    bool result = data && entry->setProperty(key, data);
    OSSafeReleaseNULL(data);
    added = result;
    return result;
}

extern "C" {
volatile uint32_t native_legacy_stage;
volatile int native_legacy_meta_status = -1;
volatile uint32_t native_legacy_init_result, native_legacy_start_result, native_legacy_probe_match;
volatile uint32_t native_legacy_parent_match, native_legacy_object_size, native_legacy_released;
volatile uint64_t native_legacy_object, native_legacy_nub, native_legacy_workloop;
volatile uint32_t native_legacy_guard_slot;
volatile uint64_t native_legacy_guard_object, native_legacy_guard_caller;
volatile int native_legacy_surface_status = -1;
volatile uint32_t native_legacy_surface_found;
volatile uint64_t native_legacy_video_base, native_legacy_video_bytes;
volatile uint64_t native_legacy_gop_map, native_legacy_gop_virtual, native_legacy_gop_physical, native_legacy_gop_bytes;
volatile uint32_t native_legacy_gop_width, native_legacy_gop_height;
volatile uint32_t native_legacy_registration_calls, native_legacy_properties_length;
volatile uint32_t native_legacy_dt_attached;
volatile int native_legacy_unit_scale_status = -1;
volatile uint32_t native_legacy_unit_scale_calls, native_legacy_chosen_scale, native_legacy_chosen_rotation;
volatile uint32_t native_legacy_pm_stage, native_legacy_pm_calls, native_legacy_pm_callbacks, native_legacy_pm_ordinal;
volatile int native_legacy_pm_status = -1;
volatile uint32_t native_legacy_swap_validation_calls, native_legacy_swap_validation_result, native_legacy_swap_validation_reason;
volatile uint64_t native_legacy_swap_request, native_legacy_swap_surface;
volatile uint32_t native_legacy_transfer_calls;
volatile int native_legacy_transfer_status = -1;
volatile uint64_t native_legacy_transfer_bytes, native_legacy_transfer_request;
volatile uint32_t native_legacy_retirement_calls, native_legacy_retired_generation, native_legacy_presented_generation, native_legacy_retired_frames;
volatile uint64_t native_legacy_retired_current, native_legacy_retired_pending;
char native_legacy_properties[4096];
volatile uint32_t native_legacy_client_calls, native_legacy_client_type;
volatile int native_legacy_client_pid, native_legacy_client_status = -1;
volatile uint64_t native_legacy_client_task, native_legacy_client_object;
char native_legacy_client_class[64];
volatile uint32_t native_legacy_gpu_fallbacks, native_legacy_gpu_last_status;
volatile uint32_t native_legacy_prepare_calls, native_legacy_prepare_reason, native_legacy_prepare_attempts;
volatile uint32_t native_legacy_prepare_failures, native_legacy_prepare_retried, native_legacy_prepare_max_attempts;
volatile uint64_t native_legacy_prepare_wait_us;
// fuxi(177) livelock-suppression gate witnesses: sleeps taken and total ms parked by
// the prepare-gate in native_legacy_prepare_scanout; gap_us is the inter-entry spacing
// observed on the last call, backoff_ms the current escalating hold (0 = healthy pace).
// Constant-init file scope on purpose: no __cxa_guard at prelink stage. Census tail th=/thu=/gap=.
volatile uint32_t native_legacy_prepare_gate_sleeps, native_legacy_prepare_gate_ms;
volatile uint32_t native_legacy_prepare_gate_gap_us, native_legacy_prepare_gate_backoff_ms;
volatile uint64_t native_legacy_prepare_gate_last_us;

static uint64_t probeNowUs(void) {
    uint64_t ns = 0;
    absolutetime_to_nanoseconds(mach_absolute_time(), &ns);
    return ns / 1000;
}

bool native_legacy_prepare_scanout(void) {
    native_legacy_prepare_calls = native_legacy_prepare_calls + 1;
    native_legacy_prepare_reason = 0;
    native_legacy_prepare_attempts = 0;
    if (ml_at_interrupt_context()) { native_legacy_prepare_reason = 1; return false; }
    if (!ml_get_interrupts_enabled()) { native_legacy_prepare_reason = 2; return false; }
    // fuxi(177) livelock-suppression gate. L-rounds hammer this entry every ~0.26 ms
    // (the caller retry loop dies at the instant-fail fence wait between prepare and
    // the single CTL_FLUSH; census154-156: pc slope ~117k/beat, att=1, pu=0, fwc=1).
    // Park INSIDE the wrapper when entry spacing falls below 2 ms so the synchronous
    // caller pays wall time; backoff escalates 2/4/8/16 ms capped, reset at >=50 ms
    // spacing. Healthy 60 Hz swap pacing (16 ms) sits above the gate => zero sleeps
    // in W/F/N shapes. Placed after BOTH interrupt guards => IOSleep-safe by
    // construction. pc keeps counting: slope collapse is the suppression witness.
    {
        const uint64_t gateNow = probeNowUs();
        const uint64_t gateGap = gateNow - native_legacy_prepare_gate_last_us;
        native_legacy_prepare_gate_last_us = gateNow;
        native_legacy_prepare_gate_gap_us =
            gateGap > 0xffffffffu ? 0xffffffffu : (uint32_t)gateGap;
        if (gateGap < 2000) {
            uint32_t hold = native_legacy_prepare_gate_backoff_ms;
            hold = hold ? (hold < 16 ? hold * 2 : 16) : 2;
            native_legacy_prepare_gate_backoff_ms = hold;
            native_legacy_prepare_gate_sleeps = native_legacy_prepare_gate_sleeps + 1;
            native_legacy_prepare_gate_ms = native_legacy_prepare_gate_ms + hold;
            IOSleep(hold);
        } else if (gateGap >= 50000) {
            native_legacy_prepare_gate_backoff_ms = 0;
        }
    }
    const uint64_t began = probeNowUs();
    for (unsigned attempt = 0; attempt < 100; ++attempt) {
        native_legacy_prepare_attempts = attempt + 1;
        if (boot_progress_prepare_scanout()) {
            if (attempt) {
                native_legacy_prepare_retried = native_legacy_prepare_retried + 1;
                native_legacy_prepare_wait_us = native_legacy_prepare_wait_us + (probeNowUs() - began);
                if (attempt + 1 > native_legacy_prepare_max_attempts) native_legacy_prepare_max_attempts = attempt + 1;
            }
            return true;
        }
        IOSleep(1);
    }
    native_legacy_prepare_failures = native_legacy_prepare_failures + 1;
    native_legacy_prepare_wait_us = native_legacy_prepare_wait_us + (probeNowUs() - began);
    native_legacy_prepare_reason = 3;
    boot_progress_cancel_scanout();
    return false;
}

__attribute__((noinline)) void native_legacy_display_checkpoint(void) {
    __asm__ volatile("" ::: "memory");
    if (native_legacy_stage == 10) return;
    IOLog("NativeLegacyDisplay: not published: stage %u meta %d init %u surface %d/%u probe %u start %u dt %u scale %d\n",
          native_legacy_stage, native_legacy_meta_status, native_legacy_init_result, native_legacy_surface_status,
          native_legacy_surface_found, native_legacy_probe_match, native_legacy_start_result, native_legacy_dt_attached,
          native_legacy_unit_scale_status);
    // a13 (12-28): start-failure blind spot. native_legacy_pm_observed is our ONLY
    // in-driver failure marker: the three startDisplay gate exits (phase/bootMapping,
    // PMinit, registerPowerDriver/changePowerStateToPriv) all stamp it, while the
    // Apple IOMobileFramebufferLegacy::start() bail leaves calls=0 untouched. Printing
    // it here separates {parent-start-false} from {PM gate false} on one ride, zero
    // GFB surgery. pm_calls=0 + pm_stage=0 => carrier = Apple parent start (payload
    // generation); pm_stage=1 status=0xe00002c5 => bootMapping/primary/phase gate.
    IOLog("NativeLegacyDisplay: pm receipt stage=%u status=0x%x calls=%u callbacks=%u ordinal=%u parent=%d released=%u\n",
          native_legacy_pm_stage, (unsigned)native_legacy_pm_status, native_legacy_pm_calls,
          native_legacy_pm_callbacks, native_legacy_pm_ordinal, native_legacy_parent_match,
          native_legacy_released);
}
__attribute__((noinline)) void native_legacy_gop_mapping_checkpoint(void) { __asm__ volatile("" ::: "memory"); }
__attribute__((noinline)) void native_legacy_client_checkpoint(void) { __asm__ volatile("" ::: "memory"); }

static void fuxiSwapRunScreenEdge(bool on);  // fuxi(a55): screen-edge census, defined with the breaker block

void native_legacy_pm_observed(unsigned stage, IOReturn status, unsigned long ordinal) {
    native_legacy_pm_stage = stage;
    native_legacy_pm_status = status;
    native_legacy_pm_ordinal = (uint32_t)ordinal;
    native_legacy_pm_calls = native_legacy_pm_calls + 1;
    if (stage == 3) {
        native_legacy_pm_callbacks = native_legacy_pm_callbacks + 1;
        if (status == kIOReturnSuccess) {
            fuxi_backlight_display_power(ordinal != 0);
            fuxi_cpufreq_display_power(ordinal != 0);
            fuxi_gpu_display_power(ordinal != 0);
            fuxi_wifi_display_power(ordinal != 0);
            fuxiSwapRunScreenEdge(ordinal != 0);  // fuxi(a55): screen-edge census (measurement only)
        }
    }
}

__attribute__((noinline)) void native_legacy_swap_validation_checkpoint(bool, unsigned, const void *, const void *) {
    __asm__ volatile("" ::: "memory");
}

// a67 KNIFE-A: accepted-swap submitter identity census. native_legacy_swap_validation_observed
// runs on the SUBMITTING thread (the GFB validateSwap override calls this hook synchronously),
// so proc_selfpid/proc_name here names exactly who drew each frame. A capped dict keyed by
// pid+comm accumulates per-process totals; the in/out split against the latest display ON edge
// (fuxi_power_on_edges, 200-swap window) answers the a66 headline question: WHO presents on a
// power-key wake. Printing rides the FB wake-probe beat, never this hot path.
struct FuxiSwapWho { int pid; char comm[20]; uint64_t n; };
extern "C" {
FuxiSwapWho fuxi_swap_who[24];
uint32_t fuxi_swap_who_count;
uint64_t fuxi_swap_in_win, fuxi_swap_out_win;
}
static uint32_t gSwapWinSeen;
static uint64_t gSwapWinMark;

volatile uint32_t native_legacy_swap_accepted_count, native_legacy_swap_rejected_count, native_legacy_rej_reason;
volatile uint64_t native_legacy_rej_surfaces[4];
volatile uint32_t native_legacy_rej_state[3], native_legacy_rej_options[3], native_legacy_rej_size[2], native_legacy_rej_rects[2][4];
char native_legacy_rej_class[32];
volatile uint64_t native_legacy_rej_surface[7];

void native_legacy_surface_rejected(uint64_t width, uint64_t height, uint32_t format, uint32_t planes, uint64_t stride, uint64_t allocation, uint64_t bytes) {
    native_legacy_rej_surface[0] = width;
    native_legacy_rej_surface[1] = height;
    native_legacy_rej_surface[2] = format;
    native_legacy_rej_surface[3] = planes;
    native_legacy_rej_surface[4] = stride;
    native_legacy_rej_surface[5] = allocation;
    native_legacy_rej_surface[6] = bytes;
}

// fuxi(a53): capped anatomy print budget for rejected swaps (see recordRejectedSwap).
static volatile uint32_t gSwrejPrinted;

static void recordRejectedSwap(unsigned reason, const void *request, const void *surface) {
    const unsigned char *bytes = reinterpret_cast<const unsigned char *>(request);
    if (!bytes) return;
    const unsigned *layout = native_legacy_request_layout;
    native_legacy_rej_reason = reason;
    uint64_t surfaces[4] = {};
    memcpy(surfaces, bytes + layout[5], sizeof(surfaces));
    for (unsigned i = 0; i < 4; ++i) native_legacy_rej_surfaces[i] = surfaces[i];
    for (unsigned i = 0; i < 3; ++i) {
        uint32_t a = 0, b = 0;
        memcpy(&a, bytes + layout[2] + 4 * i, 4);
        memcpy(&b, bytes + layout[3] + 4 * i, 4);
        native_legacy_rej_state[i] = a;
        native_legacy_rej_options[i] = b;
    }
    uint32_t w = 0, h = 0;
    memcpy(&w, bytes + layout[4], 4);
    memcpy(&h, bytes + layout[4] + 4, 4);
    native_legacy_rej_size[0] = w;
    native_legacy_rej_size[1] = h;
    const unsigned rectOffsets[2] = {layout[0], layout[1]};
    for (unsigned r = 0; r < 2; ++r) {
        uint32_t rect[4] = {};
        memcpy(rect, bytes + rectOffsets[r], sizeof(rect));
        for (unsigned i = 0; i < 4; ++i) native_legacy_rej_rects[r][i] = rect[i];
    }
    char name[32] = {};
    if (surface) {
        const OSObject *object = reinterpret_cast<const OSObject *>(surface);
        const OSMetaClass *meta = object->getMetaClass();
        const char *cls = meta ? meta->getClassName() : nullptr;
        if (cls) strlcpy(name, cls, sizeof(name));
    }
    memcpy(native_legacy_rej_class, name, sizeof(name));
    // fuxi(a53) rejection anatomy: reason-3 rejections never named WHICH leg of the
    // validateSwap conjunction failed (continuation-18 forensic gap; a52 autopsy:
    // 7140/7140 rejections all reason 3 after t=141s, 125/s flat). Print the named
    // geometry (both rects, layer masks, options words, request dims, surface class)
    // for the FIRST 12 rejections of this boot only (ONSET-line caller family; the cap
    // is a bound: 12 lines/boot, storm at 125/s still pays 12 lines once).
    const uint32_t swrejN = gSwrejPrinted;
    if (swrejN < 12u) {
        gSwrejPrinted = swrejN + 1u;
        printf("[fuxi-swrej %u t=%us] reason=%u r0=(%d,%d,%d,%d) r1=(%d,%d,%d,%d) masks=%u,%u,%u opts=%u,%u,%u dims=%ux%u cls=%s site=%u dpy=%ux%u srf=%ux%u legs=0x%x sdp=%ux%u sub=0x%x raw=%x,%x,%x,%x\n",
               swrejN, (unsigned)(probeNowUs() / 1000000ull), reason,
               (int)native_legacy_rej_rects[0][0], (int)native_legacy_rej_rects[0][1],
               (int)native_legacy_rej_rects[0][2], (int)native_legacy_rej_rects[0][3],
               (int)native_legacy_rej_rects[1][0], (int)native_legacy_rej_rects[1][1],
               (int)native_legacy_rej_rects[1][2], (int)native_legacy_rej_rects[1][3],
               (unsigned)native_legacy_rej_state[0], (unsigned)native_legacy_rej_state[1],
               (unsigned)native_legacy_rej_state[2],
               (unsigned)native_legacy_rej_options[0], (unsigned)native_legacy_rej_options[1],
               (unsigned)native_legacy_rej_options[2],
               (unsigned)native_legacy_rej_size[0], (unsigned)native_legacy_rej_size[1],
               (const char *)native_legacy_rej_class,
               (unsigned)gFuxiValSite[0], (unsigned)gFuxiValDpy[0], (unsigned)gFuxiValDpy[1],
               (unsigned)gFuxiValSrf[0], (unsigned)gFuxiValSrf[1],
               (unsigned)gFuxiValLeg, (unsigned)gFuxiValDpy[2], (unsigned)gFuxiValDpy[3],
               (unsigned)gFuxiValSub,
               (unsigned)gFuxiValSubRaw[0], (unsigned)gFuxiValSubRaw[1],
               (unsigned)gFuxiValSubRaw[2], (unsigned)gFuxiValSubRaw[3]);
    }
}

// fuxi(a54): accept-side anatomy of validated swaps. The reject side is known
// (recordRejectedSwap, capped 12); NO face in the era or C101 world ever printed what
// geometry an ACCEPTED swap carried, while both worlds mix accepted swaps with chronic
// reason-3 rejects (a51 self-quiet storm 842, era chronic face). These lines are the
// geometry-allocation knife's decision input (continuation-66): what geometry passes
// validateSwap. Capped 12 lines/boot; reads the same request layout the reject side uses.
static volatile uint32_t gSwaccPrinted;

static void recordAcceptedSwap(const void *request, const void *surface) {
    const unsigned char *bytes = reinterpret_cast<const unsigned char *>(request);
    if (!bytes) return;
    const uint32_t n = gSwaccPrinted;
    if (n >= 12u) return;
    gSwaccPrinted = n + 1u;
    const unsigned *layout = native_legacy_request_layout;
    uint32_t rect0[4] = {}, rect1[4] = {}, dims[2] = {}, opts[2] = {};
    memcpy(rect0, bytes + layout[0], sizeof rect0);
    memcpy(rect1, bytes + layout[1], sizeof rect1);
    memcpy(dims, bytes + layout[4], sizeof dims);
    memcpy(opts, bytes + layout[3], sizeof opts);
    char name[32] = {};
    if (surface) {
        const OSObject *object = reinterpret_cast<const OSObject *>(surface);
        const OSMetaClass *meta = object->getMetaClass();
        const char *cls = meta ? meta->getClassName() : nullptr;
        if (cls) strlcpy(name, cls, sizeof(name));
    }
    printf("[fuxi-swacc %u t=%us] dims=%ux%u r0=(%d,%d,%d,%d) r1=(%d,%d,%d,%d) opts=%u,%u cls=%s site=%u dpy=%ux%u\n",
           n, (unsigned)(probeNowUs() / 1000000ull), (unsigned)dims[0], (unsigned)dims[1],
           (int)rect0[0], (int)rect0[1], (int)rect0[2], (int)rect0[3],
           (int)rect1[0], (int)rect1[1], (int)rect1[2], (int)rect1[3],
           (unsigned)opts[0], (unsigned)opts[1], name,
           (unsigned)gFuxiValSite[1], (unsigned)gFuxiValDpy[2], (unsigned)gFuxiValDpy[3]);
}

#define NATIVE_LEGACY_FRAMES 32
volatile uint32_t native_legacy_frame_count;
volatile uint32_t native_legacy_frame_kind[NATIVE_LEGACY_FRAMES];
volatile uint32_t native_legacy_frame_time[NATIVE_LEGACY_FRAMES];
volatile uint64_t native_legacy_frame_stats[NATIVE_LEGACY_FRAMES][5];
static uint64_t frameEpoch;

void native_legacy_frame_observed(unsigned kind, uint64_t count, uint64_t minx, uint64_t miny, uint64_t maxx, uint64_t maxy) {
    uint32_t n = native_legacy_frame_count;
    uint64_t now, frequency;
    __asm__ volatile("isb\n\tmrs %0, cntpct_el0" : "=r"(now));
    __asm__ volatile("mrs %0, cntfrq_el0" : "=r"(frequency));
    if (!frameEpoch) frameEpoch = now;
    if (n < NATIVE_LEGACY_FRAMES) {
        native_legacy_frame_kind[n] = kind;
        native_legacy_frame_time[n] = frequency ? (uint32_t)((now - frameEpoch) / frequency) : 0;
        native_legacy_frame_stats[n][0] = count;
        native_legacy_frame_stats[n][1] = minx;
        native_legacy_frame_stats[n][2] = miny;
        native_legacy_frame_stats[n][3] = maxx;
        native_legacy_frame_stats[n][4] = maxy;
    }
    native_legacy_frame_count = n + 1;
    if (n < NATIVE_LEGACY_FRAMES)
        printf("[fuxi-fb] frame %u kind %u: %llu lit pixels in (%llu,%llu)-(%llu,%llu)\n", n, kind, count, minx, miny, maxx, maxy);
}

volatile uint32_t native_legacy_frame_colors[8][4];
volatile uint64_t native_legacy_frame_color_counts[8][4], native_legacy_frame_color_other[8];

void native_legacy_frame_colors_observed(const uint32_t *colors, const uint64_t *counts, uint64_t other) {
    uint32_t n = native_legacy_frame_count;
    if (!n || n > 8) return;
    n -= 1;
    for (unsigned i = 0; i < 4; ++i) {
        native_legacy_frame_colors[n][i] = colors[i];
        native_legacy_frame_color_counts[n][i] = counts[i];
    }
    native_legacy_frame_color_other[n] = other;
}

struct SwapEvent { uint64_t submitted, offered, done; uint32_t number; };
static SwapEvent swapEvents[64];
static uint32_t swapEventCount;

void native_legacy_swap_stage(unsigned stage) {
    const uint64_t now = probeNowUs();
    uint32_t total = swapEventCount;
    if (stage == 0) {
        SwapEvent &e = swapEvents[total % 64];
        e = {now, 0, 0, total + 1};
        swapEventCount = total + 1;
        return;
    }
    uint32_t first = total > 64 ? total - 64 : 0;
    for (uint32_t i = first; i < total; ++i) {
        SwapEvent &e = swapEvents[i % 64];
        if (stage == 1 && !e.offered && !e.done) { e.offered = now; return; }
        if (stage == 2 && !e.done) { e.done = now; if (!e.offered) e.offered = now; return; }
    }
}

static volatile uint64_t vsyncEvents[6];
static volatile unsigned vsyncHz;

void native_legacy_vsync_observed(unsigned event, unsigned hz) {
    if (event < 6) vsyncEvents[event] = vsyncEvents[event] + 1;
    vsyncHz = hz;
}

// fuxi(storm-breaker) swap-storm breaker + validateSwap reason census (owner order 12-27).
// Fed ONLY from native_legacy_swap_validation_observed below, the single point where the
// GopFramebuffer validateSwap override reports every verdict (accepted bool + reason ladder
// 0..5; drivers/GopFramebuffer NativeLegacyDisplay.cpp validateSwap tail). Rejections carry
// reasons 1..4 (1=validate gate/prereq, 2=surface slot/mask, 3=rect/geometry, 4=format/bounds);
// 0=full-frame accept and 5=blank-present accept can never enter a rejection run, they are
// histogrammed for ladder completeness. HOT-PATH LAW: no per-event printf (this path fires at
// up to 120/s in storms); counters only. The digest rides the fixed-cadence [fuxi-snap-io]
// census line (sw fields) plus ONE capped console line when a rejection run first crosses
// kSwapStormReportRun events. Constant-init file scope on purpose: no __cxa_guard at prelink.
static constexpr uint64_t kSwapStormBreakerUs = 60000000ull;  // 60 s of contiguous rejects.
// Margin: healthy world-lineage bursts storm at 50-62/s and self-extinguish within 11-23 s
// (t147/t150/t153/t154/t155 census); the corpse sustained a 120/s flat zero-accept run
// >130 s. 60 s sits above every observed self-extinguishing burst => zero false-fire.
static constexpr uint32_t kSwapStormReportRun = 1000u;        // one-shot onset console line.
static volatile uint32_t gSwapReasonRun[6];                   // per-reason count in the current run.
static volatile uint32_t gSwapReasonTotal[6];                 // lifetime reject histogram per reason.
static volatile uint32_t gSwapRejRun;                         // contiguous rejects (accept resets).
static volatile uint64_t gSwapRejRunStartUs;                  // first reject of the current run.
static volatile uint32_t gSwapStormRunSec;                    // deepest run reached, seconds.
static volatile uint32_t gSwapRunAccBefore;                   // accepts seen when the run started.
static volatile uint32_t gSwapRunRejFirst, gSwapRunRejLast;   // reject-total range spanning the run.
static volatile bool gSwapStormReported;                      // one-shot cap for the onset line.
// fuxi(a55): screen-lit census. The lit state rides the digest (lit=); rejects seen while
// the panel is off (offrej=) and the off-seconds inside the current run (off=) are
// MEASURED ONLY. They must NOT gate the breaker: the a52 corpse storm can run behind an
// auto-locked panel (gating would blind exactly the body this breaker exists to read),
// and a54's lock-transition burst (569 rejects in 4 s) self-extinguishes far inside the
// 60 s margin, so the threshold already absorbs healthy off-bursts. Freezing the storm
// clock while off waits for off= data; owner decides then.
static volatile uint32_t gSwapRejWhileOff;       // lifetime rejects seen with panel off
static volatile uint64_t gSwapRejOffSinceUs;     // nonzero while the panel is currently off
static volatile uint64_t gSwapRejOffAccUs;       // lifetime off-seconds (never reset)
static volatile uint64_t gSwapRunOffAccStartUs;  // off-accum snapshot when the run began

// fuxi(a55): PM screen-edge census. Called from native_legacy_pm_observed on every
// stage-3 success, so the edge is the same signal the backlight/cpufreq/gpu/wifi power
// hooks ride (power ON/OFF 7/7 in the a54 ride => edge detection is live).
static void fuxiSwapRunScreenEdge(bool on) {
    const uint64_t now = probeNowUs();
    if (on) {
        if (gSwapRejOffSinceUs) {
            gSwapRejOffAccUs = gSwapRejOffAccUs + (now - gSwapRejOffSinceUs);
            gSwapRejOffSinceUs = 0;
        }
    } else if (!gSwapRejOffSinceUs) {
        gSwapRejOffSinceUs = now;
    }
}

// Off-seconds inside the current reject run (0 between runs; snapshot math keeps the
// global clock monotonic and run-scoped reporting honest).
static uint64_t fuxiSwapRunOffUs(uint64_t now) {
    const uint64_t live = gSwapRejOffAccUs + (gSwapRejOffSinceUs ? now - gSwapRejOffSinceUs : 0);
    return live > gSwapRunOffAccStartUs ? live - gSwapRunOffAccStartUs : 0;
}

// Flush the full scene to the console/QUD face BEFORE detonating: fuxi_panic_hook_install
// chains the panic string onto the SBU mirror only, so the QUD collector log must capture
// the histogram block while kprintf still runs. All state is per-boot file statics; a
// re-boot resets everything (no cross-boot globals).
static void fuxiSwapStormBreakerFire(uint64_t now) {
    const volatile uint32_t *d = native_legacy_direct;
    const uint32_t runSec = (uint32_t)((now - gSwapRejRunStartUs) / 1000000ull);
    const uint32_t bootSec = (uint32_t)(now / 1000000ull);
    const uint32_t offSec = (uint32_t)(fuxiSwapRunOffUs(now) / 1000000ull);  // fuxi(a55) census
    char pbuf[384];
    printf("[fuxi-swapstorm t=%us] BREAKER-FIRE %us of contiguous rejects (limit %us) run=%u lit=%u off=%us - panic follows\n",
           bootSec, runSec, (uint32_t)(kSwapStormBreakerUs / 1000000ull), (uint32_t)gSwapRejRun,
           (unsigned)(native_legacy_pm_ordinal != 0), offSec);
    snprintf(pbuf, sizeof pbuf, "[fuxi-swapstorm] hist-run  r0..r5=%x/%x/%x/%x/%x/%x | run=%u rej-total=%u acc-total=%u\n",
             (unsigned)gSwapReasonRun[0], (unsigned)gSwapReasonRun[1], (unsigned)gSwapReasonRun[2],
             (unsigned)gSwapReasonRun[3], (unsigned)gSwapReasonRun[4], (unsigned)gSwapReasonRun[5],
             (unsigned)gSwapRejRun, (unsigned)native_legacy_swap_rejected_count,
             (unsigned)native_legacy_swap_accepted_count);
    printf("%s", pbuf);
    snprintf(pbuf, sizeof pbuf, "[fuxi-swapstorm] hist-life r0..r5=%x/%x/%x/%x/%x/%x | deepest-run=%us\n",
             (unsigned)gSwapReasonTotal[0], (unsigned)gSwapReasonTotal[1], (unsigned)gSwapReasonTotal[2],
             (unsigned)gSwapReasonTotal[3], (unsigned)gSwapReasonTotal[4], (unsigned)gSwapReasonTotal[5],
             (unsigned)gSwapStormRunSec);
    printf("%s", pbuf);
    snprintf(pbuf, sizeof pbuf, "[fuxi-swapstorm] ids acc-before-run=%u reject-number-range=%u..%u\n",
             (unsigned)gSwapRunAccBefore, (unsigned)gSwapRunRejFirst, (unsigned)gSwapRunRejLast);
    printf("%s", pbuf);
    snprintf(pbuf, sizeof pbuf, "[fuxi-swapstorm] dpu flips=%u fence=%u(max=%uus to=%u slow=%u) | gate177 th=%u thu=%ums gap=%uus | prepare=%u last-rej reason=%u site=%u dpy=%ux%u srf=%ux%u\n",
             (unsigned)d[0], (unsigned)d[9], (unsigned)d[11], (unsigned)d[12], (unsigned)d[13],
             (unsigned)native_legacy_prepare_gate_sleeps, (unsigned)native_legacy_prepare_gate_ms,
             (unsigned)native_legacy_prepare_gate_gap_us, (unsigned)native_legacy_prepare_calls,
             (unsigned)native_legacy_swap_validation_reason,
             (unsigned)gFuxiValSite[0], (unsigned)gFuxiValDpy[0], (unsigned)gFuxiValDpy[1],
             (unsigned)gFuxiValSrf[0], (unsigned)gFuxiValSrf[1]);
    printf("%s", pbuf);
    snprintf(pbuf, sizeof pbuf,
             "SWAP-STORM-BREAKER t=%us run=%u/%us rej=%u acc=%u hist=%x/%x/%x/%x/%x/%x flips=%u fence to=%u max=%uus gate th=%u thu=%u lit=%u off=%us site=%u dpy=%ux%u",
             bootSec, (unsigned)gSwapRejRun, runSec, (unsigned)native_legacy_swap_rejected_count,
             (unsigned)native_legacy_swap_accepted_count,
             (unsigned)gSwapReasonTotal[0], (unsigned)gSwapReasonTotal[1], (unsigned)gSwapReasonTotal[2],
             (unsigned)gSwapReasonTotal[3], (unsigned)gSwapReasonTotal[4], (unsigned)gSwapReasonTotal[5],
             (unsigned)d[0], (unsigned)d[12], (unsigned)d[11],
             (unsigned)native_legacy_prepare_gate_sleeps, (unsigned)native_legacy_prepare_gate_ms,
             (unsigned)(native_legacy_pm_ordinal != 0), offSec,
             (unsigned)gFuxiValSite[0], (unsigned)gFuxiValDpy[0], (unsigned)gFuxiValDpy[1]);
    // Let the console ring drain into the QUD collector before detonating. IOSleep is only
    // lawful off interrupt context; the verdict path is a synchronous caller (the fuxi(177)
    // gate parks in the same family), so this normally sleeps. panic() itself is lawful in
    // either context.
    if (!ml_at_interrupt_context()) IOSleep(80);
    panic("%s", pbuf);
}

void native_legacy_swap_validation_observed(bool accepted, unsigned reason, const void *request, const void *surface) {
    if (accepted) native_legacy_swap_stage(0);
    if (accepted) {
        native_legacy_swap_accepted_count = native_legacy_swap_accepted_count + 1;
        recordAcceptedSwap(request, surface);
        // a67 KNIFE-A: name the submitter + wake-window classification.
        {
            int pid = proc_selfpid();
            char nm[20];
            nm[0] = '\0';
            proc_name(pid, nm, sizeof(nm));
            uint32_t si = 0, sn = fuxi_swap_who_count;
            for (; si < sn; si++) {
                if (fuxi_swap_who[si].pid == pid && strncmp(fuxi_swap_who[si].comm, nm, 20) == 0) {
                    fuxi_swap_who[si].n = fuxi_swap_who[si].n + 1;
                    break;
                }
            }
            if (si == sn && sn < 24) {
                fuxi_swap_who[sn].pid = pid;
                strncpy(fuxi_swap_who[sn].comm, nm, 20);
                fuxi_swap_who[sn].n = 1;
                fuxi_swap_who_count = sn + 1;
            }
            if (fuxi_power_on_edges != gSwapWinSeen) {
                gSwapWinSeen = fuxi_power_on_edges;
                gSwapWinMark = native_legacy_swap_accepted_count;
            }
            if (native_legacy_swap_accepted_count - gSwapWinMark <= 200) {
                fuxi_swap_in_win = fuxi_swap_in_win + 1;
            } else {
                fuxi_swap_out_win = fuxi_swap_out_win + 1;
            }
        }
    }
    else { native_legacy_swap_rejected_count = native_legacy_swap_rejected_count + 1; recordRejectedSwap(reason, request, surface); }
    native_legacy_swap_validation_calls = native_legacy_swap_validation_calls + 1;
    native_legacy_swap_validation_result = accepted;
    native_legacy_swap_validation_reason = reason;
    native_legacy_swap_request = (uintptr_t)request;
    native_legacy_swap_surface = (uintptr_t)surface;
    // Storm bookkeeping (see block above). Only verdicts reported here count: the fuxi(177)
    // prepare-wrapper interrupt-context bails (native_legacy_prepare_scanout reasons 1/2)
    // never reach validateSwap and therefore never touch these counters.
    {
        const uint64_t now = probeNowUs();
        if (accepted) {
            for (unsigned i = 0; i < 6; ++i) gSwapReasonRun[i] = 0;
            gSwapRejRun = 0;
            gSwapRejRunStartUs = 0;
        } else {
            if (reason < 6) gSwapReasonTotal[reason] = gSwapReasonTotal[reason] + 1;
            if (native_legacy_pm_ordinal == 0) gSwapRejWhileOff = gSwapRejWhileOff + 1;  // fuxi(a55) census
            if (!gSwapRejRun) {  // new contiguous run
                gSwapRejRunStartUs = now;
                gSwapRunAccBefore = native_legacy_swap_accepted_count;
                gSwapRunRejFirst = native_legacy_swap_rejected_count;
                gSwapRunOffAccStartUs = gSwapRejOffAccUs + (gSwapRejOffSinceUs ? now - gSwapRejOffSinceUs : 0);  // fuxi(a55)
                for (unsigned i = 0; i < 6; ++i) gSwapReasonRun[i] = 0;
            }
            gSwapRejRun = gSwapRejRun + 1;
            if (reason < 6) gSwapReasonRun[reason] = gSwapReasonRun[reason] + 1;
            gSwapRunRejLast = native_legacy_swap_rejected_count;
            const uint32_t runSec = (uint32_t)((now - gSwapRejRunStartUs) / 1000000ull);
            if (runSec > gSwapStormRunSec) gSwapStormRunSec = runSec;
            if (!gSwapStormReported && gSwapRejRun >= kSwapStormReportRun) {
                gSwapStormReported = true;  // one-shot cap: never re-fires this boot
                char sbuf[224];
                snprintf(sbuf, sizeof sbuf,
                         "[fuxi-swapstorm t=%us] ONSET run=%u sec=%u acc-before-run=%u hist-run=%x/%x/%x/%x/%x/%x lit=%u off=%us\n",
                         (unsigned)(now / 1000000ull), (unsigned)gSwapRejRun, runSec,
                         (unsigned)gSwapRunAccBefore,
                         (unsigned)gSwapReasonRun[0], (unsigned)gSwapReasonRun[1], (unsigned)gSwapReasonRun[2],
                         (unsigned)gSwapReasonRun[3], (unsigned)gSwapReasonRun[4], (unsigned)gSwapReasonRun[5],
                         (unsigned)(native_legacy_pm_ordinal != 0),
                         (unsigned)(fuxiSwapRunOffUs(now) / 1000000ull));
                printf("%s", sbuf);
            }
            // Breaker arming gate: only runs that BEGIN after the first accepted swap of this
            // boot. Bring-up canvases legitimately storm before the first accept (the autopsy
            // ids ~115-124 family) and pre-first-swap pathologies are a different disease with
            // a different signature; they must not produce this panic.
            if (gSwapRunAccBefore != 0 && now - gSwapRejRunStartUs >= kSwapStormBreakerUs)
                fuxiSwapStormBreakerFire(now);
        }
    }
    native_legacy_swap_validation_checkpoint(accepted, reason, request, surface);
}

volatile uint64_t native_legacy_copy_n, native_legacy_copy_last, native_legacy_copy_max, native_legacy_copy_sum, native_legacy_copy_bytes_last, native_legacy_copy_bytes_sum;

void native_legacy_copy_timing_observed(uint64_t ticks, uint64_t bytes) {
    native_legacy_copy_bytes_last = bytes;
    native_legacy_copy_bytes_sum = native_legacy_copy_bytes_sum + bytes;
    native_legacy_copy_n = native_legacy_copy_n + 1;
    native_legacy_copy_last = ticks;
    native_legacy_copy_sum = native_legacy_copy_sum + ticks;
    if (ticks > native_legacy_copy_max) native_legacy_copy_max = ticks;
    if (native_legacy_copy_n <= 32) {
        uint64_t frequency;
        __asm__ volatile("mrs %0, cntfrq_el0" : "=r"(frequency));
        printf("[fuxi-fb] copy %u: %llu bytes in %llu us\n", (unsigned)native_legacy_copy_n, bytes, frequency ? ticks * 1000000 / frequency : 0);
    }
}

__attribute__((noinline)) void native_legacy_transfer_observed(IOReturn status, const void *request, uint64_t bytes) {
    native_legacy_transfer_calls = native_legacy_transfer_calls + 1;
    if (status == kIOReturnSuccess) native_legacy_swap_stage(2);
    native_legacy_transfer_status = status;
    native_legacy_transfer_request = (uintptr_t)request;
    native_legacy_transfer_bytes = bytes;
    if (status != kIOReturnSuccess) {
        char message[120];
        snprintf(message, sizeof(message), "DISPLAY COPY FAILED status=%08x prepare=%u tries=%u",
                 (unsigned)status, native_legacy_prepare_reason, native_legacy_prepare_attempts);
        boot_progress_stage(message);
    }
}

bool native_legacy_gpu_offer(void *display, IOMemoryDescriptor *memory, uint64_t stride, uint32_t width, uint32_t height, uint32_t format) {
    return gpuHandoffPresenter && native_gop_gpu_offer(gpuHandoffPresenter, display, memory, stride, width, height, format);
}

void native_legacy_gpu_fallback_observed(int status) {
    native_legacy_gpu_last_status = (uint32_t)status;
    native_legacy_gpu_fallbacks = native_legacy_gpu_fallbacks + 1;
}

__attribute__((noinline)) void native_legacy_retirement_observed(IOService *display) {
    const unsigned char *bytes = reinterpret_cast<const unsigned char *>(display);
    uint64_t current = 0, pending = 0;
    memcpy(&current, bytes + 6720, 8);
    memcpy(&pending, bytes + 6728, 8);
    native_legacy_retired_current = current;
    native_legacy_retired_pending = pending;
    native_legacy_retirement_calls = native_legacy_retirement_calls + 1;
}

void native_legacy_registration_observed(IOService *display) {
    native_legacy_registration_calls = native_legacy_registration_calls + 1;
    OSSerialize *xml = OSSerialize::withCapacity(2048);
    if (xml && display->serializeProperties(xml)) {
        unsigned size = xml->getLength();
        if (size >= sizeof(native_legacy_properties)) size = sizeof(native_legacy_properties) - 1;
        memcpy(native_legacy_properties, xml->text(), size);
        native_legacy_properties[size] = 0;
        native_legacy_properties_length = size;
    }
    OSSafeReleaseNULL(xml);
}

void native_legacy_client_enter(task_t task, uint32_t type) {
    native_legacy_client_calls = native_legacy_client_calls + 1;
    native_legacy_client_task = (uintptr_t)task;
    native_legacy_client_type = type;
    native_legacy_client_pid = task ? proc_pid((proc_t)get_bsdtask_info(task)) : 0;
}

void native_legacy_client_observed(IOReturn status, IOUserClient *client) {
    native_legacy_client_status = status;
    native_legacy_client_object = (uintptr_t)client;
    if (client) strlcpy(native_legacy_client_class, client->getMetaClass()->getClassName(), sizeof(native_legacy_client_class));
    native_legacy_client_checkpoint();
}

__attribute__((noinline)) bool native_legacy_gop_mapping_observed(IOService *object, IOMemoryMap *mapping, uint32_t width, uint32_t height) {
    if ((uintptr_t)object != native_legacy_object) panic("NativeLegacyDisplay: wrong mapping owner");
    native_legacy_gop_map = (uintptr_t)mapping;
    native_legacy_gop_virtual = mapping->getVirtualAddress();
    native_legacy_gop_physical = mapping->getPhysicalAddress();
    native_legacy_gop_bytes = mapping->getLength();
    native_legacy_gop_width = width;
    native_legacy_gop_height = height;
    if (!diagnosticAnchorMapping) {
        PE_Video anchorVideo = {};
        if (!PE_current_console(&anchorVideo) && anchorVideo.v_depth == 32 &&
            anchorVideo.v_rowBytes <= 65536 &&
            anchorVideo.v_width == width && anchorVideo.v_height == height &&
            anchorVideo.v_baseAddr == mapping->getPhysicalAddress() && !anchorVideo.v_rotate) {
            mapping->retain();
            if (boot_progress_pulse_anchor(mapping->getVirtualAddress(), mapping->getLength(), width, height,
                                           (unsigned)anchorVideo.v_rowBytes))
                diagnosticAnchorMapping = mapping;
            else
                mapping->release();
        }
    }
    if (!usbScreenshotMapping) {
        PE_Video shotVideo = {};
        if (!PE_current_console(&shotVideo) && shotVideo.v_depth == 32 &&
            shotVideo.v_rowBytes >= (uint64_t)width * 4 && shotVideo.v_rowBytes <= 65536 &&
            shotVideo.v_width == width && shotVideo.v_height == height &&
            shotVideo.v_baseAddr == mapping->getPhysicalAddress() && !shotVideo.v_rotate) {
            struct qcom_usb_framebuffer fb = {};
            fb.pixels = reinterpret_cast<const volatile uint8_t *>(mapping->getVirtualAddress());
            fb.bytes = mapping->getLength();
            fb.width = width;
            fb.height = height;
            fb.stride = (uint32_t)shotVideo.v_rowBytes;
            fb.format = QCOM_USB_BGRA8888;
            const size_t rgbBytes = (size_t)width * (size_t)height * 3u;
            IOBufferMemoryDescriptor *shotBuf =
                IOBufferMemoryDescriptor::withCapacity(rgbBytes, kIODirectionInOut);
            if (shotBuf && shotBuf->getBytesNoCopy()) {
                qcom_usb_debug_set_screenshot_buffer(
                    reinterpret_cast<uint8_t *>(shotBuf->getBytesNoCopy()), rgbBytes);
                usbScreenshotFb = fb;
                mapping->retain();
                if (qcom_usb_debug_register_screenshot(fuxiUsbScreenshotCapture, &usbScreenshotFb)) {
                    usbScreenshotBuffer = shotBuf;
                    usbScreenshotMapping = mapping;
                    IOLog("[fuxi-usb] registered direct-aware GOP screenshot %ux%u stride=%u (%zu B)\n",
                          width, height, fb.stride, rgbBytes);
                } else {
                    qcom_usb_debug_set_screenshot_buffer(nullptr, 0);
                    usbScreenshotFb = {};
                    mapping->release();
                    shotBuf->release();
                }
            } else if (shotBuf) {
                shotBuf->release();
            }
        }
    }
    native_legacy_gop_mapping_checkpoint();
    unsigned enabled = 3;
    PE_parse_boot_argn("offline-legacy-unit-scale", &enabled, sizeof(enabled));
    if (!enabled) return true;
    native_legacy_unit_scale_calls = native_legacy_unit_scale_calls + 1;
    native_legacy_unit_scale_status = 1;
    unsigned phase = 4;
    PE_parse_boot_argn("offline-legacy-phase", &phase, sizeof(phase));
    PE_Video video = {};
    if (enabled < 1 || enabled > 3 || phase != 4 || unitScaleChosen || PE_current_console(&video) ||
        video.v_width != width || video.v_height != height || video.v_rotate ||
        mapping->getPhysicalAddress() != video.v_baseAddr) return false;
    unitScaleChosen = IORegistryEntry::fromPath("/chosen", gIODTPlane);
    if (!unitScaleChosen || !publishOrMatchWord(unitScaleChosen, "display-scale", enabled, unitScaleAdded) ||
        !publishOrMatchWord(unitScaleChosen, "display-rotation", video.v_rotate, unitRotationAdded)) {
        finishUnitScalePolicy(false);
        return false;
    }
    OSData *scale = OSDynamicCast(OSData, unitScaleChosen->getProperty("display-scale"));
    OSData *rotation = OSDynamicCast(OSData, unitScaleChosen->getProperty("display-rotation"));
    uint32_t actualScale = 0, actualRotation = 0;
    if (!scale || !rotation || scale->getLength() != 4 || rotation->getLength() != 4) {
        finishUnitScalePolicy(false);
        return false;
    }
    memcpy(&actualScale, scale->getBytesNoCopy(), 4);
    memcpy(&actualRotation, rotation->getBytesNoCopy(), 4);
    native_legacy_chosen_scale = actualScale;
    native_legacy_chosen_rotation = actualRotation;
    native_legacy_unit_scale_status = actualScale == enabled && actualRotation == video.v_rotate ? 0 : 2;
    if (native_legacy_unit_scale_status) { finishUnitScalePolicy(false); return false; }
    return true;
}

__attribute__((noreturn, noinline)) void native_legacy_backend_guard(unsigned slot, void *object, void *caller) {
    native_legacy_guard_slot = slot;
    native_legacy_guard_object = (uintptr_t)object;
    native_legacy_guard_caller = (uintptr_t)caller;
    panic("NativeLegacyDisplay: leaf=%u caller=%llx stage=%u PM=%u swap=%u/%u copy=%08x bytes=%llu retire=%u handoff=%u/%u",
          slot, (uint64_t)(uintptr_t)caller, native_legacy_stage, native_legacy_pm_stage,
          native_legacy_swap_validation_result, native_legacy_swap_validation_reason,
          (unsigned)native_legacy_transfer_status, native_legacy_transfer_bytes, native_legacy_retirement_calls,
          native_legacy_prepare_reason, native_legacy_prepare_attempts);
}

void native_legacy_display_probe(void) {
    if (native_legacy_stage) return;
    native_legacy_stage = 1;
    void *handle = OSMetaClass::preModLoad(g_kernel_kmod_info.name);
    if (!handle) { native_legacy_display_checkpoint(); return; }
    native_legacy_display_static_init();
    native_gop_presenter_static_init();
    native_legacy_meta_status = OSMetaClass::postModLoad(handle);
    if (native_legacy_meta_status) { native_legacy_display_checkpoint(); return; }
    PE_Video video = {};
    native_legacy_stage = 2;
    if (PE_current_console(&video) || !video.v_baseAddr || !video.v_width || !video.v_height || video.v_depth != 32 ||
        video.v_rotate || video.v_width > 16384 || video.v_height > 16384 || video.v_rowBytes < video.v_width * 4 ||
        video.v_rowBytes > UINT64_MAX / video.v_height) {
        native_legacy_display_checkpoint();
        return;
    }
    IOService *display = native_legacy_display_allocate();
    native_legacy_object = (uintptr_t)display;
    if (!display) { native_legacy_display_checkpoint(); return; }
    native_legacy_object_size = display->getMetaClass()->getClassSize();
    native_legacy_parent_match = (display->metaCast("IOMobileFramebufferLegacy") && display->metaCast("IOMobileFramebuffer") && display->metaCast("IOService"));
    native_legacy_stage = 3;
    native_legacy_init_result = display->init();
    unsigned phase = 4;
    PE_parse_boot_argn("offline-legacy-phase", &phase, sizeof(phase));
    if (native_legacy_init_result && (phase == 2 || phase == 3 || phase == 4)) {
        pendingLegacyDisplay = display;
        return;
    }
    native_legacy_stage = 7;
    printf("[fuxi-lprd] release-gate site=1 rc=%u surface=%d surf=%u probe=%u start=%u init=%u dtAtt=%u\n",
           (unsigned)display->getRetainCount(), native_legacy_surface_status, native_legacy_surface_found,
           native_legacy_probe_match, native_legacy_start_result, native_legacy_init_result, native_legacy_dt_attached);
    if (display->getRetainCount() <= 1) {
        // AX4 C101 forensics (12-27): the IOMobileFramebufferLegacy dtor chain faults inside
        // ~OSMetaClass teardown when the registry never took ownership (ax3-rooted ride-3:
        // release -> D0Ev -> ~OSMetaClass, far=0x10007). A sole-owner count here proves
        // attach/start never handed the registry a reference: leak the 9592 B object rather
        // than run the poisoned teardown; the display lifetime wanted it alive anyway.
        printf("[fuxi-lprd] sole-owner: skipping teardown, leaking display object\n");
        native_legacy_released = 2;
    } else {
        display->release();
        native_legacy_released = 1;
    }
    native_legacy_stage = 8;
    native_legacy_display_checkpoint();
}

// fuxi(167): [fuxi-dputop] live-register re-read census (display-on series #2, knife-167). READ-ONLY by
// construction: reads ONLY offsets the dpu-direct glue itself proves at init (build-fuxi-legacy-display-27.py
// SSPP discover loop +0x00/+0x14/+0x30, +0x38 opMode write, CTL ring +0x14/+0xf4/+0x12c/+0x18/+0x1c,
// INTF 0x35000 +0x00/+0x284/+0x2b4 + 0x36000 +0x00) = fixer census table k63 §1 (PP world absent k62).
// t144 correction on record: native_dpu_direct_info is an INIT SNAPSHOT, zero hardware liveness (E-16
// family) — this census re-reads the real registers per diag beat. 0xdeadbeef = that page failed to map.
// fuxi(169) RETIRED (t147 carrier): the exploratory prints (0x34800/0x37000), the CTL2/CTL3 rows and the
// INTF rows are REMOVED per fixer k66 §2 runtime whitelist — zero runtime-tense presence proof for those
// blocks, and t146 paid probe-self-crash #3 for exactly one of them (first runtime read of CTL2 top
// 0x17014 -> NoC completion timeout -> SError -> EDL crashdump; owner-visible panel "Reset Type:
// NOC_ERROR"). Census is now the five whitelist lines only; the top-frozen criterion (k66 §5) reads the
// surviving c15000 line, zero new code.
extern "C" vm_offset_t ml_io_map_unmappable(vm_offset_t phys_addr, vm_size_t size, unsigned int flags);
// fuxi(168): BASE CORRECTION (t145 died on beat 2 reading the wrong physical window — panic
// "Unhandled implementation specific error", owner screen capture). The ONLY tree-evidenced MDP window is
// the glue own IODeviceMemory::withRange(0xae01000, 0x8f000) (scripts/build-fuxi-legacy-display-27.py
// L273/299). knife-167 mapped 0x90000000+ — the VALUE of register mdp[0] (MDP version, echoed in the
// [fuxi-dpu] "mdp=" field) mistaken for a base address (register-value-as-base, k63 base clause was
// unevidenced). Every page below now sits inside the glue proven window = zero new physical surface.
static constexpr uint32_t kFuxiMdpPhysBase = 0xae01000u;  // window [0xae01000, 0xae90000) per glue
static volatile uint32_t *gFuxiMdpPages[64];
static bool gFuxiMdpFailed[64];
static bool fuxiMdpRd(unsigned off, uint32_t &out) {
    const unsigned idx = off >> 12;
    if (idx >= 64u || kFuxiMdpPhysBase + (vm_offset_t(idx) << 12) + 0x1000 > 0xae90000u) return false;
    volatile uint32_t *pg = gFuxiMdpPages[idx];
    if (!pg) {
        if (gFuxiMdpFailed[idx]) return false;
        const vm_offset_t va = ml_io_map_unmappable(kFuxiMdpPhysBase + (vm_offset_t(idx) << 12), 0x1000,
                                                    0x7 /* VM_WIMG_IO */);
        if (!va) { gFuxiMdpFailed[idx] = true; return false; }
        pg = gFuxiMdpPages[idx] = reinterpret_cast<volatile uint32_t *>(va);
    }
    out = pg[(off & 0xfff) / 4];
    return true;
}
static uint32_t fuxiMdpVal(unsigned off) {
    uint32_t v = 0;
    return fuxiMdpRd(off, v) ? v : 0xdeadbeefu;
}

// fuxi(a64): INTF1 frame-counter accessor exported to the backlight wake census.
// fc (INTF1 +0x350AC) free-ran at 60.5 Hz through the logo freeze (t154 V1 verdict)
// = panel-side scanout liveness, independent of our own flip accounting
// (native_legacy_direct[0]). The 0x35 page is the SAME page the [fuxi-dputop] beats
// read per cycle since knife-171c (t150/t152/t153+ page-proven alive), so this adds
// no new first-shot page map; fuxiMdpRd's lazy per-page map + failure latch is the
// whole guard.
extern "C" bool fuxi_intf1_frame_count(uint32_t &fc) {
    return fuxiMdpRd(0x350acu, fc);
}
static void fuxiDpuTopLog(unsigned sec) {
    // fuxi(168) sanity gate: run the census only after MDP version (glue mdp[0], value echoed in the
    // [fuxi-dpu] snapshot line as mdp=0x90000000) proves we are pointed at the real register file. Any
    // other value or a failed map disables this census for the whole boot — a wrong base must never
    // read twice (t145: beat 1 returned all-zero, beat 2 re-read faulted the kernel).
    static bool sCensusDisabled = false;
    if (sCensusDisabled) return;
    uint32_t fuxiMdpVer = 0;
    if (!fuxiMdpRd(0x0u, fuxiMdpVer) || fuxiMdpVer != 0x90000000u) {
        sCensusDisabled = true;
        IOLog("[fuxi-dputop t=%us] SANITY-FAIL mdp ver=0x%x want=0x90000000 census disabled for run\n", sec,
              fuxiMdpVer);
        return;
    }
    // kAllPipes[10] full sweep (fixer k63 §1): "the pipe the driver writes" vs "the pipe ABL scans"
    // is only separable with all ten per beat. Fields per SSPP: srcSize+0x00 src0+0x14 opMode+0x38 fmt+0x30.
    // fuxi(173) G2+G4: flip provenance + wall-clock epoch tick on the block
    // header (F-protocol G2/G4). Counters already exist in this image and
    // probeNowUs() is in hand; zero new hardware reads - this is the fixed-
    // beat census line, not the hot path.
    static unsigned sTopPrevFlips = 0;
    const unsigned topFlips = (unsigned)native_legacy_direct[0];
    const unsigned topDFlips = topFlips - sTopPrevFlips;
    sTopPrevFlips = topFlips;
    const unsigned long long topTickMs = (unsigned long long)(probeNowUs() / 1000u);
    IOLog("[fuxi-dputop t=%us] mdp=%x p4000 sz=%x src=%x op=%x fmt=%x p6000 sz=%x src=%x op=%x fmt=%x | flips=%u dflips=%u tick=%llu\n",
          sec, fuxiMdpVal(0x0u),
          fuxiMdpVal(0x4000u), fuxiMdpVal(0x4014u), fuxiMdpVal(0x4038u), fuxiMdpVal(0x4030u),
          fuxiMdpVal(0x6000u), fuxiMdpVal(0x6014u), fuxiMdpVal(0x6038u), fuxiMdpVal(0x6030u),
          topFlips, topDFlips, topTickMs);
    IOLog("[fuxi-dputop t=%us] p8000 sz=%x src=%x op=%x fmt=%x pa000 sz=%x src=%x op=%x fmt=%x\n",
          sec,
          fuxiMdpVal(0x8000u), fuxiMdpVal(0x8014u), fuxiMdpVal(0x8038u), fuxiMdpVal(0x8030u),
          fuxiMdpVal(0xa000u), fuxiMdpVal(0xa014u), fuxiMdpVal(0xa038u), fuxiMdpVal(0xa030u));
    IOLog("[fuxi-dputop t=%us] p24000 sz=%x src=%x op=%x fmt=%x p26000 sz=%x src=%x op=%x fmt=%x\n",
          sec,
          fuxiMdpVal(0x24000u), fuxiMdpVal(0x24014u), fuxiMdpVal(0x24038u), fuxiMdpVal(0x24030u),
          fuxiMdpVal(0x26000u), fuxiMdpVal(0x26014u), fuxiMdpVal(0x26038u), fuxiMdpVal(0x26030u));
    IOLog("[fuxi-dputop t=%us] p28000 sz=%x src=%x op=%x fmt=%x p2a000 sz=%x src=%x op=%x fmt=%x p2c000 sz=%x src=%x op=%x fmt=%x\n",
          sec,
          fuxiMdpVal(0x28000u), fuxiMdpVal(0x28014u), fuxiMdpVal(0x28038u), fuxiMdpVal(0x28030u),
          fuxiMdpVal(0x2a000u), fuxiMdpVal(0x2a014u), fuxiMdpVal(0x2a038u), fuxiMdpVal(0x2a030u),
          fuxiMdpVal(0x2c000u), fuxiMdpVal(0x2c014u), fuxiMdpVal(0x2c038u), fuxiMdpVal(0x2c030u));
    IOLog("[fuxi-dputop t=%us] p2e000 sz=%x src=%x op=%x fmt=%x | c15000 top=%x f4=%x pact=%x fl=%x st=%x c16000 top=%x f4=%x pact=%x fl=%x st=%x intf00=%x tear=%x auto=%x enR=%x fc=%x lc=%x tlc=%x\n",
          sec,
          fuxiMdpVal(0x2e000u), fuxiMdpVal(0x2e014u), fuxiMdpVal(0x2e038u), fuxiMdpVal(0x2e030u),
          fuxiMdpVal(0x15014u), fuxiMdpVal(0x150f4u), fuxiMdpVal(0x1512cu), fuxiMdpVal(0x15018u), fuxiMdpVal(0x1501cu),
          fuxiMdpVal(0x16014u), fuxiMdpVal(0x160f4u), fuxiMdpVal(0x1612cu), fuxiMdpVal(0x16018u), fuxiMdpVal(0x1601cu),
          fuxiMdpVal(0x35000u), // fuxi(171) intf00 per-beat (retired ransom)
          // fuxi(175) INTF pair (tear/auto): PROVEN STATIC CONFIG at t153 R1
          // (one unique tuple tear=1 auto=80000001 across all beats while panel
          // verifiably scanning). Same 4K page
          // as intf00 - page proven ALIVE at runtime per-beat since knife-171c (t150/t152/
          // t153, 50 beats this ride, zero faults); supersedes the k66 caution-removal for
          // the 0x35 page only.
          // Tree blessing: glue init reads the SAME offsets intf1Tear/intf1Auto
          // (build-fuxi-legacy-display-27.py). No backend exists on this line
          // (frameCounter consumers are dead code: ShengDpu9Backend.cpp is comment-only,
          // gDpuBackendOps set only in Test harnesses), so register reads are the ONLY
          // retirement/liveness window.
          fuxiMdpVal(0x35284u), fuxiMdpVal(0x352b4u),
          // fuxi(176) INTF counter quad (enR/fc/lc @ +0xA8/0xAC/0xB0, tlc @ +0x2B0):
          // the liveness RE-SCOUT after R1 went negative. Offset anchors = mainline
          // dpu_hw_intf.h (INTF_FRAME_LINE_COUNT_EN 0x0A8 / FRAME_COUNT 0x0AC /
          // LINE_COUNT 0x0B0) + tear-line-count candidate 0x2B0. In-tree grep (scout
          // seat ses_d4e7379f7ffegW4SyJmcDRys7C + chair recheck): ZERO definitions
          // and ZERO writes of 0x0A8 anywhere in glue/kit/GopFramebuffer trees =
          // unknown-value READS whose safety is carried by page pedigree (0x35 page
          // alive t148/150/152/153). Strictly READ-ONLY: the 0x350A8 enable-write
          // stays reserved as a separate policy knife (t155, V2a branch). Fork table
          // V1-V3 in knife175/T153-VERDICT-AND-T154.md sec.8.
          fuxiMdpVal(0x350a8u), fuxiMdpVal(0x350acu), fuxiMdpVal(0x350b0u),
          fuxiMdpVal(0x352b0u));
    // fuxi(171) ransom retired to census: t148 shipped ransom35000 v=0 (one-shot latch,
    // 0x35000 block ALIVE). The read is promoted to a per-beat intf00 field on the
    // c-line above (fixer T148 verdict 4). 0x36000 stays unread - its ransom is a
    // separate pre-ruled knife and never rides along.
}

static void fuxiDpuDiagLog(unsigned sec) {
    const volatile uint32_t *u = native_ufs_dpu_smmu;
    const volatile uint32_t *c = native_ufs_dpu_check;
    const volatile uint32_t *h = native_dpu_direct_info;
    const volatile uint32_t *d = native_legacy_direct;
    const volatile uint32_t *f = native_legacy_formats;
    IOLog("[fuxi-dpu t=%us] smmu=0x%x info=0x%x s0=0x%x(smr=%x s2cr=%x cbar=%x sctlr=%x fsr=%x) chk=%x/%x fsr=%x->%x far=%x%08x fsynr=%x w=%uus live=%x/%x\n",
          sec, native_ufs_dpu_state, u[0], u[4], u[5], u[6], u[7], u[9], u[22],
          c[0], c[1], c[2], c[3], c[5], c[4], c[6], c[7],
          native_ufs_dpu_live(0), native_ufs_dpu_live(1));
    IOLog("[fuxi-dpu t=%us] hw=0x%x mdp=0x%x pipes=%u(0x%x,0x%x) mask=0x%x ctl=0x%x top=0x%x intfA=0x%x pipeA=0x%x boot=0x%x/%u sz=0x%x fmt=0x%x intf1=%x self=%uus\n",
          sec, h[0], h[1], h[2], h[3], h[4], h[5], h[6], h[7], h[8], h[9], h[10], h[11], h[12], h[13], h[14], h[15]);
    IOLog("[fuxi-dpu t=%us] flips=%u map=%u fail=%u late=%u max=%uus avg=%uus drop=%u fb=%u boot=%u fence=%u(max=%uus to=%u slow=%u) | fmt bgra=%u bga=%u rgha=%u rej=%u(0x%x) dir=%u g8=%u g16=%u c8=%u c16=%u\n",
          sec, d[0], d[1], d[2], d[3], d[4], d[0] ? d[5] / d[0] : 0u, d[6], d[7], d[8],
          d[9], d[11], d[12], d[13],
          f[0], f[1], f[2], f[3], f[4], f[5], f[6], f[7], f[8], f[9]);
    fuxiDpuTopLog(sec);
    IOLog("[fuxi-data t=%us] persist st=%u hdr=%u wb=%u lba=%llu pages=%llu wr=%llu sync=%llu err=%llu | union=%d/%d ls=%d gestalt=%d | staged st=%d dirs=%d files=%d mib=%d fail=%d err=%d\n",
          sec, native_data_persist_state, native_data_persist_header, native_data_write_back,
          (unsigned long long)native_data_persist_first_lba, (unsigned long long)native_data_persist_pages,
          (unsigned long long)native_data_persist_writes, (unsigned long long)native_data_persist_syncs,
          (unsigned long long)native_data_persist_errors,
          native_staged_union_stage, native_staged_union_status,
          native_ls_store_status, native_gestalt_cache_status,
          native_staged_apps_stage, native_staged_apps_dirs, native_staged_apps_files,
          native_staged_apps_mib, native_staged_apps_failed, native_staged_apps_error);
}

static void fuxiLogIokitBusy(unsigned sec, bool &quietReported) {
    IOService *root = IOService::getServiceRoot();
    const UInt32 busy = root ? root->getBusyState() : 0;
    if (!busy) {
        if (!quietReported) {
            quietReported = true;
            printf("[fuxi-iokit t=%us] quiet (busy=0) aes=%d(reg=%u kat=%u nonce=%u ops=%u) netstack=%d(open=%u prop=%u)\n",
                   sec, sheng_software_aes_state, native_aes_registered,
                   native_aes_kat_status, native_aes_nonce_key_uses, native_aes_completed,
                   fuxi_netstack_state, fuxi_netstack_opens, fuxi_netstack_props);
        }
        return;
    }
    quietReported = false;
    char line[384];
    snprintf(line, sizeof(line), "[fuxi-iokit t=%us] busy=%u aes=%d(reg=%u kat=%u)",
             sec, (unsigned)busy, sheng_software_aes_state,
             native_aes_registered, native_aes_kat_status);
    /* fuxi(70): the recursive registry walk is REMOVED (causal test).
     * t28/t29/t30 last words were the pre-iokit-pulse position and t31
     * localized the stall-diag wedge inside fuxiLogIokitBusy at r=2 with
     * a demonstrably alive kernel; the recursive iterateOver holds the
     * registry lock across a full plane walk right in the kext-matching
     * storm window. Root busy count above is all this report needs. */
    printf("%s\n", line);
}

// fuxi(64): per-stage mirror pulse with device time. t23/t25 scan-alone deaths went silent
// BETWEEN probe ticks, where the rack mirror sees nothing because every glue-loop stage is
// printf-only (console/QUD face). One short line per stage over the mirror; whichever pulse
// is missing when the stream dies names the stage that ate the thread (fuxiLogIokitBusy's
// IOKit registry walk and the native_legacy_direct MMIO reads are the wedge suspects).
static void fuxiRoundPulse(unsigned round, unsigned sec, const char *stage) {
    char pb[64];
    snprintf(pb, sizeof pb, "[frd r=%u t=%us s=%s]\n", round, sec, stage);
    fuxi_sbu_log(pb);
}

extern "C" unsigned fuxi_uart_cmd_stats(unsigned *rx_total, unsigned *arm);  // fuxi(106/107)

// fuxi(64): dedicated uart command thread. The scan thread is the known victim of the
// mid-boot wedges (t23/t25: probe stream dies, trap never fires), so the FXRB pullback
// and the kernel-liveness heartbeat must NOT ride it. 200 ms poll (knife 66: t27 lost all but 2 bytes of a 35B burst to the
// 2 s window; START_READ arms expire at stale-timescale, so the poll interval
// IS the arm coverage): FXRB lands within ~1 s;
// the [fx-hb] line every ~30 s distinguishes "kernel alive, scan dead" from total death.
static void fuxiUartCmdThread(void *, wait_result_t) {
    unsigned ucmd_rx = 0;  // fuxi(106): heartbeat telemetry scratch
    thread_set_thread_name(current_thread(), "fuxi-uart-cmd");
    fuxi_panic_hook_install();  // earliest thread with a stable context; t<20s panics stay uncaptured
    IOSleep(5000);
    for (unsigned round = 0;; ++round) {
        fuxi_uart_cmd_poll();
        if ((round % 3000) == 2999) {	/* knife-108: 10 ms ticks keep 30 s hb */
            char hb[80];
            unsigned ucmd_arm = 0;  /* fuxi(107): S-engine arm bit */
            /* fuxi(106): dual-face + telemetry (sbu state, RX total). The old
             * heartbeat was SBU-only = invisible on the mbp QUD face.
             * fuxi(110): arm/rx args were swapped and the r= divisor missed
             * the knife-108 tick change (150 -> 3000). */
            unsigned ucmd_st = fuxi_uart_cmd_stats(&ucmd_rx, &ucmd_arm);
            snprintf(hb, sizeof hb, "[fx-hb r=%u] st=%u arm=%u rx=%u\n",
                     round / 3000u, ucmd_st, ucmd_arm, ucmd_rx);
            printf("%s", hb);
            fuxi_sbu_log(hb);
        }
        IOSleep(10);	/* knife-108: 200 ms left coverage holes (t112) */
    }
    thread_terminate(current_thread());
}

static void fuxiStallDiagThread(void *, wait_result_t) {
    thread_set_thread_name(current_thread(), "fuxi-stall-diag");
    unsigned interval = 10;
    const bool customInterval = PE_parse_boot_argn("stall-diag", &interval, sizeof(interval));
    if (!interval) thread_terminate(current_thread());
    if (interval < 5) interval = 5;
    if (interval > 60) interval = 60;
    IOSleep(35000);
    unsigned sec = 35;
    bool quietReported = false;
    // Sample every 10 s during initial boot bring-up (first 6 rounds), then relax to 30 s in steady state.
    for (unsigned round = 0; ; ++round) {
        if (!customInterval && round == 6) interval = 30;
        fuxiLogIokitBusy(sec, quietReported);
        fuxiRoundPulse(round, sec, "iokit");
        fuxi_stall_diag_tick(sec);
        fuxiRoundPulse(round, sec, "tick");
        // fuxi probe: WiFi bring-up state (WifiProbe.cpp stats/endpoint/MHI words, layouts documented there).
        printf("[fuxi-wifi t=%us] st=%d link=%x id=%x ms=%u | ep=%d %x %x | mhi=%d %x %x %x %x %x %x %x\n", sec,
               (int)native_wifi_stats[0], native_wifi_stats[13], native_wifi_stats[15], native_wifi_stats[16],
               (int)native_wifi_ep[0], native_wifi_ep[2], native_wifi_ep[3],
               (int)native_wifi_mhi[0], native_wifi_mhi[1], native_wifi_mhi[3], native_wifi_mhi[4], native_wifi_mhi[5],
               native_wifi_mhi[6], native_wifi_mhi[7], native_wifi_mhi[8]);
        fuxiRoundPulse(round, sec, "wifi");
        const volatile uint32_t *d = native_legacy_direct;
        // fuxi(163): prepare-call census rides this fixed 30 s line (hot-path print
        // discipline, patch-lessons): pc=calls pr=last-reason att=last-call-attempts (renamed fuxi(171): attempts, not an event)
        // pf=failures pu=total-wait-us. Reason codes: 0=attempt-0 pass (stub-true),
        // 1=interrupt-context bail, 2=interrupts-disabled bail.
// fuxi(171) witness tail fw/fwc/fbr/ftar/fpar: glue writes slots 16..20 at every
// CTL_FLUSH write (last value, count, immediate 0x18/0x14/0x12c readbacks).
        // fuxi(storm-breaker) sw digest: accepts, rejects, current contiguous reject run
        // (events/seconds) and lifetime reject histogram r0..r5 (hex). Counters maintained in
        // native_legacy_swap_validation_observed; zero hot-path printing (hot-path law).
        // fuxi(a61): this 42-spec fmt deterministically tripped the kernel
        // os_log cmd-section assert (log_encode.c:120 log_fits_cmd -> brk;
        // a43/a45/a60 died 2-of-2 at stallDiag+1212). Split into three lines
        // of <=18 specs. Verdict tokens kept verbatim; the [fuxi-snap-io]
        // tag stays on the flips/fence line so the classification tuple
        // (flips= fence= max= to= slow=) still greps as one line.
        printf("[fuxi-snap-io t=%us] touch n=%u raw=(%d,%d) hid=%u irq=%u/%u | dpu flips=%u fence=%u(max=%uus to=%u slow=%u) | edr=%u\n",
               sec, native_touch_contacts, native_touch_last_x, native_touch_last_y,
               native_touch_hid_reports, native_touch_irq_stats[1], native_touch_irq_stats[2],
               d[0], d[9], d[11], d[12], d[13], (unsigned)gFuxiValEdrSeen);
        printf("[fuxi-snap-pc t=%us] pc=%u pr=%u att=%u pf=%u pu=%uus | hap=%d(%d/%d) | fw=%x fwc=%u fbr=%x ftar=%x fpar=%x tick=%llu th=%u thu=%u gap=%u\n",
               sec,
               native_legacy_prepare_calls, native_legacy_prepare_reason,
               native_legacy_prepare_attempts, native_legacy_prepare_failures,
               (unsigned)native_legacy_prepare_wait_us,
               (int)native_haptics_stats[0], (int)native_haptics_stats[6], (int)native_haptics_stats[8],
               native_dpu_direct_info[16], native_dpu_direct_info[17], native_dpu_direct_info[18],
               native_dpu_direct_info[19], native_dpu_direct_info[20],
               (unsigned long long)(probeNowUs() / 1000u),
               native_legacy_prepare_gate_sleeps, native_legacy_prepare_gate_ms,
               native_legacy_prepare_gate_gap_us);
        printf("[fuxi-snap-sw t=%us] acc=%u rej=%u run=%u/%us lit=%u ofrej=%u off=%us swh=%x/%x/%x/%x/%x/%x\n",
               sec,
               (unsigned)native_legacy_swap_accepted_count, (unsigned)native_legacy_swap_rejected_count,
               (unsigned)gSwapRejRun, (unsigned)gSwapStormRunSec,
               (unsigned)(native_legacy_pm_ordinal != 0), (unsigned)gSwapRejWhileOff,
               (unsigned)(fuxiSwapRunOffUs(probeNowUs()) / 1000000ull),
               (unsigned)gSwapReasonTotal[0], (unsigned)gSwapReasonTotal[1], (unsigned)gSwapReasonTotal[2],
               (unsigned)gSwapReasonTotal[3], (unsigned)gSwapReasonTotal[4], (unsigned)gSwapReasonTotal[5]);
        // fuxi(173) G6: latch the sticky ack witness from the flush-witness
        // counters just reported (slots 16/18/20 = fw/fbr/fpar; values already
        // in hand above; one store per beat, zero new sources).
        if (native_dpu_direct_info[16] || native_dpu_direct_info[18] ||
            native_dpu_direct_info[20])
            fuxi_display_ack_seen = 1;
        fuxiRoundPulse(round, sec, "io");
        {
            char gbuf[224];
            snprintf(gbuf, sizeof gbuf,
                     "[fuxi-snap-gpu t=%us] dcvs L%u chg=%u err=%u busy=%u%% tb=%u wb=%u max=%uus@%uM | latch late=%u max=%uus avg=%uus fb=%u | e1 q=%llu fb=%llu cont=%llu/%lluus irq=%llu to=%llu | gq=%llu/%llu/%llu",
                     sec,
                     native_gpu_dcvs[1], native_gpu_dcvs[2], native_gpu_dcvs[3], native_gpu_dcvs[4],
                     native_gpu_dcvs[13], native_gpu_dcvs[14],
                     native_gpu_dcvs_windows[4], native_gpu_dcvs_windows[5],
                     d[3], d[4], d[0] ? d[5] / d[0] : 0u, d[7],
                     (unsigned long long)native_legacy_e1_stats[1], (unsigned long long)native_legacy_e1_stats[5],
                     (unsigned long long)native_legacy_e1_stats[6], (unsigned long long)native_legacy_e1_stats[8],
                     (unsigned long long)native_legacy_e1_stats[12], (unsigned long long)native_legacy_e1_stats[13],
                     (unsigned long long)native_adreno_fence_wake[0], (unsigned long long)native_adreno_fence_wake[1],
                     (unsigned long long)native_adreno_fence_wake[2]);
            printf("%s\n", gbuf);
        }
        fuxiRoundPulse(round, sec, "gpu");
        {
            const ShengAudioDiag *dg = sheng_audio_diag();
            char abuf[256];
            snprintf(abuf, sizeof abuf,
                     "[fuxi-audio t=%us] hal_mnt=%d/%d fixup=%u/%u appsync=%d/%d,%d/%d | stage=%d amps=%#x svc=%d(o=%d m=%d) | mic=%d(id=%#x cap=%d/%d pk=%d) | hal(ld=%u wr=%u vol=%u/%u clk=%u)",
                     sec, native_audio_hal_stage, native_audio_hal_status,
                     cs_text_fixup_parsed, cs_text_fixup_applied,
                     native_appsync_lib_stage, native_appsync_lib_status,
                     native_appsync_sb_stage, native_appsync_sb_status,
                     (int)native_audio_stats[0], (unsigned)native_audio_stats[6],
                     (int)native_audio_service[0], (int)native_audio_service[1], (int)native_audio_service[5],
                     (int)native_mic_stats[0], (unsigned)native_mic_stats[9],
                     (int)native_mic_capture[0], (int)native_mic_capture[3], (int)native_mic_capture[5],
                     dg ? (unsigned)dg->loads : 0u, dg ? (unsigned)dg->writes : 0u,
                     dg ? (unsigned)dg->volume_milli : 0u, dg ? (unsigned)dg->volume_sets : 0u,
                     dg ? (unsigned)dg->host_clock : 0u);
            printf("%s\n", abuf);
        }
        fuxiRoundPulse(round, sec, "audio");
        IOSleep(interval * 1000u);
        sec += interval;
    }
    thread_terminate(current_thread());
}

static void fuxiDpuDiagThread(void *, wait_result_t) {
    thread_set_thread_name(current_thread(), "fuxi-dpu-diag");
    // fuxi(162): the 3-shot schedule ended at t=105 and hid every post-flip pipe state;
    // 5s first report then 70 s cadence through t=1405 (same line format, sec field only).
    static constexpr unsigned kFirstDelayMs = 5000, kCadenceMs = 70000;
    unsigned elapsed = 0;
    for (;;) {
        const unsigned stepMs = elapsed == 0 ? kFirstDelayMs : kCadenceMs;
        IOSleep(stepMs);
        elapsed += stepMs / 1000u;
        fuxiDpuDiagLog(elapsed);
        if (elapsed >= 1400u) break;
    }
    thread_terminate(current_thread());
}

// Boot HUD (condensed from the gpu-hud=1 overlay removed in 3bd7215): draws directly onto the
// mapped GOP framebuffer, the one channel proven visible pre-transfer on this panel. Used to
// tell "diag thread dead", "text console renders elsewhere", and "buffer not scanned" apart.
// Compact 5x7 ASCII glyph table (columns, LSB = top row) for ASCII 0x20..0x5F (lowercase folds to upper).
static const uint8_t kHudFont5x7[64][5] = {
    {0x00,0x00,0x00,0x00,0x00}, // ' '
    {0x00,0x00,0x5f,0x00,0x00}, // '!'
    {0x00,0x07,0x00,0x07,0x00}, // '"'
    {0x14,0x7f,0x14,0x7f,0x14}, // '#'
    {0x24,0x2a,0x7f,0x2a,0x12}, // '$'
    {0x23,0x13,0x08,0x64,0x62}, // '%'
    {0x36,0x49,0x55,0x22,0x50}, // '&'
    {0x00,0x05,0x03,0x00,0x00}, // '''
    {0x00,0x1c,0x22,0x41,0x00}, // '('
    {0x00,0x41,0x22,0x1c,0x00}, // ')'
    {0x14,0x08,0x3e,0x08,0x14}, // '*'
    {0x08,0x08,0x3e,0x08,0x08}, // '+'
    {0x00,0x50,0x30,0x00,0x00}, // ','
    {0x08,0x08,0x08,0x08,0x08}, // '-'
    {0x00,0x60,0x60,0x00,0x00}, // '.'
    {0x20,0x10,0x08,0x04,0x02}, // '/'
    {0x3e,0x51,0x49,0x45,0x3e}, // '0'
    {0x00,0x42,0x7f,0x40,0x00}, // '1'
    {0x42,0x61,0x51,0x49,0x46}, // '2'
    {0x21,0x41,0x45,0x4b,0x31}, // '3'
    {0x18,0x14,0x12,0x7f,0x10}, // '4'
    {0x27,0x45,0x45,0x45,0x39}, // '5'
    {0x3c,0x4a,0x49,0x49,0x30}, // '6'
    {0x01,0x71,0x09,0x05,0x03}, // '7'
    {0x36,0x49,0x49,0x49,0x36}, // '8'
    {0x06,0x49,0x49,0x29,0x1e}, // '9'
    {0x00,0x36,0x36,0x00,0x00}, // ':'
    {0x00,0x56,0x36,0x00,0x00}, // ';'
    {0x08,0x14,0x22,0x41,0x00}, // '<'
    {0x14,0x14,0x14,0x14,0x14}, // '='
    {0x00,0x41,0x22,0x14,0x08}, // '>'
    {0x02,0x01,0x51,0x09,0x06}, // '?'
    {0x32,0x49,0x79,0x41,0x3e}, // '@'
    {0x7e,0x11,0x11,0x11,0x7e}, // 'A'
    {0x7f,0x49,0x49,0x49,0x36}, // 'B'
    {0x3e,0x41,0x41,0x41,0x22}, // 'C'
    {0x7f,0x41,0x41,0x22,0x1c}, // 'D'
    {0x7f,0x49,0x49,0x49,0x41}, // 'E'
    {0x7f,0x09,0x09,0x09,0x01}, // 'F'
    {0x3e,0x41,0x49,0x49,0x7a}, // 'G'
    {0x7f,0x08,0x08,0x08,0x7f}, // 'H'
    {0x00,0x41,0x7f,0x41,0x00}, // 'I'
    {0x20,0x40,0x41,0x3f,0x01}, // 'J'
    {0x7f,0x08,0x14,0x22,0x41}, // 'K'
    {0x7f,0x40,0x40,0x40,0x40}, // 'L'
    {0x7f,0x02,0x0c,0x02,0x7f}, // 'M'
    {0x7f,0x04,0x08,0x10,0x7f}, // 'N'
    {0x3e,0x41,0x41,0x41,0x3e}, // 'O'
    {0x7f,0x09,0x09,0x09,0x06}, // 'P'
    {0x3e,0x41,0x51,0x21,0x5e}, // 'Q'
    {0x7f,0x09,0x19,0x29,0x46}, // 'R'
    {0x46,0x49,0x49,0x49,0x31}, // 'S'
    {0x01,0x01,0x7f,0x01,0x01}, // 'T'
    {0x3f,0x40,0x40,0x40,0x3f}, // 'U'
    {0x1f,0x20,0x40,0x20,0x1f}, // 'V'
    {0x3f,0x40,0x38,0x40,0x3f}, // 'W'
    {0x63,0x14,0x08,0x14,0x63}, // 'X'
    {0x07,0x08,0x70,0x08,0x07}, // 'Y'
    {0x61,0x51,0x49,0x45,0x43}, // 'Z'
    {0x00,0x7f,0x41,0x41,0x00}, // '['
    {0x02,0x04,0x08,0x10,0x20}, // '\'
    {0x00,0x41,0x41,0x7f,0x00}, // ']'
    {0x04,0x02,0x01,0x02,0x04}, // '^'
    {0x40,0x40,0x40,0x40,0x40}, // '_'
};

static void fuxiHudPutLine(uint8_t *fb, uint64_t fbBytes, uint32_t width, uint32_t height, uint32_t rowBytes,
                           uint32_t y0, const char *text, uint32_t fg, uint32_t bg) {
    const uint32_t scale = 2;
    const uint32_t bandH = 8 * scale;
    if (y0 + bandH > height) return;
    for (uint32_t dy = 0; dy < bandH; ++dy) {
        const uint64_t off = (uint64_t)(y0 + dy) * rowBytes;
        if (off + (uint64_t)width * 4 > fbBytes) return;
        uint32_t *dst = reinterpret_cast<uint32_t *>(fb + off);
        for (uint32_t x = 0; x < width; ++x) dst[x] = bg;
    }
    uint32_t x0 = 12;
    for (unsigned idx = 0; text[idx] && x0 + 6 * scale <= width; ++idx, x0 += 6 * scale) {
        unsigned char c = static_cast<unsigned char>(text[idx]);
        if (c >= 'a' && c <= 'z') c = static_cast<unsigned char>(c - 'a' + 'A');
        if (c < 0x20 || c > 0x5f) c = '?';
        const uint8_t *glyph = kHudFont5x7[c - 0x20];
        for (uint32_t col = 0; col < 5; ++col) {
            const uint8_t bits = glyph[col];
            for (uint32_t row = 0; row < 7; ++row) {
                if (!((bits >> row) & 1)) continue;
                for (uint32_t sy = 0; sy < scale; ++sy) {
                    const uint64_t off = (uint64_t)(y0 + row * scale + sy) * rowBytes + (uint64_t)(x0 + col * scale) * 4;
                    if (off + scale * 4 > fbBytes) continue;
                    uint32_t *dst = reinterpret_cast<uint32_t *>(fb + off);
                    for (uint32_t sx = 0; sx < scale; ++sx) dst[sx] = fg;
                }
            }
        }
    }
}

// ---- Screen console -------------------------------------------------------------
// The console stream is teed into fuxi_console_tap_*() from the three USB-tee seams in
// patches/xnu/fuxi-qcom-usb-debug.patch (batch console_write, kprintf qcom_usb_tee,
// console_write_unbuffered) plus both consdebug_putc variants in printf.c. Bytes land in a
// lock-free ring; fuxiDisplayDiagThread scrolls them straight onto the live GOP scanout
// buffer. The PE video-console text sink is unused on purpose: its base still points at the
// ABL splash region, not at the buffer the DPU scans (proven by the boot-hud run where only
// direct framebuffer writes were visible). PE_kputc itself is SECURITY_READ_ONLY_LATE and
// cannot be swapped at runtime.
// The ring, head and tap bodies live in osfmk/kern/printf.c (patched kernel core) so the
// RELEASE fileset reference link resolves them; the probe is a read-only consumer.
extern "C" char fuxi_tap_ring[8192];
extern "C" volatile int fuxi_tap_head;

// AH knife (owner 12-27): the grid is height-bound, not buffer-bound. Panel/GOP is
// 1080x2400 (canvas=1206x2622 physical=1080x2400) and row pitch is 16 px (bandH 8*2).
// Console origin moves 40 -> 8 with the status pair retired, so fully-on-screen rows
// are (2400 - 8 - 16)/16 + 1 = 149 (last band 2376..2392; the 8 px residue is the
// integer remainder of the 16 px pitch at y=8, not a margin policy). The old cap of
// 128 rows from y=40 ended at 2088, leaving 312 px (19.5 rows) dead at the bottom.
#define FUXI_ROWS 149
#define FUXI_COLS 96
static char fuxi_rows[FUXI_ROWS * (FUXI_COLS + 1)];
static unsigned fuxi_row_count;
static char fuxi_partial[FUXI_COLS + 1];
static unsigned fuxi_partial_len;
static unsigned fuxi_tap_used;
static IOMemoryMap *fuxiFallbackGopMap; // a14: fallback boot-GOP canvas map (diagnostic, never released)

static void fuxiConsolePushLine(const char *line) {
    if (fuxi_row_count == FUXI_ROWS) {
        memmove(&fuxi_rows[0], &fuxi_rows[FUXI_COLS + 1], (FUXI_ROWS - 1) * (FUXI_COLS + 1));
        fuxi_row_count = FUXI_ROWS - 1;
    }
    strlcpy(&fuxi_rows[fuxi_row_count * (FUXI_COLS + 1)], line, FUXI_COLS + 1);
    fuxi_row_count++;
}

static void fuxiConsoleConsume(void) {
    unsigned head = (unsigned)fuxi_tap_head;
    if (head - fuxi_tap_used > 8192 - 16) fuxi_tap_used = head - (8192 - 16);
    while (fuxi_tap_used != head) {
        char c = fuxi_tap_ring[fuxi_tap_used % 8192];
        fuxi_tap_used++;
        if (c == '\n' || c == '\r') {
            if (fuxi_partial_len != 0) {
                fuxi_partial[fuxi_partial_len] = 0;
                fuxiConsolePushLine(fuxi_partial);
                fuxi_partial_len = 0;
            }
        } else if ((unsigned char)c >= 32) {
            if (fuxi_partial_len < FUXI_COLS) fuxi_partial[fuxi_partial_len++] = c;
        }
    }
    fuxi_partial[fuxi_partial_len] = 0;
}

static void fuxiDisplayDiagZeroXferRound(unsigned round); // a23 fwd decl (defined after the thread)

static void fuxiDisplayDiagThread(void *, wait_result_t) {
    // Screen console loop: scroll the tee'd console stream onto the live GOP buffer at 10 Hz
    // until userspace takes the display (first transfer) or ~130 s elapse. backboardd's Apple
    // logo overwrites it naturally. screen-log=0 hides console rows; hud (default 0 since the 12-27 cleanup) shows the status rows.
    unsigned screen_log = 1;
    PE_parse_boot_argn("screen-log", &screen_log, sizeof(screen_log));
    // AH knife (owner 12-27): the two pinned top rows retire from panel rendering by
    // default. Pre-handoff pair = FUXI-CONSOLE header + QUD status (y=8/24); post-
    // handoff pair = QUD-V verdict + QUD-S status (y=8/24) redrawn at 10 Hz over the
    // live desktop for the remaining 130 s window. Both pairs are panel-only draws
    // (snprintf -> fuxiHudPutLine, never printf), so the QUD stream is byte-identical
    // by construction. The boot-arg knob stays live: hud=1 restores both verbatim.
    // No boot-args change (frozen era set).
    unsigned hud = 0;
    PE_parse_boot_argn("hud", &hud, sizeof(hud));
    // NOTE: the QUD row below reads through qcom_usb_debug_get_status(), which only fills
    // its struct while its internal lock is held on the master CPU; this renderer is not
    // pinned, so that row is best-effort. The authoritative verdict line is the kernel
    // worker's "QCOM USB WORKER ..." console print.
    printf("[fuxi-screen] console renderer thread up\n");
    // a14 knife (owner 12-28: the panel console must run even while the display wall
    // stands): the canvas globals are filled ONLY by native_legacy_gop_mapping_observed,
    // reached from startHardware() INSIDE Apple's parent start (GFB:3969). On C101 the
    // parent bails first (a13 pm receipt calls=0) so this renderer spun all 1300 ticks
    // at va=0 and the panel stayed blank despite screen-log=1. Map the boot GOP
    // ourselves when the hook has not filled it: kIOMapInhibitCache matches the glue's
    // bootMapping cache shape (mapDeviceMemoryWithIndex, GFB:3959). Healthy generations
    // overwrite these globals with the hook canvas seconds later - same physical range,
    // so early rows simply keep showing and behavior is unchanged there.
    if (!native_legacy_gop_virtual) {
        PE_Video fbVideo = {};
        if (!PE_current_console(&fbVideo) && fbVideo.v_baseAddr && fbVideo.v_width >= 320 &&
            fbVideo.v_height >= 400 && fbVideo.v_depth == 32 && !fbVideo.v_rotate &&
            fbVideo.v_rowBytes >= fbVideo.v_width * 4 && fbVideo.v_rowBytes <= UINT64_MAX / fbVideo.v_height) {
            IODeviceMemory *fbMemory = IODeviceMemory::withRange(fbVideo.v_baseAddr,
                                                                 fbVideo.v_rowBytes * fbVideo.v_height);
            IOMemoryMap *fbMap = fbMemory ? fbMemory->map(kIOMapInhibitCache) : nullptr;
            if (fbMap && fbMap->getVirtualAddress() &&
                fbMap->getPhysicalAddress() == fbVideo.v_baseAddr) {
                native_legacy_gop_virtual = fbMap->getVirtualAddress();
                native_legacy_gop_physical = fbMap->getPhysicalAddress();
                native_legacy_gop_bytes = fbMap->getLength();
                native_legacy_gop_width = (uint32_t)fbVideo.v_width;
                native_legacy_gop_height = (uint32_t)fbVideo.v_height;
                fuxiFallbackGopMap = fbMap; // retained for the renderer's lifetime, diagnostic-only
                printf("[fuxi-screen] fallback GOP canvas va=%llx pa=%llx bytes=%llu %ux%u\n",
                       (unsigned long long)fbMap->getVirtualAddress(),
                       (unsigned long long)fbMap->getPhysicalAddress(),
                       (unsigned long long)fbMap->getLength(),
                       (unsigned)fbVideo.v_width, (unsigned)fbVideo.v_height);
            } else {
                if (fbMap) fbMap->release();
                printf("[fuxi-screen] fallback GOP map failed base=%llx\n",
                       (unsigned long long)fbVideo.v_baseAddr);
            }
            OSSafeReleaseNULL(fbMemory);
        }
    }
    // After the display handover keep drawing (single QUD status row at the top) with
    // hud=1: qcom_usb_debug_init runs in late bsd_init, i.e. after the logo, so the
    // status only becomes meaningful once userspace already owns the screen.
    // a23 knife (owner 12-28: "the screen console freezes at about 129s, drop the
    // limit, keep printing like uart"): the 1300-tick budget is the 12-27 AH-era
    // 130 s deadline. On C101 wall rides the first transfer NEVER comes, so the
    // panel froze on its last frame at t~130 s when this loop fell through and the
    // thread terminated. The loop now runs unbounded (10 Hz, ring-bounded, cheap)
    // and retires ONLY once the panel is actually taken over: with hud=0 we break
    // at the first transfer (yield to userspace, the original design), with hud=1
    // status rows keep drawing forever. The old post-loop zero-xfer rounds move
    // into one-shot ticks 1750/2050 (same t=175 s/205 s, same once-only semantics).
    // No boot-arg delta (frozen args set).
    for (unsigned tick = 0;; ++tick) {
        const uint64_t va = native_legacy_gop_virtual;
        const uint64_t bytes = native_legacy_gop_bytes;
        const uint32_t w = native_legacy_gop_width, h = native_legacy_gop_height;
        uint32_t rb = w * 4;
        PE_Video hv = {};
        if (!PE_current_console(&hv) && hv.v_rowBytes >= rb && hv.v_rowBytes <= 65536) rb = (uint32_t)hv.v_rowBytes;
        if (va && bytes && w >= 320 && h >= 400 && rb >= w * 4) {
            uint8_t *fb = reinterpret_cast<uint8_t *>(static_cast<uintptr_t>(va));
            char line[FUXI_COLS + 1];
            unsigned y = 8;
            if (native_legacy_transfer_calls != 0) {
                // Display already owned by userspace: authoritative QUD verdict stored by
                // the bsd_init worker (race-free), then the live best-effort status row.
                // AH knife: the pair honors the hud knob (default off draws nothing on the
                // panel; the loop keeps ticking so tick-budget behavior and the zero-frame
                // diagnostic rounds below stay exactly as before).
                if (hud == 0) {
                    // a23: panel belongs to userspace from the first transfer on.
                    printf("[fuxi-screen] console renderer retiring at first transfer (t=%us)\n",
                           tick / 10);
                    break;
                }
                if (fuxi_qud_verdict[7] == 0xA5A5u) {
                    snprintf(line, sizeof(line), "QUD-V p=%u e=%u qc=%u dom=%u st=%u dm=%u t6=%x",
                             fuxi_qud_verdict[0], fuxi_qud_verdict[1], fuxi_qud_verdict[2],
                             fuxi_qud_verdict[3], fuxi_qud_verdict[4], fuxi_qud_verdict[5],
                             fuxi_qud_verdict[6]);
                } else {
                    snprintf(line, sizeof(line), "QUD-V pending (worker verdict not stored yet)");
                }
                fuxiHudPutLine(fb, bytes, w, h, rb, 8, line, 0xFF00E0E0u, 0xFF102030u);
                struct qcom_usb_debug_status qud = {};
                qcom_usb_debug_get_status(&qud);
                snprintf(line, sizeof(line), "QUD-S phase=%u err=%u qc=%u dom=%u st=%u dm=%u",
                         qud.phase, qud.error, qud.qcom_result, qud.domain_result,
                         qud.domain_stage, qud.dma_mode);
                fuxiHudPutLine(fb, bytes, w, h, rb, 24, line, 0xFF80C0FFu, 0xFF102030u);
                __asm__ volatile("dsb sy" ::: "memory");
                IOSleep(100);
                continue;
            }
            if (hud != 0) {
                snprintf(line, sizeof(line), "FUXI-CONSOLE T=%us TAPS=%u XFER=%u GOP %ux%u RB=%u",
                         tick / 10, (unsigned)fuxi_tap_head, (unsigned)native_legacy_transfer_calls, w, h, rb);
                fuxiHudPutLine(fb, bytes, w, h, rb, y, line, 0xFFFFFF00u, 0xFF102030u);
                y += 16;
                struct qcom_usb_debug_status qud = {};
                qcom_usb_debug_get_status(&qud);
                snprintf(line, sizeof(line), "QUD phase=%u err=%u qc=%u dom=%u st=%u dm=%u",
                         qud.phase, qud.error, qud.qcom_result, qud.domain_result,
                         qud.domain_stage, qud.dma_mode);
                fuxiHudPutLine(fb, bytes, w, h, rb, y, line, 0xFF00E0E0u, 0xFF102030u);
                y += 16;
            }
            if (screen_log != 0) {
                fuxiConsoleConsume();
                unsigned row = 0;
                while (row < fuxi_row_count && y + row * 16 + 16 <= h) {
                    fuxiHudPutLine(fb, bytes, w, h, rb, y + row * 16, &fuxi_rows[row * (FUXI_COLS + 1)], 0xFFE8E8E8u, 0xFF0A0F18u);
                    ++row;
                }
                if (fuxi_partial_len != 0 && y + row * 16 + 16 <= h)
                    fuxiHudPutLine(fb, bytes, w, h, rb, y + row * 16, fuxi_partial, 0xFFE8E8E8u, 0xFF0A0F18u);
            }
            __asm__ volatile("dsb sy" ::: "memory");
        }
        // a23: former post-loop zero-xfer diagnostic rounds, now one-shot ticks.
        if (tick == 1750) fuxiDisplayDiagZeroXferRound(0);
        if (tick == 2050) fuxiDisplayDiagZeroXferRound(1);
        IOSleep(100);
    }
    // a23: the loop above only exits via the first-transfer retire; the zero-xfer
    // diagnostic rounds now fire in-loop (ticks 1750/2050).
    thread_terminate(current_thread());
}

static void fuxiDisplayDiagZeroXferRound(unsigned round) {
    // a23: one-shot zero-xfer diagnostics (t=45/75 relative to the old deadline
    // model), called from the render loop. Round 0 re-arms the text console once,
    // exactly as the old post-loop tail did. No-op once userspace transferred.
    if (native_legacy_transfer_calls != 0) return;
    const unsigned sec = round == 0 ? 45 : 75;
    if (round == 0) {
        disableConsoleOutput = FALSE;
        PE_initialize_console(nullptr, kPETextMode);
    }
    PE_Video v = {};
    int vrc = PE_current_console(&v);
    printf("\n=== fuxi-display-diag (t=%us, xfer=0) ===\n", sec);
    printf("display: stage=%u meta=%d init=%u surf=%d/%u dt=%u probe=%u start=%u scale=%d\n",
           native_legacy_stage, native_legacy_meta_status, native_legacy_init_result,
           native_legacy_surface_status, native_legacy_surface_found, native_legacy_dt_attached,
           native_legacy_probe_match, native_legacy_start_result, native_legacy_unit_scale_status);
    printf("video: rc=%d base=%llx disp=%lu row=%lu %lux%lu depth=%lu gop=%llx/%llu (%ux%u)\n",
           vrc, (unsigned long long)v.v_baseAddr, (unsigned long)v.v_display, (unsigned long)v.v_rowBytes,
           (unsigned long)v.v_width, (unsigned long)v.v_height, (unsigned long)v.v_depth,
           (unsigned long long)native_legacy_gop_physical, (unsigned long long)native_legacy_gop_bytes,
           native_legacy_gop_width, native_legacy_gop_height);
    printf("aks: stage=%u status=0x%x opens=%u calls=%u | watchdog_policy=%d\n",
           native_keyevents_stage, (unsigned)native_keyevents_status,
           native_aks_opens, native_aks_calls, sheng_watchdog_policy_status);
    printf("gpu: stage=0x%x metal=%u done=%u addon=%d/0x%x zap=%d(%d,%d,%d,%d)\n",
           native_gpu_power_stage, native_gpu_metal_stage, native_gpu_probe_done,
           native_gpu_addon_stage, (unsigned)native_gpu_addon_status,
           native_gpu_zap[0], native_gpu_zap[1], native_gpu_zap[3], native_gpu_zap[5], native_gpu_zap[7]);
    for (unsigned slot = 2; slot < 8; ++slot) {
        if (boot_progress_ext[slot][0]) printf("gpu-row[%u]: %.47s\n", slot, boot_progress_ext[slot]);
    }
}

void native_legacy_display_late_probe(void) {
    // First: register SoftwareAES (IOAESAccelerator) for AppleImage4 /defaults matching
    // and IONetworkStack so configd's InterfaceNamer opens it and publishes IOKit quiet.
    sheng_software_aes_probe();
    fuxi_network_stack_probe();
    fuxi_cam_sensor_probe();
    {
        thread_t thread = nullptr;
        if (kernel_thread_start(fuxiDisplayDiagThread, nullptr, &thread) == KERN_SUCCESS) thread_deallocate(thread);
    }
    native_keystore_probe();
    IOService *display = pendingLegacyDisplay;
    if (!display) { native_legacy_display_checkpoint(); return; }
    pendingLegacyDisplay = nullptr;
    native_legacy_surface_status = OSKextLoadKextWithIdentifier("com.apple.iokit.IOSurface");
    OSDictionary *matching = OSDictionary::withCapacity(1);
    {
        const OSObject *names[] = {OSString::withCString("IOCoreSurfaceRoot"), OSString::withCString("IOSurfaceRoot")};
        OSArray *list = names[0] && names[1] ? OSArray::withObjects(names, 2) : nullptr;
        if (!matching || !list || !matching->setObject(gIONameMatchKey, list)) OSSafeReleaseNULL(matching);
        OSSafeReleaseNULL(list);
        for (const OSObject *name : names) if (name) name->release();
    }
    IOService *surface = matching ? IOService::waitForMatchingService(matching, 5000000000ULL) : nullptr;
    native_legacy_surface_found = surface != nullptr;
    OSSafeReleaseNULL(surface);
    OSSafeReleaseNULL(matching);
    PE_Video video = {};
    if (!native_legacy_surface_status && native_legacy_surface_found && !PE_current_console(&video) &&
        video.v_baseAddr && video.v_width && video.v_height && video.v_depth == 32 &&
        !video.v_rotate && video.v_width <= 16384 && video.v_height <= 16384 &&
        video.v_rowBytes >= video.v_width * 4 && video.v_rowBytes <= UINT64_MAX / video.v_height) {
        native_legacy_video_base = video.v_baseAddr;
        native_legacy_video_bytes = video.v_rowBytes * video.v_height;
        native_legacy_stage = 4;
        IOService *nub = new IOService;
        native_legacy_nub = (uintptr_t)nub;
        bool nubAttached = false, nubStarted = false, attached = false, started = false;
        IORegistryEntry *displayTreeParent = nullptr;
        bool dtAttached = false;
        IOService *parent = IOService::getResourceService();
        IODeviceMemory *memory = IODeviceMemory::withRange(video.v_baseAddr, video.v_rowBytes * video.v_height);
        OSArray *ranges = OSArray::withCapacity(1);
        if (nub && memory && ranges && parent && nub->init()) {
            ranges->setObject(memory);
            nub->setDeviceMemory(ranges);
            nub->setName("NativeGOPFramebuffer");
            nubAttached = nub->attach(parent);
            if (nubAttached) nubStarted = nub->start(parent);
            if (nubStarted) {
                unsigned phase = 4;
                PE_parse_boot_argn("offline-legacy-phase", &phase, sizeof(phase));
                if (phase == 4) {
                    displayTreeParent = IORegistryEntry::fromPath("/arm-io", gIODTPlane);
                    const char type[] = "display-subsystem";
                    OSData *data = OSData::withBytes(type, sizeof(type));
                    if (displayTreeParent && data && nub->setProperty("device_type", data)) {
                        // Xiaomi 13 (fuxi) 6.36" panel active width is 66.28 mm (1080x2400 -> 414 ppi,
                        // 1125x2436 -> 431 ppi, 1206x2622 V57AP native canvas -> 462 ppi). NativeLegacyDisplay::getDotPitch()
                        // reads 4-byte LE "dot-pitch" from its provider nub so IOMFB, MobileGestalt main-screen-pitch,
                        // and UIScreen._nativePointsPerMillimeter (UIKeyboardDockView globe placement) match hardware.
                        unsigned canvasW = 1206;
                        PE_parse_boot_argn("fuxi-canvas", &canvasW, sizeof(canvasW));
                        if (canvasW != 1080 && canvasW != 1125 && canvasW != 1170 && canvasW != 1206) canvasW = 1206;
                        const uint32_t dotPitch = (canvasW * 254u + 331u) / 663u;
                        if (OSData *pitchData = OSData::withBytes(&dotPitch, sizeof(dotPitch))) {
                            nub->setProperty("dot-pitch", pitchData);
                            pitchData->release();
                            printf("NativeLegacyDisplay: dot-pitch=%u ppi (canvasW=%u)\n", dotPitch, canvasW);
                        }
                        nub->setName("gop-display", gIODTPlane);
                        dtAttached = nub->attachToParent(displayTreeParent, gIODTPlane);
                    }
                    OSSafeReleaseNULL(data);
                    native_legacy_dt_attached = dtAttached;
                }
                if (phase == 3) {
                    IOService *presenter = native_gop_presenter_create();
                    bool presenterAttached = false;
                    if (presenter && presenter->init() && (presenterAttached = presenter->attach(nub)) && presenter->start(nub)) {
                        activeGOPPresenter = presenter;
                        activeGOPNub = nub;
                        nub = nullptr;
                        nubAttached = false;
                        nubStarted = false;
                    } else {
                        if (presenterAttached) presenter->detach(nub);
                        OSSafeReleaseNULL(presenter);
                    }
                } else {
                    SInt32 score = 0;
                    native_legacy_probe_match = (phase != 4 || dtAttached) && display->probe(nub, &score) == display;
                    if (native_legacy_probe_match) attached = display->attach(nub);
                    if (attached) {
                        native_legacy_stage = 5;
                        started = display->start(nub);
                        native_legacy_start_result = started;
                    }
                    if (started && phase == 4) {
                        activeLegacyDisplay = display;
                        activeGOPNub = nub;
                        native_legacy_stage = 10;
                        {
                            unsigned gpu = 0;
                            PE_parse_boot_argn("fb-gpu", &gpu, sizeof gpu);
                            if (gpu == 1) {
                                IOService *handoff = native_gop_presenter_create();
                                IOService *home = IOService::getResourceService();
                                bool handoffAttached = false;
                                if (handoff && home) native_gop_presenter_set_source(handoff, nub);
                                if (handoff && home && handoff->init() && (handoffAttached = handoff->attach(home)) && handoff->start(home))
                                    gpuHandoffPresenter = handoff;
                                else {
                                    if (handoffAttached) handoff->detach(home);
                                    OSSafeReleaseNULL(handoff);
                                }
                            }
                        }
                        finishUnitScalePolicy(true);
                        OSSafeReleaseNULL(displayTreeParent);
                        native_legacy_display_checkpoint();
                        // Start SM8550 TSENS thermal sampler and 3-domain EPSS CPU/L3/LPDDR5X governor before GPU & launchd.
                        {
                            unsigned dpuMode = 2, dpuScanout = 2;  // boot-args bake 2026-12-30: dpu=2 / dpu-scanout=2 on the display-boot path (the boot args override)
                            PE_parse_boot_argn("dpu", &dpuMode, sizeof(dpuMode));
                            PE_parse_boot_argn("dpu-scanout", &dpuScanout, sizeof(dpuScanout));
                            if (dpuMode || dpuScanout) {
                                thread_t dpuDiag = nullptr;
                                if (kernel_thread_start(fuxiDpuDiagThread, nullptr, &dpuDiag) == KERN_SUCCESS)
                                    thread_deallocate(dpuDiag);
                            }
                            thread_t stallDiag = nullptr;
                            if (kernel_thread_start(fuxiStallDiagThread, nullptr, &stallDiag) == KERN_SUCCESS)
                                thread_deallocate(stallDiag);
                            thread_t uartCmd = nullptr;
                            if (kernel_thread_start(fuxiUartCmdThread, nullptr, &uartCmd) == KERN_SUCCESS)
                                thread_deallocate(uartCmd);
                        }
                        sheng_thermal_probe();
                        sheng_thermal_level_probe();
                        sheng_cpufreq_probe();
                        // Bring up Adreno 740 and publish AGXAccelerator BEFORE launchd/backboardd starts
                        // so CARenderServer discovers Metal on its very first IOServiceMatching("IOAcceleratorES").
                        sheng_gpu_power_probe();
                        for (unsigned tick = 0; tick < 32 && !native_gpu_probe_done && native_gpu_metal_stage < 5; ++tick) {
                            IOSleep(250);
                        }
                        // Mark any asynchronously-published UFS block storage windows as Internal before userspace starts.
                        native_source_storage_mark_internal();
                        // Bring up Xiaomi 13 ST FTM5 touch controller and V57AP IOHIDDevice digitizer before backboardd starts.
                        native_touch_probe();
                        native_hid_input_probe();
                        return;
                    }
                }
            }
        }
        native_legacy_stage = 6;
        finishUnitScalePolicy(false);
        if (started) display->stop(nub);
        if (attached) display->detach(nub);
        if (dtAttached) nub->detachFromParent(displayTreeParent, gIODTPlane);
        if (nubStarted) nub->stop(parent);
        if (nubAttached) nub->detach(parent);
        OSSafeReleaseNULL(ranges);
        OSSafeReleaseNULL(memory);
        OSSafeReleaseNULL(nub);
        OSSafeReleaseNULL(displayTreeParent);
    }
    native_legacy_stage = 7;
    printf("[fuxi-lprd] release-gate site=2 rc=%u surface=%d surf=%u probe=%u start=%u init=%u dtAtt=%u\n",
           (unsigned)display->getRetainCount(), native_legacy_surface_status, native_legacy_surface_found,
           native_legacy_probe_match, native_legacy_start_result, native_legacy_init_result, native_legacy_dt_attached);
    if (display->getRetainCount() <= 1) {
        // AX4 C101 forensics (12-27): the IOMobileFramebufferLegacy dtor chain faults inside
        // ~OSMetaClass teardown when the registry never took ownership (ax3-rooted ride-3:
        // release -> D0Ev -> ~OSMetaClass, far=0x10007). A sole-owner count here proves
        // attach/start never handed the registry a reference: leak the 9592 B object rather
        // than run the poisoned teardown; the display lifetime wanted it alive anyway.
        printf("[fuxi-lprd] sole-owner: skipping teardown, leaking display object\n");
        native_legacy_released = 2;
    } else {
        display->release();
        native_legacy_released = 1;
    }
    native_legacy_stage = 8;
    // ax10 (2026-12-28): auto-leg decouple for the C101 generation. The era design
    // bolts the probe fleet and the census/leg threads onto the display-success path
    // (the return above), but C101 never publishes the legacy display (stage 8 with
    // start=0), so on this generation the PMIC buttons pre-arm, the QUD-120 s
    // pullback, the stall snapshot + held-VolDown gesture legs and the panic-tail
    // redirect globals never armed: ctl REBOOT-FASTBOOT degraded to a fake friend and
    // a wedged storm boot had no automatic exit. Owner directive 12-28: every
    // implementable auto-leg must be live before unattended riding. probe-fleet=1
    // replays the identical era launch sequence on the failure path; every entry
    // carries its own once-guard and success-path boots never reach this line, so
    // older generations keep the era path untouched.
    unsigned legsEarly = 0;
    if (PE_parse_boot_argn("probe-fleet", &legsEarly, sizeof legsEarly) && legsEarly == 1) {
        printf("[fuxi-legs] display-failure path: launching era leg fleet\n");
        unsigned dpuMode = 2, dpuScanout = 2;  // boot-args bake 2026-12-30: dpu=2 / dpu-scanout=2 on the probe-fleet-gated path (the boot args override)
        PE_parse_boot_argn("dpu", &dpuMode, sizeof dpuMode);
        PE_parse_boot_argn("dpu-scanout", &dpuScanout, sizeof dpuScanout);
        if (dpuMode || dpuScanout) {
            thread_t dpuDiag = nullptr;
            if (kernel_thread_start(fuxiDpuDiagThread, nullptr, &dpuDiag) == KERN_SUCCESS)
                thread_deallocate(dpuDiag);
        }
        thread_t stallDiag = nullptr;
        if (kernel_thread_start(fuxiStallDiagThread, nullptr, &stallDiag) == KERN_SUCCESS)
            thread_deallocate(stallDiag);
        thread_t uartCmd = nullptr;
        if (kernel_thread_start(fuxiUartCmdThread, nullptr, &uartCmd) == KERN_SUCCESS)
            thread_deallocate(uartCmd);
        native_touch_probe();
        native_hid_input_probe();
    }

    native_legacy_display_checkpoint();
}
}
