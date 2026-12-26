#!/usr/bin/env python3
"""Build libQcomXnuUsbDebug.a for Xiaomi 13 (fuxi, SM8550) from XNU's real compile record."""
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess

ROOT = Path.cwd().resolve()
DEVICE = Path(os.environ.get('UNIXNU_DEVICE') or Path(__file__).resolve().parents[1]).resolve()
USB_ROOT = (ROOT / 'refer/QcomXnuUsbDebug').resolve()
OUT = ROOT / 'build/qcom-usb-debug'
COMPILE_RECORD = ROOT / 'build/xnu/ios-obj/DEVELOPMENT_ARM64_BCM2837/pexpert/DEVELOPMENT/pe_kprintf.o.json'
KERNEL_UNSTRIPPED = ROOT / 'build/xnu/ios-obj/DEVELOPMENT_ARM64_BCM2837/mach.development.bcm2837.unstripped'

SOC_PROFILE = 'soc/Sm8550.h'
UPSTREAM_UNITS = (
    'kernel/QcomXnuUsbDebug.c',
    'kernel/QcomUsbScreenshot.c',
    'kernel/QcomUsbDiagSteps.c',
    'usb/Dwc3.c',
    'soc/QcomUsbQualify.c',
    'soc/QcomUsbDmaDomain.c',
)
GLUE_SOURCE = DEVICE / 'package/BootUsbDebugGlue.c'

ALLOWED_IMPORTS = {
    '_PE_halt_restart',
    '_PE_parse_boot_argn',
    '_boot_cpu_id',
    '_cpu_number',
    '_master_cpu',
    '_ml_io_map',
    '_ml_static_vtop',
    '___stack_chk_guard',
    '___stack_chk_fail',
    '_bzero',
    '___bzero',
    '_memcpy',
    '_memset',
    '_memset_pattern16',
    # Fuxi board wiring: the on-screen verdict box defined by
    # fuxi-screen-console.patch (printf.c) next to the log tap ring.
    '_fuxi_qud_verdict',
    # Fuxi board wiring: the SDAM reboot-reason cell leg defined by
    # FuxiButtonProbe.cpp; the board glue routes REBOOT-FASTBOOT (mode==1) there.
    '_fuxi_request_bootloader',
    # fuxi(74): the SBU TX mirror sink defined by BootProcessProbe.c (same
    # kernel image, self-gated on fuxi-sbu=1), like the two above.
    '_fuxi_sbu_log',
    # fuxi(173): G6 shot provenance - the legacy-display flip counter (defined by
    # the generated display glue) and the sticky ack witness
    # (LegacyDisplayProbe.cpp), stamped onto every SCREENSHOT meta reply.
    '_native_legacy_direct',
    '_fuxi_display_ack_seen',
}

REQUIRED_EXPORTS = {
    '_qcom_usb_debug_' + name
    for name in (
        'init',
        'write',
        'putc',
        'poll',
        'panic_prepare',
        'panic_drain',
        'stop',
        'get_status',
        'control_start',
        'control_take_reboot',
        'control_arm_reboot',
        'control_take_diag',
        'control_poll_diag',
        'control_run_diag',
        'control_complete_diag',
        'control_reboot_failed',
        'wait_drained',
        'register_screenshot',
        'register_framebuffer',
        'set_screenshot_buffer',
    )
}


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def compile_flags(record: dict) -> tuple[list[str], Path]:
    args = record['arguments']
    if not isinstance(args, list) or not args or not all(isinstance(a, str) for a in args):
        raise ValueError('compile record must contain a string arguments array')
    cwd = Path(record['directory']).resolve()
    source = Path(record['file'])
    source = (source if source.is_absolute() else cwd / source).resolve()
    if not cwd.is_dir() or not source.is_file():
        raise ValueError(f'reference directory/source unavailable: {cwd} / {source}')
    consumes = {
        '-o', '-MF', '-MT', '-MQ', '-MJ', '-dependency-file',
        '--serialize-diagnostics', '-serialize-diagnostics',
    }
    discard = {
        '-c', '-fsyntax-only', '-M', '-MM', '-MD', '-MMD', '-MP', '-MG',
        '-save-temps', '-save-temps=obj',
    }
    flags = [args[0]]
    i = 1
    while i < len(args):
        a = args[i]
        if a in consumes:
            if i + 1 >= len(args):
                raise ValueError('truncated output/dependency option')
            i += 2
            continue
        if a in discard or a == record['file'] or a == str(source):
            i += 1
            continue
        if not a.startswith('-') and (cwd / a).resolve() == source:
            i += 1
            continue
        if any(a.startswith(p) and len(a) > len(p) for p in ('-o', '-MF', '-MT', '-MQ', '-MJ')):
            i += 1
            continue
        flags.append(a)
        i += 1
    return flags, cwd


def find_tool(name: str, compiler: str) -> str:
    found = shutil.which(name)
    if found:
        return found
    for prefix in ('/opt/homebrew/opt/llvm/bin', '/usr/local/opt/llvm/bin'):
        candidate = Path(prefix) / name
        if candidate.is_file():
            return str(candidate)
    sibling = Path(compiler).with_name(name)
    if sibling.is_file():
        return str(sibling)
    raise SystemExit(f'{name} not found in PATH or LLVM toolchain')


def main() -> None:
    if not USB_ROOT.is_dir():
        raise SystemExit(f'QcomXnuUsbDebug refer checkout missing: {USB_ROOT}; run "unixnu fetch"')
    profile = (USB_ROOT / SOC_PROFILE).resolve()
    if USB_ROOT not in profile.parents or not profile.is_file():
        raise SystemExit(f'SoC profile missing inside QcomXnuUsbDebug: {profile}')
    if not COMPILE_RECORD.is_file():
        raise SystemExit(f'XNU compile record missing: {COMPILE_RECORD}')
    if not GLUE_SOURCE.is_file():
        raise SystemExit(f'fuxi USB debug glue source missing: {GLUE_SOURCE}')

    record_bytes = COMPILE_RECORD.read_bytes()
    record = json.loads(record_bytes.decode().rstrip().rstrip(','))
    flags, cwd = compile_flags(record)
    if not any('arm64' in f or 'aarch64' in f for f in flags):
        raise SystemExit('QcomXnuUsbDebug requires ARM64 XNU compile record flags')

    ar = shutil.which('llvm-ar') or find_tool('llvm-ar', flags[0])
    nm = find_tool('llvm-nm', flags[0])

    OUT.mkdir(parents=True, exist_ok=True)
    report_path = OUT / 'build-report.json'
    previous_archive_sha = None
    if report_path.is_file():
        try:
            previous_archive_sha = json.loads(report_path.read_text()).get('archive_sha256')
        except (OSError, ValueError):
            previous_archive_sha = None

    # Stage a build-private copy so we can fit XNU's V57AP fileset __DATA budget
    # (<= 1.9 MiB total before com.apple.kec.Libm) without touching refer/QcomXnuUsbDebug:
    #   1. Shrink static log ring from 4 MiB to 64 KiB.
    #   2. Move the 16 MiB static screenshot buffer out of __DATA BSS into an IOKit-allocated
    #      buffer supplied at runtime via qcom_usb_debug_set_screenshot_buffer().
    staged = OUT / 'src'
    if staged.exists():
        shutil.rmtree(staged)
    shutil.copytree(USB_ROOT, staged, ignore=shutil.ignore_patterns('.git', 'tests', 'tools', 'docs', 'patches'))

    buf_hdr = staged / 'kernel/QcomUsbBuffer.h'
    buf_text = buf_hdr.read_text()
    old_log_def = '#define SOC_USB_LOG_BUFFER_BYTES (4u * 1024u * 1024u)'
    if old_log_def not in buf_text:
        raise SystemExit(f'Expected {old_log_def!r} in {buf_hdr}')
    buf_hdr.write_text(buf_text.replace(old_log_def, '#define SOC_USB_LOG_BUFFER_BYTES (64u * 1024u)', 1))

    (staged / 'kernel/QcomRpmh.h').write_text((DEVICE / 'package/QcomRpmh.h').read_text())
    shot_src = staged / 'kernel/QcomUsbScreenshot.c'
    shot_text = shot_src.read_text()
    old_pixels = 'static uint8_t pixels[QUD_SCREENSHOT_MAX_BYTES];'
    new_pixels = (
        'static uint8_t *pixels;\n'
        'static size_t pixels_capacity;\n'
        'void qcom_usb_debug_set_screenshot_buffer(uint8_t *buffer, size_t bytes);\n'
        'void qcom_usb_debug_set_screenshot_buffer(uint8_t *buffer, size_t bytes)\n'
        '{\n'
        '    pixels = buffer;\n'
        '    pixels_capacity = buffer ? bytes : 0u;\n'
        '}'
    )
    old_capture = 'if (!provider(provider_cookie, pixels, sizeof(pixels), &w, &h) || !dimensions(w, h)) return -2;'
    new_capture = (
        'if (!pixels || !pixels_capacity) return -1;\n'
        '    if (!provider(provider_cookie, pixels, pixels_capacity, &w, &h) || !dimensions(w, h) ||\n'
        '        (uint64_t)w * h * 3u > pixels_capacity) return -2;'
    )
    if old_pixels not in shot_text or old_capture not in shot_text:
        raise SystemExit(f'Unexpected QcomUsbScreenshot.c layout in {shot_src}')
    shot_src.write_text(shot_text.replace(old_pixels, new_pixels, 1).replace(old_capture, new_capture, 1))

    helpers = '''/* ---- fuxi board recovery (owner ruling 2026-12-22) --------------------
 * ABL hands fastboot-mode USB over with its clock state half dismantled:
 * it always clears the eUSB2 PHY 38.4 MHz reference-clock gate
 * (tcsr_usb2_clkref_en @ 0x01fd5118, cleared at ExitBootServices) so a
 * fully qualified core still cannot answer in USB, and depending on the
 * boot path it may leave the qusb2-phy/USB30 GDSCs collapsed. Re-open the
 * refclk gate on every path and, when qualification refused on power or
 * clock state, run the power-on that the board's Linux gcc driver (and
 * this tree's QcomDwc3 host driver) performs, then re-qualify once.
 * Provenance: QcomDwc3.cpp powerRails/gdsc/clocksAndResets/phyInit order
 * plus the fusb usb-log legacy platformPrepare TCSR evidence. ---- */
extern unsigned int fuxi_qud_verdict[8];
#define FUXI_TCSR_BASE 0x01fd5000ULL
#define FUXI_EUSB2_BASE 0x088e3000ULL
#define FUXI_SPMI_CORE 0x0c400000ULL
#define FUXI_SPMI_CNFG 0x0c42d000ULL
#define FUXI_SPMI_OBS 0x0c440000ULL
#define FUXI_SPMI_CHN 0x0c500000ULL
#define FUXI_GDSCR_PHY 0x50018u
#define FUXI_GDSCR_USB30 0x39004u
#define FUXI_BCR_USB30 0x39000u
#define FUXI_BCR_QUSB2PHY 0x12000u
static vm_offset_t fuxi_tcsr_va, fuxi_eusb2_va;
static vm_offset_t fuxi_spmi_core_va, fuxi_spmi_cnfg_va;
/* fuxi(73i): the AOP command database is a 128 KB RAM blob ABL parks at
 * 0x81c60000; the application processor's RSC DRV 0 sits at 0x17a20000.
 * TCS 2 is upstream's USB slot (QcomDwc3 powerRails kOwnedTcs). */
#define FUXI_RSC_BASE 0x17a20000ULL
#define FUXI_CMDB_BASE 0x81c60000ULL
#define FUXI_CMDB_BYTES 0x20000u
#define FUXI_RPMH_TCS 2u
#define FUXI_RPMH_TCS_BASE 0xd00u
static vm_offset_t fuxi_rsc_va, fuxi_cmdb_va;
static vm_offset_t fuxi_gcc_hi_va; /* fuxi(88): GCC bytes 0x40000..0x5ffff */
static volatile uint32_t *fuxi_spmi_obs, *fuxi_spmi_chn;
/* Boot-freeze telemetry: the QUD-V box keeps redrawing verdict[6] for
 * 130s, so if a register access dies the ladder freezes at the last
 * completed step and names the fatal stage. */
#define FUXI_STEP(b) do { __atomic_fetch_or(&fuxi_qud_verdict[6], (b), __ATOMIC_RELEASE); barrier(0); } while (0)

static volatile uint32_t *fuxi_gcc(uint32_t off)
{
    /* fuxi(88): native.gcc_va spans only QUD_GCC_BYTES =
     * 0x40000; the USB3-PHY GDSC/BCRs at 0x50xxx live past
     * its tail (Linux gcc node: 0x1f4200). t87-t91 saw that
     * as a per-register "write lock" - it was adjacent VA. */
    if (off >= 0x40000u && fuxi_gcc_hi_va) {
        return (volatile uint32_t *)(uintptr_t)
            (fuxi_gcc_hi_va + (off - 0x40000u));
    }
    return (volatile uint32_t *)(uintptr_t)(native.gcc_va + off);
}
static void fuxi_gcc_update(uint32_t off, uint32_t clear, uint32_t set)
{
    volatile uint32_t *p = fuxi_gcc(off);
    barrier(0); *p = (*p & ~clear) | set; barrier(0);
}
static int fuxi_gcc_wait(uint32_t off, uint32_t mask, uint32_t want, unsigned int total_us)
{
    volatile uint32_t *p = fuxi_gcc(off);
    unsigned int waited;
    for (waited = 0; waited < total_us; waited += 100) {
        barrier(0);
        if ((*p & mask) == want) return 1;
        delay_us(0, 100);
    }
    barrier(0);
    return (*p & mask) == want;
}
static int fuxi_gdsc(uint32_t off)
{
    fuxi_gcc_update(off, 1u, 1u << 11); /* SW_COLLAPSE off, RETAIN_FF_ENABLE on */
    return fuxi_gcc_wait(off, 0x80000000u, 0x80000000u, 100000);
}
static void fuxi_bcr_toggle(uint32_t off, unsigned int hold_us)
{
    fuxi_gcc_update(off, 0, 1u);
    delay_us(0, hold_us);
    fuxi_gcc_update(off, 1u, 0);
}
static int fuxi_rcg(uint32_t cmd, uint32_t cfg)
{
    volatile uint32_t *c = fuxi_gcc(cmd);
    barrier(0);
    if ((c[1] & 0x71fu) == cfg) return 1;
    c[1] = (c[1] & ~0x71fu) | cfg;
    barrier(0);
    c[0] |= 1u;
    barrier(0);
    return fuxi_gcc_wait(cmd, 1u, 0, 1000);
}
static int fuxi_branch(uint32_t off)
{
    fuxi_gcc_update(off, 0, 1u);
    return fuxi_gcc_wait(off, 0x80000000u, 0, 100000);
}
static uint32_t fuxi_tcsr_read(uint32_t off)
{
    volatile uint32_t *p = (volatile uint32_t *)(uintptr_t)(fuxi_tcsr_va + off);
    uint32_t v;
    barrier(0); v = *p; barrier(0);
    return v;
}
static void fuxi_tcsr_rmw(uint32_t off, uint32_t set)
{
    volatile uint32_t *p = (volatile uint32_t *)(uintptr_t)(fuxi_tcsr_va + off);
    barrier(0); *p = *p | set; barrier(0);
}
static void fuxi_eusb2_init(void)
{
    /* Full qcom_snps_eusb2_hsphy_init() (QcomEusb2Phy.h). The earlier copy
     * stopped at entry 16 and never released POR (0x50), SIDDQ (0x54) or
     * CMN_CTRL_OVERRIDE (0x94), leaving the PHY powered down even when
     * every clock gate came up. */
    static const uint16_t offs[]  = {0x94,0x50,0x54,0x130,0x98,0xb8,0x54,0x5c,
                                     0x60,0x60,0x58,0x68,0x68,0x6c,0x70,0x6c,
                                     0x64,0x7c,0x7c,0x7c,0x78,0x78,0x64,0x3c,
                                     0x54,0x54,0x50,0x64,0x94};
    static const uint16_t masks[] = {0x02,0x02,0x09,0x04,0x40,0x01,0x70,0xff,
                                     0x0f,0xf0,0xfe,0xfc,0x03,0x1f,0x07,0xc0,
                                     0x10,0x07,0x60,0x18,0x38,0xc0,0x0c,0x01,
                                     0x02,0x04,0x02,0x08,0x02};
    static const uint16_t vals[]  = {0x02,0x02,0x09,0x04,0x00,0x01,0x40,0xc8,
                                     0x00,0x00,0x00,0x20,0x01,0x10,0x00,0x40,
                                     0x10,0x00,0x40,0x08,0x18,0x00,0x0c,0x01,
                                     0x02,0x00,0x00,0x00,0x00};
    unsigned int i;
    if (!fuxi_eusb2_va) return;
    for (i = 0; i < sizeof(offs) / sizeof(offs[0]); i++) {
        volatile uint32_t *p = (volatile uint32_t *)(uintptr_t)(fuxi_eusb2_va + offs[i]);
        barrier(0); *p = (*p & ~(uint32_t)masks[i]) | vals[i]; barrier(0);
    }
}
/* ---- knife 73a cold-power additions (2026-12-24) -----------------------
 * Port of the USB 2 slice of QcomDwc3.cpp bringUp for the power-button
 * boot: the SPMI v7 arbiter of this board (spmi@c400000, EE 0) drives the
 * PM8550B eUSB2 repeater (SID 7, peripheral 0xfd), the QSCRATCH pipe mux
 * selects UTMI because the super-speed QMP path stays off, and GCTL is
 * pre-set to the DEVICE role that the post-inspection gate demands.
 * None of this runs on the fastboot RAM-boot path (GDSCs already up). */
static uint32_t fuxi_spmi_cmd(uint32_t op, uint32_t addr)
{
    return (op << 27) | (addr << 4);
}
static int fuxi_spmi_wait(volatile uint32_t *ch)
{
    unsigned int i;
    for (i = 0; i < 100u; i++) {
        uint32_t value;
        barrier(0); value = ch[2]; barrier(0);
        if (value) return value == 1u;
        delay_us(0, 10);
    }
    return 0;
}
static int fuxi_spmi_write(uint32_t addr, uint32_t value)
{
    volatile uint32_t *ch = fuxi_spmi_chn;
    barrier(0); ch[4] = value; barrier(0);
    ch[0] = fuxi_spmi_cmd(0u, addr);
    return fuxi_spmi_wait(ch);
}
static int fuxi_spmi_read(uint32_t addr, uint32_t *value)
{
    volatile uint32_t *ch = fuxi_spmi_obs;
    barrier(0); ch[0] = fuxi_spmi_cmd(1u, addr);
    if (!fuxi_spmi_wait(ch)) return 0;
    barrier(0); *value = ch[6]; barrier(0);
    return 1;
}
static int fuxi_repeater_init(void)
{
    volatile uint32_t *core = (volatile uint32_t *)(uintptr_t)fuxi_spmi_core_va;
    volatile uint32_t *cnfg = (volatile uint32_t *)(uintptr_t)fuxi_spmi_cnfg_va;
    volatile uint32_t *obsmap, *chnmap;
    uint32_t count, i, apid = 0xffffffffu, owner, status = 0;
    if (!fuxi_spmi_core_va || !fuxi_spmi_cnfg_va) return 0;
    barrier(0); count = core[0x4 / 4] & 0x7ffu; barrier(0);
    for (i = 0; i < count && i < 1024u; i++) {
        uint32_t map;
        barrier(0); map = core[(0x2000u + 4u * i) / 4]; barrier(0);
        if (((map >> 8) & 0xfffu) != 0x7fdu) continue;   /* SID 7, PID 0xfd */
        barrier(0); owner = cnfg[i] & 7u; barrier(0);
        if (apid == 0xffffffffu || owner == 0u) apid = i;
    }
    if (apid == 0xffffffffu) return 0;
    obsmap = (volatile uint32_t *)(uintptr_t)
        ml_io_map((vm_offset_t)FUXI_SPMI_OBS, 0x20u * (apid + 1u));
    chnmap = (volatile uint32_t *)(uintptr_t)
        ml_io_map((vm_offset_t)FUXI_SPMI_CHN, 0x1000u * (apid + 1u));
    if (!obsmap || !chnmap) return 0;
    fuxi_spmi_obs = obsmap + apid * (0x20u / 4u);
    fuxi_spmi_chn = chnmap + apid * (0x1000u / 4u);
    FUXI_STEP(0x400000u);
    if (!fuxi_spmi_write(0x46u, 0x80u)) return 0;   /* repeater enable */
    if (!fuxi_spmi_write(0x51u, 0x08u)) return 0;   /* PMIC tune table */
    if (!fuxi_spmi_write(0x54u, 0x03u)) return 0;
    if (!fuxi_spmi_write(0x57u, 0x05u)) return 0;
    /* Device role: no F/V_CLK_19P2M force; the host's VBUS powers the
     * repeater clock, exactly as QcomDwc3 repeater(true, false) does. */
    if (!fuxi_spmi_write(0xe8u, 0u)) return 0;
    if (!fuxi_spmi_write(0xedu, 0u)) return 0;
    delay_us(0, 50);
    /* knife 73c: eusb2_repeater polls its status; match the patience. */
    for (i = 0; i < 20u; i++) {
        if (!fuxi_spmi_read(0x08u, &status)) break;
        if (status & 0x80u) break;
        delay_us(0, 1000);
    }
    fuxi_qud_verdict[7] = status | (apid << 16);
    if (!(status & 0x80u)) return 0;                /* repeater not up */
    FUXI_STEP(0x800000u);
    return 1;
}
static void fuxi_core_glue(void)
{
    volatile uint32_t *usb = (volatile uint32_t *)(uintptr_t)native.usb_va;
    volatile uint32_t *pipe, *hs, *ss, *gctl;
    uint32_t v;
    /* dwc3_qcom_select_utmi_clk: no PIPE clock until the QMP PHY runs. */
    pipe = usb + 0xf8808 / 4;
    barrier(0); *pipe = *pipe | (1u << 8); barrier(0); delay_us(0, 1000);
    barrier(0); *pipe = *pipe | 1u | (1u << 3); barrier(0); delay_us(0, 1000);
    barrier(0); *pipe = *pipe & ~(1u << 8); barrier(0);
    /* vbusOverride(true) from QcomDwc3: the HS software session-valid bits
     * are also set by the module's own acquire_vbus later; the SS bit is
     * inert while the QMP PHY stays off. Idempotent either way. */
    ss = usb + 0xf8830 / 4; hs = usb + 0xf8810 / 4;
    barrier(0); *ss = *ss | (1u << 24); barrier(0);
    barrier(0); *hs = *hs | (1u << 20) | (1u << 28); barrier(0);
    /* QcomXnuUsbDebug rejects unless GCTL PRTCAPDIR == DEVICE; a cold core
     * sits in the synthesis default. dwc3_init re-applies the same field
     * during its own core soft reset, so this only opens the gate. */
    gctl = usb + 0xc110 / 4;
    barrier(0); v = *gctl; barrier(0);
    barrier(0); *gctl = (v & ~(3u << 12)) | (2u << 12); barrier(0);
    FUXI_STEP(0x200000u);
}
/* knife 73d (2026-12-24): RAM-boot read-out of everything the cold
 * power-on ladder depends on, printed through the console backlog. Bare
 * reads and one SPMI read transaction on a free channel; no writes. */
static unsigned int fuxi_fmt_hex(char *buf, unsigned int cap,
                                 const char *key, uint32_t value)
{
    static const char hexd[] = "0123456789abcdef";
    unsigned int n = 0, i;
    while (*key && n + 1 < cap) buf[n++] = *key++;
    for (i = 0; i < 8u; i++) buf[n++] = hexd[(value >> (28u - 4u * i)) & 0xfu];
    if (n + 2 <= cap) { buf[n++] = 13; buf[n++] = 10; }
    return n;
}
static void fuxi_reg_line(char *buf, unsigned int cap, const char *key,
                          vm_offset_t base, uint32_t off)
{
    volatile uint32_t *p = (volatile uint32_t *)(uintptr_t)(base + off);
    uint32_t v;
    barrier(0); v = *p; barrier(0);
    backlog_write(buf, fuxi_fmt_hex(buf, cap, key, v));
}
static void fuxi_eusb2_dump(char *buf, unsigned int cap)
{
    static const uint16_t offs[] = {0x08,0x3c,0x50,0x54,0x58,0x60,0x64,0x68,
                                    0x6c,0x70,0x78,0x7c,0x94,0x98,0xb8,0x130};
    unsigned int i;
    if (!fuxi_eusb2_va) {
        backlog_write(buf, fuxi_fmt_hex(buf, cap, "QUD-DIAG phy-unmapped", 0u));
        return;
    }
    for (i = 0; i < sizeof(offs) / sizeof(offs[0]); i++) {
        char key[24];
        unsigned int k = 0;
        const char *pre = "QUD-DIAG phy 0x";
        while (*pre) key[k++] = *pre++;
        key[k++] = "0123456789abcdef"[(offs[i] >> 8) & 0xfu];
        key[k++] = "0123456789abcdef"[(offs[i] >> 4) & 0xfu];
        key[k++] = "0123456789abcdef"[offs[i] & 0xfu];
        key[k++] = '='; key[k++] = 0;
        fuxi_reg_line(buf, cap, key, fuxi_eusb2_va, offs[i]);
    }
}
static uint32_t fuxi_spmi_diag(void)
{
    volatile uint32_t *core = (volatile uint32_t *)(uintptr_t)fuxi_spmi_core_va;
    volatile uint32_t *cnfg = (volatile uint32_t *)(uintptr_t)fuxi_spmi_cnfg_va;
    volatile uint32_t *obsmap;
    uint32_t count, i, apid = 0xffffffffu, status = 0;
    char buf[64];
    if (!fuxi_spmi_core_va || !fuxi_spmi_cnfg_va) return 0xdead0001u;
    barrier(0); count = core[0x4 / 4] & 0x7ffu; barrier(0);
    for (i = 0; i < count && i < 1024u; i++) {
        uint32_t map, owner;
        barrier(0); map = core[(0x2000u + 4u * i) / 4]; barrier(0);
        if (((map >> 8) & 0xfffu) != 0x7fdu) continue;
        barrier(0); owner = cnfg[i] & 7u; barrier(0);
        if (apid == 0xffffffffu || owner == 0u) apid = i;
    }
    backlog_write(buf, fuxi_fmt_hex(buf, sizeof buf, "QUD-DIAG apid ", apid));
    if (apid == 0xffffffffu) return 0xdead0002u;
    obsmap = (volatile uint32_t *)(uintptr_t)
        ml_io_map((vm_offset_t)FUXI_SPMI_OBS, 0x20u * (apid + 1u));
    if (!obsmap) return 0xdead0003u;
    fuxi_spmi_obs = obsmap + apid * (0x20u / 4u);
    if (!fuxi_spmi_read(0x08u, &status)) return 0xdead0004u;
    backlog_write(buf, fuxi_fmt_hex(buf, sizeof buf, "QUD-DIAG rpt-status ", status));
    return status;
}
static void fuxi_cold_diag(void)
{
    char buf[80];
    uint32_t v;
    if (!fuxi_tcsr_va) {
        backlog_write(buf, fuxi_fmt_hex(buf, sizeof buf, "QUD-DIAG tcsr-unmapped", 0u));
        return;
    }
    fuxi_reg_line(buf, sizeof buf, "QUD-DIAG gdscr-phy ", native.gcc_va, FUXI_GDSCR_PHY);
    fuxi_reg_line(buf, sizeof buf, "QUD-DIAG gdscr-usb ", native.gcc_va, FUXI_GDSCR_USB30);
    fuxi_reg_line(buf, sizeof buf, "QUD-DIAG tcsr-118 ", fuxi_tcsr_va, 0x118u);
    if (fuxi_rsc_va) fuxi_reg_line(buf, sizeof buf, "QUD-DIAG rsc-w0 ", fuxi_rsc_va, 0u);
    else backlog_write(buf, fuxi_fmt_hex(buf, sizeof buf, "QUD-DIAG rsc-unmapped", 0u));
    if (fuxi_cmdb_va) fuxi_reg_line(buf, sizeof buf, "QUD-DIAG cmdb-w4 ", fuxi_cmdb_va, 4u);
    else backlog_write(buf, fuxi_fmt_hex(buf, sizeof buf, "QUD-DIAG cmdb-unmapped", 0u));
    fuxi_reg_line(buf, sizeof buf, "QUD-DIAG gctl ", native.usb_va, 0xc110u);
    fuxi_reg_line(buf, sizeof buf, "QUD-DIAG pipe-8 ", native.usb_va, 0xf8808u);
    fuxi_reg_line(buf, sizeof buf, "QUD-DIAG hs-10 ", native.usb_va, 0xf8810u);
    fuxi_reg_line(buf, sizeof buf, "QUD-DIAG ss-30 ", native.usb_va, 0xf8830u);
    fuxi_eusb2_dump(buf, sizeof buf);
    (void)fuxi_spmi_diag();
    barrier(0); v = fuxi_qud_verdict[6]; barrier(0);
    backlog_write(buf, fuxi_fmt_hex(buf, sizeof buf, "QUD-DIAG ladder ", v));
}
/* fuxi(73g): 1 = GDSC domains really collapsed, run the clock section. */
static int fuxi_cold_collapse;
/* fuxi(89): the GDSC-powered discriminator is blind on this
* boot shape (ABL powers both domains while the USB stack is
* still dead) - run the full cold sequence unconditionally. */
static int fuxi_force89 = 1;

/* The module's copy of the library lives under private names (the kernel
 * already exports the bare names via libFuxiTouchHid.a); see
 * package/QcomRpmhUsb.c for the matching compile-side defines. */
#define qcom_cmd_db_find          fuxi_usb_qcom_cmd_db_find
#define qcom_rpmh_level_index     fuxi_usb_qcom_rpmh_level_index
#define qcom_rpmh_active_request  fuxi_usb_qcom_rpmh_active_request
#define qcom_rpmh_finish          fuxi_usb_qcom_rpmh_finish
#define qcom_rsc_layout           fuxi_usb_qcom_rsc_layout
#include "QcomRpmh.h"

/* One RPMh active-only request on our TCS: build with the host-tested
 * library, apply, poll the TCS done bit (no IOSleep on the allow-list),
 * then return the slot to idle. Provenance: the upstream powerRails send
 * lambda plus CpuFreqProbe's rpmhSend wait pattern. */
static int fuxi_rpmh_send(uint32_t addr, uint32_t value) {
    volatile uint32_t *rsc = (volatile uint32_t *)(uintptr_t)fuxi_rsc_va;
    static QcomRscLayout layout;
    static int layout_ready;
    if (!rsc) return 0;
    if (!layout_ready) {
        const uint32_t drv_id = rsc[0];
        if (!drv_id) { fuxi_qud_verdict[2] |= 7u << 8; return 0; } /* fuxi(73s): latch DRV-ZERO - the last unobservable exit */
        layout = qcom_rsc_layout(drv_id);
        layout_ready = 1;
    }
    QcomRpmhWrite writes[16];
    const unsigned n = qcom_rpmh_active_request(&layout, FUXI_RPMH_TCS, &addr, &value, 1, writes, 16);
    if (!n) { fuxi_qud_verdict[2] |= 6u << 8; return 0; } /* fuxi(73q): alive-but-unknown drv version -> dead layout */
    for (unsigned i = 0; i < n; ++i) rsc[(FUXI_RPMH_TCS_BASE + writes[i].offset) / 4u] = writes[i].value;
    /* fuxi(73n): upstream's lambda never inspects done - it sleeps 2 ms
     * then finishes. Spin the window UNCONDITIONALLY (it is the settle
     * delay; IOSleep is off the allow-list) and only latch done. */
    unsigned done = 0;
    for (unsigned i = 0; i < 30000u; ++i) {
        barrier(0);
        if ((rsc[(FUXI_RPMH_TCS_BASE + layout.irq_status) / 4u] >> FUXI_RPMH_TCS) & 1u) done = 1;
    }
    (void)done;
    const unsigned m = qcom_rpmh_finish(&layout, FUXI_RPMH_TCS, writes, 16);
    for (unsigned i = 0; i < m; ++i) rsc[(FUXI_RPMH_TCS_BASE + writes[i].offset) / 4u] = writes[i].value;
    return 1; /* fuxi(73n): accepted, like the upstream lambda: never gate a vote on done */
}

/* The upstream powerRails() sequence (refer/QcomDwc3/QcomDwc3.cpp): the
 * five rails with aux=7 enable then voltage then ctrl-on, xo.lvl=3, and
 * the SN2 bus vote computed from its levels table. */
static int fuxi_rails_vote(void) {
    static const struct {const char *name; uint32_t mv;} rails[] = {
        {"ldoe1", 880}, {"ldoe3", 1200}, {"ldob15", 1800}, {"ldob5", 3104}, {"ldof3", 912}};
    const uint8_t *db = (const uint8_t *)(uintptr_t)fuxi_cmdb_va;
    int ok = db != 0 && fuxi_rsc_va != 0;
    /* fuxi(73v): per-window entry health into the CLEAN word (bits 4..7),
     * read BEFORE any ok-guard - splits which ml_io_map died on cold. */
    if (db) __atomic_fetch_or(&fuxi_qud_verdict[1], 0x10u, __ATOMIC_RELEASE);
    if (fuxi_rsc_va) __atomic_fetch_or(&fuxi_qud_verdict[1], 0x20u, __ATOMIC_RELEASE);
    if (db && *(const volatile uint32_t *)((uintptr_t)fuxi_cmdb_va + 4u) == QCOM_CMD_DB_MAGIC) __atomic_fetch_or(&fuxi_qud_verdict[1], 0x40u, __ATOMIC_RELEASE);
    { const uint32_t fuxi_drv0 = fuxi_rsc_va ? *(const volatile uint32_t *)(uintptr_t)fuxi_rsc_va : 0u;
      if (fuxi_drv0 && fuxi_drv0 != 0xffffffffu) __atomic_fetch_or(&fuxi_qud_verdict[1], 0x80u, __ATOMIC_RELEASE); }
    /* fuxi(73o): entry + window-health marks (spare verdict[6] bits
     * 24..26; the cold landing digit reads them). */
    FUXI_STEP(0x1000000u);
    __atomic_fetch_or(&fuxi_qud_verdict[1], 8u, __ATOMIC_RELEASE); /* fuxi(73u): b3 vote reached */
    if (ok) FUXI_STEP(0x8000000u); /* fuxi(73r): mapok - both window maps non-null at entry */
    if (ok && *(const volatile uint32_t *)((uintptr_t)fuxi_cmdb_va + 4u) == QCOM_CMD_DB_MAGIC) FUXI_STEP(0x2000000u); /* fuxi(73p): library parity - magic is at db+4 */
    { const uint32_t fuxi_drv = fuxi_rsc_va ? *(const volatile uint32_t *)(uintptr_t)fuxi_rsc_va : 0u;
      if (ok && fuxi_drv && fuxi_drv != 0xffffffffu) FUXI_STEP(0x4000000u); }
    for (unsigned i = 0; i < sizeof rails / sizeof rails[0] && ok; ++i) {
        QcomRpmhResource res;
        const int fr = qcom_cmd_db_find(db, FUXI_CMDB_BYTES, rails[i].name, &res);
        if (fr) { /* fuxi(73q): latch first find death (NoDb=1, Missing=2, Corrupt=3, Argument=5) */
            fuxi_qud_verdict[2] |= (unsigned)(fr == QcomRpmhNoDb ? 1u : fr == QcomRpmhMissing ? 2u : fr == QcomRpmhCorrupt ? 3u : fr == QcomRpmhArgument ? 5u : 0u) << 8; ok = 0; break; } /* fuxi(73q.1): comparison chain - int negate tripped the ubsan import gate */
        if (!fuxi_rpmh_send(res.address + 8, 7) || !fuxi_rpmh_send(res.address, rails[i].mv) ||
            !fuxi_rpmh_send(res.address + 4, 1)) {ok = 0; break;}
        fuxi_qud_verdict[2] |= 1u << i;
    }
    QcomRpmhResource res;
    if (ok) {
        if (!qcom_cmd_db_find(db, FUXI_CMDB_BYTES, "xo.lvl", &res) && fuxi_rpmh_send(res.address, 3))
            fuxi_qud_verdict[2] |= 1u << 5;
        else ok = 0;
    }
    if (ok) {
        if (!qcom_cmd_db_find(db, FUXI_CMDB_BYTES, "SN2", &res)) {
            uint32_t vote = 0x400;
            if (res.level_count >= 3 && (res.levels[0] | (uint32_t)res.levels[1] << 16) && res.levels[2]) {
                const uint64_t unit = res.levels[0] | (uint32_t)res.levels[1] << 16;
                const uint64_t x = (((2500000ull * res.levels[2] + 15) / 16) * 1000 + unit - 1) / unit;
                vote = x < 1 ? 1u : x > 0x3fff ? 0x3fffu : (uint32_t)x;
            }
            if (fuxi_rpmh_send(res.address, 1u << 30 | 1u << 29 | vote << 14 | vote)) fuxi_qud_verdict[2] |= 1u << 6;
            else ok = 0;
        } else ok = 0;
    }
    return ok;
}


static void fuxi_sbu_hex(const char *key, uint32_t v)
{
    extern void fuxi_sbu_log(const char *);
    static const char hx84[] = "0123456789abcdef";
    unsigned sh84;
    char hb84[2];
    hb84[1] = 0;
    fuxi_sbu_log(key);
    for (sh84 = 32u; sh84 > 0u; sh84 -= 4u) {
        hb84[0] = hx84[(v >> (sh84 - 4u)) & 0xFu];
        fuxi_sbu_log(hb84);
    }
    fuxi_sbu_log(" ");
}
static int fuxi_qmp_bringup(void)
{
    extern void fuxi_sbu_log(const char *);
    fuxi_sbu_log("Q81IN ");
    /* fuxi(80): qmp_combo_com_init()+usb_init/power_on() for the cold
     * shape: t79 saw usb3_phy_gdsc collapsed (verdict[3] 0x00001000)
     * and the block dead; the feed inherits PHY power by design, so
     * the pipe clock that the DWC3 logic reset needs never comes up.
     * SM8550 qmp block 0x088e8000, qmp_combo_offsets_v3 banks (com 0
     * serdes 0x1000 txa 0x1200 rxa 0x1400 txb 0x1600 rxb 0x1800 pcs
     * 0x1c00 pcs_usb 0x1f00). Tables transcribed from upstream
     * sm8550_usb3_{serdes,tx,rx,pcs,pcs_usb}_tbl (lane 1 -> txa/rxa,
     * lane 2 -> txb/rxb). GCC: aux src 0x39070 sel 0 (TCXO), aux
     * 0x39060, com_aux 0x39064, pipe mux 0x3906c sel 0 (PHY), pipe
     * branch 0x39068 bit0 WITHOUT the halt poll (the clock starts
     * with the PHY); ref BCR 0x50000 + aux BCR 0x50004 toggle like
     * reset_control_bulk assert+deassert. COM bank: SW_PWRDN,
     * RESET_OVRD 0x3f hold then release the USB3 pair 0xc, SWI_CTRL
     * clr 0x3 + com SW_RESET clr, TYPEC
     * SW_PORTSELECT_MUX, PHY_MODE USB3. Then pcs PDC, tables,
     * SW_RESET deassert, SERDES_START|PCS_START, poll PCS_STATUS1
     * PHYSTATUS clear. */
    static const unsigned f80_serdes_r[48] = {
        0x0u, 0x4u, 0x10u, 0x14u, 0x18u, 0x1cu, 0x20u, 0x24u, 0x28u, 0x2cu,
        0x30u, 0x34u, 0x38u, 0x3cu, 0x48u, 0x4cu, 0x50u, 0x54u, 0x58u, 0x5cu,
        0x60u, 0x64u, 0x70u, 0x74u, 0x78u, 0x80u, 0x84u, 0x88u, 0x8cu, 0x90u,
        0x94u, 0x98u, 0xa8u, 0xacu, 0xbcu, 0xc0u, 0xccu, 0xd0u, 0xe8u, 0x110u,
        0x124u, 0x140u, 0x170u, 0x174u, 0x1a4u, 0x1a8u, 0x1acu, 0x1b4u
    };
    static const unsigned f80_serdes_v[48] = {
        0xc0u, 0x1u, 0x2u, 0x16u, 0x36u, 0x4u, 0x16u, 0x41u, 0x41u, 0x0u,
        0x55u, 0x75u, 0x1u, 0x1u, 0x25u, 0x2u, 0x5cu, 0xfu, 0x5cu, 0xfu,
        0xc0u, 0x1u, 0x2u, 0x16u, 0x36u, 0x8u, 0x1au, 0x41u, 0x0u, 0x55u,
        0x75u, 0x1u, 0x25u, 0x2u, 0xau, 0x1u, 0x62u, 0x2u, 0xcu, 0x1au,
        0x14u, 0x4u, 0x20u, 0x16u, 0xb6u, 0x4bu, 0x37u, 0xcu
    };
    static const unsigned f80_tx_l1_r[10] = {
        0x34u, 0x38u, 0x3cu, 0x40u, 0x84u, 0x8cu, 0x90u, 0x94u, 0xa4u, 0xe4u
    };
    static const unsigned f80_tx_l1_v[10] = {
        0x0u, 0x0u, 0x1fu, 0x9u, 0xf5u, 0x3fu, 0x3fu, 0x5fu, 0x12u, 0x21u
    };
    static const unsigned f80_tx_l2_r[10] = {
        0x34u, 0x38u, 0x3cu, 0x40u, 0x84u, 0x8cu, 0x90u, 0x94u, 0xa4u, 0xe4u
    };
    static const unsigned f80_tx_l2_v[10] = {
        0x0u, 0x0u, 0x1fu, 0x9u, 0xf5u, 0x3fu, 0x3fu, 0x5fu, 0x12u, 0x5u
    };
    static const unsigned f80_rx_l1_r[39] = {
        0x8u, 0x14u, 0x30u, 0x34u, 0x3cu, 0x40u, 0x44u, 0x4cu, 0x50u, 0x54u,
        0x58u, 0x60u, 0xd4u, 0xd8u, 0xdcu, 0xecu, 0xf0u, 0xf4u, 0xf8u, 0xfcu,
        0x110u, 0x11cu, 0x124u, 0x170u, 0x174u, 0x178u, 0x17cu, 0x180u,
        0x1a0u, 0x1a4u, 0x1a8u, 0x1b0u, 0x1e4u, 0x1f8u, 0x15cu, 0x160u,
        0x164u, 0x168u, 0x16cu
    };
    static const unsigned f80_rx_l1_v[39] = {
        0xau, 0x6u, 0x2fu, 0x7fu, 0xffu, 0xfu, 0x99u, 0x8u, 0x8u, 0x0u,
        0xau, 0xa0u, 0x54u, 0xfu, 0x13u, 0xfu, 0x4au, 0xau, 0x7u, 0x0u,
        0x47u, 0x4u, 0xeu, 0xdcu, 0x5cu, 0x9cu, 0x1du, 0x9u, 0x4u, 0x38u,
        0xcu, 0x10u, 0x14u, 0x8u, 0x3fu, 0xbfu, 0xffu, 0xdfu, 0xedu
    };
    static const unsigned f80_rx_l2_r[39] = {
        0x8u, 0x14u, 0x30u, 0x34u, 0x3cu, 0x40u, 0x44u, 0x4cu, 0x50u, 0x54u,
        0x58u, 0x60u, 0xd4u, 0xd8u, 0xdcu, 0xecu, 0xf0u, 0xf4u, 0xf8u, 0xfcu,
        0x110u, 0x11cu, 0x124u, 0x170u, 0x174u, 0x178u, 0x17cu, 0x180u,
        0x1a0u, 0x1a4u, 0x1a8u, 0x1b0u, 0x1e4u, 0x1f8u, 0x15cu, 0x160u,
        0x164u, 0x168u, 0x16cu
    };
    static const unsigned f80_rx_l2_v[39] = {
        0xau, 0x6u, 0x2fu, 0x7fu, 0xffu, 0xfu, 0x99u, 0x8u, 0x8u, 0x0u,
        0xau, 0xa0u, 0x54u, 0xfu, 0x13u, 0xfu, 0x4au, 0xau, 0x7u, 0x0u,
        0x47u, 0x4u, 0xeu, 0xdcu, 0x5cu, 0x9cu, 0x1du, 0x9u, 0x4u, 0x38u,
        0xcu, 0x10u, 0x14u, 0x8u, 0xbfu, 0xbfu, 0xbfu, 0xdfu, 0xfdu
    };
    static const unsigned f80_pcs_r[14] = {
        0xc4u, 0xc8u, 0xccu, 0xd8u, 0xdcu, 0x188u, 0x190u, 0x194u, 0x1b0u,
        0x1c0u, 0x1c4u, 0x1d0u, 0x1dcu, 0x1ecu
    };
    static const unsigned f80_pcs_v[14] = {
        0xc4u, 0x89u, 0x20u, 0x13u, 0x21u, 0x99u, 0xe7u, 0x3u, 0xau, 0x88u,
        0x13u, 0xcu, 0x4bu, 0x10u
    };
    static const unsigned f80_pcs_usb_r[5] = {
        0x18u, 0x3cu, 0x40u, 0x44u, 0x0u
    };
    static const unsigned f80_pcs_usb_v[5] = {
        0xf8u, 0x7u, 0x40u, 0x0u, 0x68u
    };
    volatile uint32_t *q;
    vm_offset_t va;
    unsigned i, t80, v80;

    va = ml_io_map((vm_offset_t)0x088e8000u, 0x3000u);
    if (!va) { fuxi_sbu_log("Q82MF "); return 0; }
    q = (volatile uint32_t *)(uintptr_t)va;
    fuxi_sbu_hex("Q88M ", (uint32_t)((unsigned long long)
        fuxi_gcc_hi_va >> 32));
    fuxi_sbu_hex("Q88N ", (uint32_t)(unsigned long long)
        fuxi_gcc_hi_va);
    fuxi_sbu_hex("Q87J0 ", *fuxi_gcc(0x50000u));
    fuxi_sbu_hex("Q87K0 ", *fuxi_gcc(0x50004u));
    fuxi_sbu_log("Q82A ");
    fuxi_bcr_toggle(0x50000, 10);
    fuxi_sbu_log("Q82B ");
    fuxi_bcr_toggle(0x50004, 10);
    fuxi_sbu_log("Q82C ");
    fuxi_sbu_hex("Q87J1 ", *fuxi_gcc(0x50000u));
    fuxi_sbu_hex("Q87K1 ", *fuxi_gcc(0x50004u));
    fuxi_sbu_hex("Q87J2 ", *fuxi_gcc(0x50000u));
    fuxi_sbu_hex("Q87K2 ", *fuxi_gcc(0x50004u));
    fuxi_sbu_hex("Q87C ", *fuxi_gcc(0x52020u));
    { volatile uint32_t *g84 = fuxi_gcc(FUXI_GDSCR_PHY);
      volatile uint32_t *c84 = fuxi_gcc(FUXI_GDSCR_PHY + 4u);
      unsigned w84; int up84;
      fuxi_sbu_hex("Q85S0 ", *g84); fuxi_sbu_hex("Q85T0 ", *c84);
      up84 = (*c84 & (1u << 16)) ? 1 : 0;
      if (up84) { fuxi_sbu_log("Q85ALIVE "); }
      else {
          barrier(0); *g84 = *g84 | 1u; barrier(0);
          delay_us(0, 1000);
          barrier(0); *g84 = (*g84 & ~1u) | (1u << 11); barrier(0);
          for (w84 = 0; w84 < 2000u; w84++) {
              delay_us(0, 1000); barrier(0);
              if (*c84 & (1u << 16)) { up84 = 1; break; }
          }
          if (up84) fuxi_sbu_log("Q85DANCE ");
      }
      fuxi_sbu_hex("Q85S1 ", *g84); fuxi_sbu_hex("Q85T1 ", *c84);
      fuxi_sbu_hex("Q86F0 ", *fuxi_gcc(FUXI_GDSCR_PHY));
      { volatile uint32_t *y86 = fuxi_gcc(FUXI_GDSCR_USB30);
        fuxi_sbu_hex("Q86U0 ", *y86);
        barrier(0); *y86 = *y86 & ~(1u << 11); barrier(0);
        fuxi_sbu_hex("Q86U1 ", *y86);
        barrier(0); *y86 = *y86 | (1u << 11); barrier(0);
        fuxi_sbu_hex("Q86U2 ", *y86); }
      if (!up84) fuxi_sbu_log("Q86SOFT "); }
    extern void fuxi_sbu_log(const char *);
    fuxi_sbu_log("Q80G ");
    if (!fuxi_rcg(0x39070, 0)) return 0;
    if (!fuxi_branch(0x39060)) return 0;
    if (!fuxi_branch(0x39064)) return 0;
    fuxi_sbu_log("Q80B ");
    fuxi_gcc_update(0x3906c, 0x3u, 0u);
    fuxi_gcc_update(0x39068, 0, 1u);
    fuxi_sbu_log("Q80M ");
    v80 = q[0x8u >> 2];
    q[0x8u >> 2] = v80 | 1u;
    barrier(0);
    v80 = q[0x1cu >> 2];
    q[0x1cu >> 2] = v80 | 0x3fu;
    barrier(0);
    q[0x10u >> 2] = 0x2u;
    barrier(0);
    q[0u] = 0x1u;
    barrier(0);
    v80 = q[0x1cu >> 2];
    q[0x1cu >> 2] = v80 & ~0xcu;
    barrier(0);
    v80 = q[0xcu >> 2];
    q[0xcu >> 2] = v80 & ~3u;
    barrier(0);
    v80 = q[0x4u >> 2];
    q[0x4u >> 2] = v80 & ~1u;
    barrier(0);
    v80 = q[(0x1c00u + 0x40u) >> 2];
    q[(0x1c00u + 0x40u) >> 2] = v80 | 1u;
    barrier(0);
    fuxi_sbu_log("Q80D ");
    for (i = 0; i < 48; i++)
        q[(0x1000u + f80_serdes_r[i]) >> 2] = f80_serdes_v[i];
    fuxi_sbu_log("Q80S ");
    for (i = 0; i < 10; i++) {
        q[(0x1200u + f80_tx_l1_r[i]) >> 2] = f80_tx_l1_v[i];
        q[(0x1600u + f80_tx_l2_r[i]) >> 2] = f80_tx_l2_v[i];
    }
    fuxi_sbu_log("Q80T ");
    for (i = 0; i < 39; i++) {
        q[(0x1400u + f80_rx_l1_r[i]) >> 2] = f80_rx_l1_v[i];
        q[(0x1800u + f80_rx_l2_r[i]) >> 2] = f80_rx_l2_v[i];
    }
    fuxi_sbu_log("Q80R ");
    for (i = 0; i < 14; i++)
        q[(0x1c00u + f80_pcs_r[i]) >> 2] = f80_pcs_v[i];
    fuxi_sbu_log("Q80P ");
    for (i = 0; i < 5; i++)
        q[(0x1f00u + f80_pcs_usb_r[i]) >> 2] = f80_pcs_usb_v[i];
    fuxi_sbu_log("Q80U ");
    delay_us(0, 20);
    v80 = q[0x1c00u >> 2];
    q[0x1c00u >> 2] = v80 & ~1u;
    barrier(0);
    v80 = q[(0x1c00u + 0x44u) >> 2];
    q[(0x1c00u + 0x44u) >> 2] = v80 | 0x3u;
    barrier(0);
    fuxi_sbu_log("Q80X ");
    for (t80 = 0; t80 < 100; t80++) {
        if ((q[(0x1c00u + 0x14u) >> 2] & 0x40u) == 0) { fuxi_sbu_log("Q80OK "); return 1; }
        delay_us(0, 1000);
    }
    fuxi_sbu_log("Q80TO ");
    return 0;
}
static int fuxi_usb_power_on(void)
{
    extern void fuxi_sbu_log(const char *);
    __atomic_fetch_or(&fuxi_qud_verdict[1], 1u, __ATOMIC_RELEASE); /* fuxi(73u): b0 power_on called */
    if (!fuxi_tcsr_va) return 0;
    __atomic_fetch_or(&fuxi_qud_verdict[1], 2u, __ATOMIC_RELEASE); /* fuxi(73u): b1 tcsr alive */
    FUXI_STEP(0x10u);
    /* fuxi(73i): vote the rails before touching a power domain; a
     * refusal raises spare bit 21 (outside the rung decode) but the
     * ladder keeps climbing so the rest still gets its turn. */
    if (!fuxi_rails_vote()) FUXI_STEP(0x200000u);
    if (fuxi_force89 || fuxi_cold_collapse) {
    /* fuxi(73f): attempt the collapse-off write but do not let this
     * false gate (bit31 clear even on healthy boots) abort the ladder;
     * USB30 below stays fatal - the core glue lives in its domain. */
    (void)fuxi_gdsc(FUXI_GDSCR_PHY);
    FUXI_STEP(0x20u);
    if (!fuxi_gdsc(FUXI_GDSCR_USB30)) { fuxi_sbu_log("Q81F2 "); return 0; }
    FUXI_STEP(0x40u);
    fuxi_bcr_toggle(FUXI_BCR_USB30, 20);
    FUXI_STEP(0x80u);
    if (!fuxi_rcg(0x3902c, (1u << 8) | 5u)) { fuxi_sbu_log("Q81F3 "); return 0; }
    FUXI_STEP(0x100u);
    if (!fuxi_rcg(0x39044, 0)) { fuxi_sbu_log("Q81F4 "); return 0; }
    FUXI_STEP(0x200u);
    if (!fuxi_branch(0x39088)) { fuxi_sbu_log("Q81F5 "); return 0; }
    FUXI_STEP(0x400u);
    if (!fuxi_branch(0x39018)) { fuxi_sbu_log("Q81F6 "); return 0; }
    FUXI_STEP(0x800u);
    if (!fuxi_branch(0x3908c)) { fuxi_sbu_log("Q81F7 "); return 0; }
    FUXI_STEP(0x1000u);
    if (!fuxi_branch(0x39024)) { fuxi_sbu_log("Q81F8 "); return 0; }
    FUXI_STEP(0x2000u);
    if (!fuxi_branch(0x39028)) { fuxi_sbu_log("Q81F9 "); return 0; }
    FUXI_STEP(0x4000u);
    } else {
        /* fuxi(73g): ABL left the domains alive - no GDSC writes and no
         * BCR core-reset pulses on a possibly live core; mark the clock
         * rungs (0x20..0x4000) done so the rung telemetry keeps its
         * meaning, then run only the unconfigured tail. */
        __atomic_fetch_or(&fuxi_qud_verdict[6], 0x7FE0u, __ATOMIC_RELEASE);
    }
    fuxi_tcsr_rmw(0x118, 1u);
    fuxi_tcsr_rmw(0x108, 1u);
    delay_us(0, 100);
    FUXI_STEP(0x8000u);
    fuxi_bcr_toggle(FUXI_BCR_QUSB2PHY, 150);
    /* bringUp order: the repeater comes up before PHY init; the PHY's
     * 19.2 MHz and the D+/D- path ride on the PMIC repeater. */
    /* knife 73c: a silent PMIC must not skip the PHY release and the
     * core glue; verdict[6] shows whether the repeater came up. */
    (void)fuxi_repeater_init();
    FUXI_STEP(0x10000u);
    fuxi_eusb2_init();
    delay_us(0, 1000);
    FUXI_STEP(0x20000u);
    { int r82 = fuxi_qmp_bringup(); fuxi_sbu_log(r82 ? "Q81QOK " : "Q81QTO ");
      if (r82) FUXI_STEP(0x40000000u); else FUXI_STEP(0x80000000u); }
    { unsigned h83; static const char *hb83[12] = {"00","01","02","03",
        "04","05","06","07","08","09","10","11"};
      for (h83 = 0; h83 < 12u; h83++) { fuxi_sbu_log("Q82HB ");
          fuxi_sbu_log(hb83[h83]); fuxi_sbu_log(" ");
          delay_us(0, 500000); } }
    fuxi_core_glue();
    return 1;
}
/* ---- end fuxi board recovery ---- */
'''

    # fuxi board recovery (owner ruling 2026-12-22): re-open the TCSR eUSB2
    # 38.4 MHz refclk gate ABL clears at ExitBootServices (a qualified core
    # with a dead PHY never enumerates), and on a power/clock-state refusal
    # run the board GDSC+clock power-on once, then re-qualify.
    dbg_src = staged / 'kernel/QcomXnuUsbDebug.c'
    dbg_text = dbg_src.read_text()
    helper_anchor = 'int qcom_usb_debug_init(void)\n{'
    map_anchor = (
        '    if (!native.gcc_va || !native.usb_va || !native.smmu_va) {\n'
        '        fail(QCOM_USB_DEBUG_MAP_FAILED, 0); goto out;\n'
        '    }\n'
    )
    refclk_op = '''
    /* fuxi: re-open the eUSB2 refclk gate on every path (idempotent),
     * freeze the inherited power state into verdict slots 3..5 (the
     * boot-CPU worker overwrites them from native.status only when init
     * completes, so a mid-init bus death keeps the raw GDSC_PHY,
     * GDSC_USB30 and TCSR 0x118 on screen), and when the GDSCs arrived
     * collapsed run the power-on BEFORE the inherited-state inspection
     * touches DWC3 at all. verdict[6] ladder: 0x1 tcsr readable,
     * 0x2 ABL cleared the refclk gate, 0x8 inspection returned,
     * 0x10..0x20000 power-on stages, 0x40000/0x80000 retry inspection
     * entered/returned with its result in bits 24..31, 0x100000 init
     * reached the qualified bring-up, 0x200000 core glue (UTMI pipe,
     * VBUS override, GCTL device), 0x400000 repeater channels mapped,
     * 0x800000 repeater status up (verdict[7] = PMIC status | apid<<16),
     * 0x4 host link established (dwc3_ready). */
    fuxi_tcsr_va = ml_io_map((vm_offset_t)FUXI_TCSR_BASE, 0x1000u);
    fuxi_eusb2_va = ml_io_map((vm_offset_t)FUXI_EUSB2_BASE, 0x200u);
    fuxi_spmi_core_va = ml_io_map((vm_offset_t)FUXI_SPMI_CORE, 0x3000u);
    fuxi_spmi_cnfg_va = ml_io_map((vm_offset_t)FUXI_SPMI_CNFG, 0x2000u);
    fuxi_rsc_va = ml_io_map((vm_offset_t)FUXI_RSC_BASE, 0x10000u);
    fuxi_cmdb_va = ml_io_map((vm_offset_t)FUXI_CMDB_BASE, FUXI_CMDB_BYTES);
    /* fuxi(88): second window for the GCC tail so the
     * USB3-PHY GDSC (0x50018) and BCRs are really mapped. */
    fuxi_gcc_hi_va = ml_io_map((vm_offset_t)QUSB_GCC_BASE
        + 0x40000u, 0x20000u);
    /* fuxi(73w): post-map alive booleans, verdict[1] bits 8..11. Cold
     * boots keep verdict[1] raw (the kernel mirror worker only spawns
     * on the success path); these split low-MMIO vs high-MMIO vs
     * DRAM-class ml_io_map death. t63 proved tcsr (0x01fd5000) alive. */
    if (fuxi_eusb2_va) __atomic_fetch_or(&fuxi_qud_verdict[1], 0x100u, __ATOMIC_RELEASE);
    if (fuxi_spmi_core_va) __atomic_fetch_or(&fuxi_qud_verdict[1], 0x200u, __ATOMIC_RELEASE);
    if (fuxi_rsc_va) __atomic_fetch_or(&fuxi_qud_verdict[1], 0x400u, __ATOMIC_RELEASE);
    if (fuxi_cmdb_va) __atomic_fetch_or(&fuxi_qud_verdict[1], 0x800u, __ATOMIC_RELEASE);
    /* fuxi(74): stream the map story on the SBU mirror. fuxi_sbu_log
     * lives in BootProcessProbe (same kernel image; the extern-C link is
     * proven by LegacyDisplayProbe) and self-gates on fuxi-sbu=1 - a
     * no-op on boards without the arg. Its lazy init maps the SE at
     * 0x0a9c000 FROM THIS CONTEXT: lines on the wire while the six
     * module VAs read NULL = the map death is context/address-bound, not
     * a global ml_io_map failure. ctrlA maps the page above the only
     * proven survivor (tcsr 0x01fd5000). No printf anywhere: this module
     * may run before PE_init_kprintf. The 73w marker block above latched
     * first-pass truth; the retries below may ADOPT a window (diagnostic
     * doubling as the repair probe). */
    {
        extern void fuxi_sbu_log(const char *);
        static const char *f74_nm[7] = {
            "tcsr", "eusb2", "spmico", "spmicn", "rsc", "cmdb", "ctrlo"
        };
        vm_offset_t f74_va[7];
        unsigned f74_pa[7];
        unsigned f74_rr;
        unsigned sh;
        char fl[2];
        int i;

        f74_va[0] = fuxi_tcsr_va;
        f74_va[1] = fuxi_eusb2_va;
        f74_va[2] = fuxi_spmi_core_va;
        f74_va[3] = fuxi_spmi_cnfg_va;
        f74_va[4] = fuxi_rsc_va;
        f74_va[5] = fuxi_cmdb_va;
        f74_pa[0] = (unsigned)FUXI_TCSR_BASE;
        f74_pa[1] = (unsigned)FUXI_EUSB2_BASE;
        f74_pa[2] = (unsigned)FUXI_SPMI_CORE;
        f74_pa[3] = (unsigned)FUXI_SPMI_CNFG;
        f74_pa[4] = (unsigned)FUXI_RSC_BASE;
        f74_pa[5] = (unsigned)FUXI_CMDB_BASE;
        f74_pa[6] = (unsigned)FUXI_TCSR_BASE + 0x1000u;
        f74_va[6] = ml_io_map((vm_offset_t)f74_pa[6], 0x1000u);
        fuxi_sbu_log("Q74 enter\\n");
        for (i = 0; i < 7; i++) {
            const char *s;
            for (s = f74_nm[i]; *s != '\\0'; s++) {
                fl[0] = *s; fl[1] = '\\0';
                fuxi_sbu_log(fl);
            }
            fl[0] = ' '; fl[1] = '\\0'; fuxi_sbu_log(fl);
            for (sh = 32u; sh > 0u; sh -= 4u) {
                fl[0] = "0123456789abcdef"
                    [(f74_pa[i] >> (sh - 4u)) & 0xFu];
                fl[1] = '\\0'; fuxi_sbu_log(fl);
            }
            fl[0] = ' '; fl[1] = '\\0'; fuxi_sbu_log(fl);
            for (sh = 64u; sh > 0u; sh -= 4u) {
                fl[0] = "0123456789abcdef"
                    [(((unsigned long long)f74_va[i]) >> (sh - 4u)) &
                     0xFull];
                fl[1] = '\\0'; fuxi_sbu_log(fl);
            }
            fuxi_sbu_log("\\n");
        }
        f74_rr = 0;
        if (!fuxi_eusb2_va) {
            fuxi_eusb2_va = ml_io_map((vm_offset_t)FUXI_EUSB2_BASE, 0x200u);
            if (!fuxi_eusb2_va) f74_rr |= 1u;
        }
        if (!fuxi_spmi_core_va) {
            fuxi_spmi_core_va = ml_io_map((vm_offset_t)FUXI_SPMI_CORE, 0x3000u);
            if (!fuxi_spmi_core_va) f74_rr |= 2u;
        }
        if (!fuxi_spmi_cnfg_va) {
            fuxi_spmi_cnfg_va = ml_io_map((vm_offset_t)FUXI_SPMI_CNFG, 0x2000u);
            if (!fuxi_spmi_cnfg_va) f74_rr |= 4u;
        }
        if (!fuxi_rsc_va) {
            fuxi_rsc_va = ml_io_map((vm_offset_t)FUXI_RSC_BASE, 0x10000u);
            if (!fuxi_rsc_va) f74_rr |= 8u;
        }
        if (!fuxi_cmdb_va) {
            fuxi_cmdb_va = ml_io_map((vm_offset_t)FUXI_CMDB_BASE,
                FUXI_CMDB_BYTES);
            if (!fuxi_cmdb_va) f74_rr |= 0x10u;
        }
        fuxi_sbu_log("Q74 retry-dead=0x");
        for (sh = 16u; sh > 0u; sh -= 4u) {
            fl[0] = "0123456789abcdef"[(f74_rr >> (sh - 4u)) & 0xFu];
            fl[1] = '\\0'; fuxi_sbu_log(fl);
        }
        fuxi_sbu_log("\\n");
    }
    if (fuxi_tcsr_va) {
        uint32_t fuxi_refclk = fuxi_tcsr_read(0x118);
        FUXI_STEP(0x1u);
        if (!(fuxi_refclk & 1u)) {
            FUXI_STEP(0x2u);
            fuxi_tcsr_rmw(0x118, 1u);
            delay_us(0, 100);
        }
        fuxi_qud_verdict[3] = *fuxi_gcc(FUXI_GDSCR_PHY);
        fuxi_qud_verdict[4] = *fuxi_gcc(FUXI_GDSCR_USB30);
        fuxi_qud_verdict[5] = fuxi_refclk;
        barrier(0);
        /* fuxi(73g): t40 - ABL cold reboots keep the GDSCs powered, so
         * the GDSC word alone skipped the ladder and the cold PMIC
         * repeater config never ran. The true cold shape is the eUSB2
         * repeater being unconfigured; STATUS is SPMI-readable on every
         * shape (t39 RAM: 0x80). fuxi_spmi_diag also maps the obs
         * channel the repeater init will reuse. */
        {
            uint32_t rpt = fuxi_spmi_diag();
            uint32_t gdsc_up = (*fuxi_gcc(FUXI_GDSCR_USB30) >> 31) & 1u;
            uint32_t f80_phy_up = (*fuxi_gcc(FUXI_GDSCR_PHY) >> 31) & 1u;
            fuxi_cold_collapse = gdsc_up ? 0 : 1;
            if (fuxi_force89 || !gdsc_up || (rpt & 0x80u) == 0
                || !f80_phy_up)
                fuxi_usb_power_on();
        }
    }
'''
    refuse_anchor = (
        '    if (result != QusbQualified) {\n'
        "        /* In particular do not wake a clock-gated old DMA engine: the native\n"
        '         * kernel cannot prove ABL\'s original DMA buffers are still retained. */\n'
        '        fail(QCOM_USB_DEBUG_INHERITED_STATE_REFUSED, 0); goto out;\n'
        '    }\n'
    )
    refuse_op = '''
    if (result != QusbQualified) {
        FUXI_STEP(0x8u);
        /* fuxi(73j): t41-t43 proved the whitelist missed the cold shape's
         * refusal code and the ladder never ran. Any non-Qualified
         * inherited inspection now gets the ladder and one re-inspection.
         * The RAM-boot shape inspects Qualified, so this retry cannot
         * fire on a working console: the discriminator proves itself. */
        if (1) {
            FUXI_STEP(0x40000u);
            if (((__atomic_load_n(&fuxi_qud_verdict[6], __ATOMIC_ACQUIRE)) & 0x20000u) == 0) {
                /* fuxi(73j): trust the GDSC word - a GDSC-up refusal runs
                 * only the unconfigured tail, never BCR reset pulses. */
                fuxi_cold_collapse = ((*fuxi_gcc(FUXI_GDSCR_USB30) >> 31) & 1u) ? 0 : 1;
                __atomic_fetch_or(&fuxi_qud_verdict[1], 4u, __ATOMIC_RELEASE); /* fuxi(73u): b2 retry-block call */
                fuxi_usb_power_on();
            }
            QUSB_RESULT fuxi_retry = QcomUsbInspectInherited(physical_read, 0, &inherited);
            __atomic_fetch_or(&fuxi_qud_verdict[6],
                0x80000u | (((unsigned int)fuxi_retry & 0xffu) << 24), __ATOMIC_RELEASE);
            barrier(0);
            if (fuxi_retry == QusbQualified) result = QusbQualified;
        }
        if (result != QusbQualified) {
            /* In particular do not wake a clock-gated old DMA engine: the native
             * kernel cannot prove ABL's original DMA buffers are still retained. */
            fail(QCOM_USB_DEBUG_INHERITED_STATE_REFUSED, 0); goto out;
        }
    }
    /* fuxi(73l): cold inspects Qualified and never reaches the
     * ladder, so the vote lives here now; RAM-boot sees these as
     * idempotent re-votes of ABL's own values. */
    if (!fuxi_rails_vote()) FUXI_STEP(0x200000u);
    FUXI_STEP(0x100000u);
'''
    ready_anchor = 'if (dwc3_ready(native.core)) break;'
    reconnect_anchor = '    usb_diag_polling = 1;\n'
    exit_anchor = '    if (usb_diag_enabled && native.status.phase == QCOM_USB_DEBUG_REFUSED)\n        diag_reset(12u + 4u * native.status.error);\n'
    fail_anchor = 'static void fail(unsigned int error, int core_result)\n{\n    native.status.error = error;\n    native.status.core_result = core_result;\n    native.status.phase = QCOM_USB_DEBUG_REFUSED;\n    native.status.dma_lease_active = native.lease.active;\n}\n'
    diag_anchor = ('        (void)backlog_write(banner, sizeof(banner) - 1);\n    }')
    for anchor in (helper_anchor, map_anchor, refuse_anchor, ready_anchor,
                   diag_anchor, reconnect_anchor, exit_anchor, fail_anchor):
        if dbg_text.count(anchor) != 1:
            raise SystemExit(f'QcomXnuUsbDebug.c fuxi-recovery anchor not unique in {dbg_src}')
    dbg_text = dbg_text.replace(helper_anchor, helpers + helper_anchor, 1)
    dbg_text = dbg_text.replace(map_anchor, map_anchor + refclk_op, 1)
    dbg_text = dbg_text.replace(refuse_anchor, refuse_op, 1)
    dbg_text = dbg_text.replace(
        ready_anchor,
        'if (dwc3_ready(native.core)) { FUXI_STEP(0x4u); break; }', 1)
    dbg_text = dbg_text.replace(reconnect_anchor, reconnect_anchor +
                                 '\n    /* fuxi(75): cold-inherit reconnect. ABL HLOS hand-off never presents\n     * USB, so a cold boot\'s RUN_STOP assert may carry no disconnect->\n     * connect edge for the host: it cannot enumerate what it never saw\n     * connect. Re-run the RAM-boot bring-up recipe verbatim (stop halts\n     * with DEVCTRLHLT; init re-does CSFTRST + DEVTEN/DALEPENA + EPs;\n     * start re-asserts RUN_STOP), snapshot the core state before, and\n     * stream all of it on the fuxi-sbu-gated SBU mirror. Words are\n     * 8-hex shift-only (sh -= 4u): a mul here would pull a ubsan runtime\n     * import and trip the archive-19 gate (74b lesson). This sits on the\n     * experiment branch only; the 5 s enumeration window below runs\n     * against the re-started core. */\n    {\n        extern void fuxi_sbu_log(const char *);\n        struct dwc3_snapshot s75;\n        static const char *f75_lab[4] = {"dsts=", "lrev=", "fail=", "dcfg="};\n        unsigned f75w[4];\n        unsigned sh75;\n        int i75, r75;\n        char fl75[2];\n\n        dwc3_snapshot(native.core, &s75);\n        f75w[0] = s75.dsts;\n        f75w[1] = s75.last_event;\n        f75w[2] = (unsigned)s75.failed;\n        f75w[3] = s75.dcfg;\n        fuxi_sbu_log("Q75 pre ");\n        for (i75 = 0; i75 < 4; i75++) {\n            const char *c75;\n            for (c75 = f75_lab[i75]; *c75 != \'\\0\'; c75++) {\n                fl75[0] = *c75; fl75[1] = \'\\0\';\n                fuxi_sbu_log(fl75);\n            }\n            for (sh75 = 32u; sh75 > 0u; sh75 -= 4u) {\n                fl75[0] = "0123456789abcdef"[(f75w[i75] >> (sh75 - 4u)) & 0xFu];\n                fl75[1] = \'\\0\'; fuxi_sbu_log(fl75);\n            }\n            fuxi_sbu_log(" ");\n        }\n        fuxi_sbu_log("\\n");\n        r75 = dwc3_stop(native.core);\n        fuxi_sbu_log("Q75 stop rc=");\n        for (sh75 = 32u; sh75 > 0u; sh75 -= 4u) {\n            fl75[0] = "0123456789abcdef"[(((unsigned)r75) >> (sh75 - 4u)) & 0xFu];\n            fl75[1] = \'\\0\'; fuxi_sbu_log(fl75);\n        }\n        fuxi_sbu_log("\\n");\n        delay_us(0, 50000);\n        r75 = dwc3_init(usb_context, sizeof(usb_context), &platform, &identity,\n                        usb_dma, native.status.dma_iova, sizeof(usb_dma));\n        if (!r75) r75 = dwc3_start(native.core);\n        fuxi_sbu_log("Q75 restart rc=");\n        for (sh75 = 32u; sh75 > 0u; sh75 -= 4u) {\n            fl75[0] = "0123456789abcdef"[(((unsigned)r75) >> (sh75 - 4u)) & 0xFu];\n            fl75[1] = \'\\0\'; fuxi_sbu_log(fl75);\n        }\n        fuxi_sbu_log("\\n");\n    }\n', 1)
    cold_diag_call = (
        '\n    /* fuxi(73d): electrical read-out, RAM-boot shape only (the\n'
        '     * cold ladder owns a cold boot\'s registers and the console\n'
        '     * is dead there anyway). */\n'
        '    fuxi_cold_diag();')
    dbg_text = dbg_text.replace(diag_anchor, diag_anchor + cold_diag_call, 1)
    exit_op = '\n    /* fuxi(76): init-exit truth on SBU. t75: Q74 lines rang, the Q75\n     * reconnect block downstream of usb_diag_polling never spoke - the\n     * cold init fails between maps and enumeration. The mirror copies\n     * status.error into verdict[1] on every return, but the probe digit\n     * only read bits 8..11, so the actual code hid below. These nine\n     * words are RAM-only reads (dwc3_failure_state latches, no MMIO;\n     * verdict[6] is the mirror-immune ladder); they name the exact\n     * fail() site. Self-gated by fuxi_sbu_log; shift-only hex. */\n    {\n        extern void fuxi_sbu_log(const char *);\n        static const char *f76_lab[9] = {\n            "ph=", "err=", "qc=", "dom=", "dsg=", "dm=", "lad=",\n            "dwf=", "dwe="\n        };\n        unsigned f76w[9];\n        unsigned sh76;\n        int j76;\n        char fl76[2];\n        int32_t f76_failed = -110;\n        uint32_t f76_levt = 0xBADBADu;\n\n        if (native.core) dwc3_failure_state(native.core, &f76_failed,\n                                            &f76_levt);\n        f76w[0] = (unsigned)native.status.phase;\n        f76w[1] = (unsigned)native.status.error;\n        f76w[2] = (unsigned)native.status.qcom_result;\n        f76w[3] = (unsigned)native.status.domain_result;\n        f76w[4] = (unsigned)native.status.domain_stage;\n        f76w[5] = (unsigned)native.status.dma_mode;\n        f76w[6] = __atomic_load_n(&fuxi_qud_verdict[6], __ATOMIC_ACQUIRE);\n        f76w[7] = (unsigned)f76_failed;\n        f76w[8] = f76_levt;\n        fuxi_sbu_log("Q76 out ");\n        for (j76 = 0; j76 < 9; j76++) {\n            const char *c76;\n            for (c76 = f76_lab[j76]; *c76 != \'\\0\'; c76++) {\n                fl76[0] = *c76; fl76[1] = \'\\0\';\n                fuxi_sbu_log(fl76);\n            }\n            for (sh76 = 32u; sh76 > 0u; sh76 -= 4u) {\n                fl76[0] = "0123456789abcdef"[(f76w[j76] >> (sh76 - 4u)) & 0xFu];\n                fl76[1] = \'\\0\'; fuxi_sbu_log(fl76);\n            }\n            fuxi_sbu_log("\\n");\n        }\n        fuxi_sbu_log("\\n");\n    }\n'
    q79_op = '\n    /* fuxi(79): QMP census on the init exit. t78: dwc3_init -3 with\n     * CSFTRST stuck in DCTL while GSNPSID read fine - core register\n     * bus alive, logic reset stuck, pipe clock dead. The feed is\n     * "inherited PHY/power only" (QcomUsbSoc.h), so cold shape has\n     * no QMP bring-up. verdict[2..5] = rails bitmap + GDSCR_PHY +\n     * GDSCR_USB30 + TCSR 0x118 latched at map time (RAM). The rest\n     * are READS of SM8550 usb_dp_qmpphy (0x088e8000, banks serdes\n     * 0x1000 pcs 0x1c00 pcs_usb 0x1f00, qmp_combo_offsets_v3) plus\n     * QSCRATCH_HS_PHY_CTRL and GUSB2PHYCFG(0) off the mapped DWC3\n     * window. Zero writes; shift-only hex; self-gated. */\n    {\n        extern void fuxi_sbu_log(const char *);\n        static const char *f79_lab[16] = {\n            "vd2=", "vd3=", "vd4=", "vd5=", "qmv=", "pbl=", "rsm=", "cms=",\n            "crd=", "swr=", "ps1=", "pwd=", "sta=", "aut=", "qsc=", "g2c="\n        };\n        volatile uint32_t *f79q;\n        vm_offset_t f79_va;\n        unsigned f79w[16];\n        unsigned sh79;\n        int j79;\n        char fl79[2];\n\n        f79w[0] = __atomic_load_n(&fuxi_qud_verdict[2], __ATOMIC_ACQUIRE);\n        f79w[1] = __atomic_load_n(&fuxi_qud_verdict[3], __ATOMIC_ACQUIRE);\n        f79w[2] = __atomic_load_n(&fuxi_qud_verdict[4], __ATOMIC_ACQUIRE);\n        f79w[3] = __atomic_load_n(&fuxi_qud_verdict[5], __ATOMIC_ACQUIRE);\n        f79_va = ml_io_map((vm_offset_t)0x088e8000u, 0x3000u);\n        f79w[4] = f79_va ? 1u : 0u;\n        if (f79_va) {\n            f79q = (volatile uint32_t *)(uintptr_t)f79_va;\n            f79w[5] = f79q[(0x1000u + 0xdcu) >> 2];\n            f79w[6] = f79q[(0x1000u + 0x118u) >> 2];\n            f79w[7] = f79q[(0x1000u + 0x1d0u) >> 2];\n            f79w[8] = f79q[(0x1000u + 0x1f8u) >> 2];\n            f79w[9] = f79q[0x1c00u >> 2];\n            f79w[10] = f79q[(0x1c00u + 0x14u) >> 2];\n            f79w[11] = f79q[(0x1c00u + 0x40u) >> 2];\n            f79w[12] = f79q[(0x1c00u + 0x44u) >> 2];\n            f79w[13] = f79q[(0x1f00u + 0x8u) >> 2];\n        } else {\n            for (j79 = 5; j79 < 14; j79++) f79w[j79] = 0xDEADu;\n        }\n        f79w[14] = native.usb_va ? *(volatile uint32_t *)((uintptr_t)native.usb_va + 0xf8810u) : 0xDEADu;\n        f79w[15] = native.usb_va ? *(volatile uint32_t *)((uintptr_t)native.usb_va + 0xc600u) : 0xDEADu;\n        fuxi_sbu_log("Q79 phy ");\n        for (j79 = 0; j79 < 16; j79++) {\n            const char *c79;\n            for (c79 = f79_lab[j79]; *c79 != \'\\0\'; c79++) {\n                fl79[0] = *c79; fl79[1] = \'\\0\';\n                fuxi_sbu_log(fl79);\n            }\n            for (sh79 = 32u; sh79 > 0u; sh79 -= 4u) {\n                fl79[0] = "0123456789abcdef"[(f79w[j79] >> (sh79 - 4u)) & 0xFu];\n                fl79[1] = \'\\0\'; fuxi_sbu_log(fl79);\n            }\n            fuxi_sbu_log(" ");\n        }\n        fuxi_sbu_log("\\n");\n    }\n'
    dbg_text = dbg_text.replace(exit_anchor, exit_op + q79_op + exit_anchor, 1)
    fail_op = '\n    /* fuxi(78): fail() choke-point truth BEFORE the callers\'\n     * restore_after_failure() tears the core down: core_result is the\n     * raw dwc3_init rc (-2 identity/power, -3 halt/CSFTRST stuck),\n     * the trace trail holds the last core step with its operand\n     * (TRACE_ID latched GSNPSID), and the register window is still\n     * mapped - read usb_va directly (mmio() is declared below fail()\n     * and would re-latch error on a range miss). Offsets are literal\n     * from Dwc3Regs.h. fuxi_sbu_log self-gates; shift-only hex. */\n    {\n        extern void fuxi_sbu_log(const char *);\n        static const char *f78_lab[17] = {\n            "err=", "cr=", "iof=", "lt=", "ta=", "tb=", "ts=",\n            "gsn=", "gctl=", "ghw3=", "dcfg=", "dctl=", "dten=",\n            "dsts=", "alep=", "evadr=", "evcnt="\n        };\n        static const unsigned f78off[10] = {\n            0xc120u, 0xc110u, 0xc14cu, 0xc700u, 0xc704u,\n            0xc708u, 0xc70cu, 0xc720u, 0xc400u, 0xc40cu\n        };\n        unsigned f78w[17];\n        unsigned sh78;\n        int j78;\n        char fl78[2];\n        f78w[0] = native.status.error;\n        f78w[1] = (unsigned)native.status.core_result;\n        f78w[2] = native.status.io_failed;\n        f78w[3] = native.status.last_trace;\n        f78w[4] = native.status.trace_a;\n        f78w[5] = native.status.trace_b;\n        f78w[6] = native.status.traces;\n        if (native.usb_va) {\n            volatile uint32_t *f78r;\n            f78r = (volatile uint32_t *)(uintptr_t)native.usb_va;\n            for (j78 = 0; j78 < 10; j78++)\n                f78w[7 + j78] = f78r[f78off[j78] >> 2];\n        } else {\n            for (j78 = 0; j78 < 10; j78++) f78w[7 + j78] = 0xDEADu;\n        }\n        fuxi_sbu_log("Q78 fail ");\n        for (j78 = 0; j78 < 17; j78++) {\n            const char *c78;\n            for (c78 = f78_lab[j78]; *c78 != \'\\0\'; c78++) {\n                fl78[0] = *c78; fl78[1] = \'\\0\';\n                fuxi_sbu_log(fl78);\n            }\n            for (sh78 = 32u; sh78 > 0u; sh78 -= 4u) {\n                fl78[0] = "0123456789abcdef"[(f78w[j78] >> (sh78 - 4u)) & 0xFu];\n                fl78[1] = \'\\0\'; fuxi_sbu_log(fl78);\n            }\n            fuxi_sbu_log(" ");\n        }\n        fuxi_sbu_log("\\n");\n    }\n'
    dbg_text = dbg_text.replace(fail_anchor, fail_anchor[:-2] + fail_op + "}\n", 1)
    verify_anchor90 = '    diag_checkpoint(QCOM_USB_DEBUG_DIAG_VERIFY_DOMAIN);\n    {\n        QUSB_U32 sctlr, s2cr;\n        if (!native.lease.active || native.status.io_failed ||\n            native.lease.iova != native.status.dma_iova ||\n            native.lease.dma_pa != native.status.dma_pa || native.lease.table_pa != native.status.tables_pa ||\n            !in_range(native.lease.cb_base, QUSB_SMMU_BASE, QUSB_SMMU_BYTES) ||\n            native.lease.index >= native.lease.stream_count ||\n            !physical_read(0, native.lease.cb_base, &sctlr) || !(sctlr & 1u) ||\n            !physical_read(0, QUSB_SMMU_BASE + 0xc00u + 4u * native.lease.index, &s2cr) ||\n            ((s2cr >> 16) & 3u) != 0u || (s2cr & 0xffu) != native.lease.cb) {\n            fail(QCOM_USB_DEBUG_DOMAIN_STATE_INVALID, 0); (void)restore_lease(); goto out;\n        }\n    }\n'
    verify_op90 = '    diag_checkpoint(QCOM_USB_DEBUG_DIAG_VERIFY_DOMAIN);\n    {\n        QUSB_U32 sctlr = 0, s2cr = 0;\n        int rd90_s = 0, rd90_c = 0;\n        unsigned v90 = 0;\n        extern void fuxi_sbu_log(const char *);\n        /* fuxi(90): t93 - this nine-way || gate refused post-ladder\n         * (err=0x14, iof=1) without naming the conjunct. Decode one\n         * bit per conjunct into fail() core_result (Q78 prints cr=)\n         * and stream the operands on SBU. Same reads, same control\n         * flow; both MMIO reads stay behind the original address\n         * guards, so no new io_failed path exists. mask bits:\n         * 1 inactive, 2 iof, 4 iova, 8 dma_pa, 0x10 table_pa,\n         * 0x20 cb_range, 0x40 stream_bound, 0x80 sctlr,\n         * 0x100 s2cr_type, 0x200 s2cr_cb. */\n        if (in_range(native.lease.cb_base, QUSB_SMMU_BASE, QUSB_SMMU_BYTES))\n            rd90_s = physical_read(0, native.lease.cb_base, &sctlr);\n        if (native.lease.index < native.lease.stream_count)\n            rd90_c = physical_read(0, QUSB_SMMU_BASE + 0xc00u + 4u * native.lease.index, &s2cr);\n        if (!native.lease.active) v90 |= 1u;\n        if (native.status.io_failed) v90 |= 2u;\n        if (native.lease.iova != native.status.dma_iova) v90 |= 4u;\n        if (native.lease.dma_pa != native.status.dma_pa) v90 |= 8u;\n        if (native.lease.table_pa != native.status.tables_pa) v90 |= 0x10u;\n        if (!in_range(native.lease.cb_base, QUSB_SMMU_BASE, QUSB_SMMU_BYTES)) v90 |= 0x20u;\n        if (native.lease.index >= native.lease.stream_count) v90 |= 0x40u;\n        if (!rd90_s || !(sctlr & 1u)) v90 |= 0x80u;\n        if (!rd90_c || ((s2cr >> 16) & 3u) != 0u) v90 |= 0x100u;\n        if ((s2cr & 0xffu) != native.lease.cb) v90 |= 0x200u;\n        if (v90) {\n            static const char *f90_lab[10] = {\n                "mask=", "sctlr=", "s2cr=", "idx=", "scnt=",\n                "cb=", "asid=", "iof=", "cbbs=", "cerr="\n            };\n            unsigned f90w[10];\n            unsigned sh90;\n            int k90;\n            char fl90[2];\n            f90w[0] = v90;\n            f90w[1] = sctlr;\n            f90w[2] = s2cr;\n            f90w[3] = (unsigned)native.lease.index;\n            f90w[4] = (unsigned)native.lease.stream_count;\n            f90w[5] = (unsigned)native.lease.cb;\n            f90w[6] = (unsigned)native.lease.asid;\n            f90w[7] = native.status.io_failed;\n            f90w[8] = (unsigned)(native.lease.cb_base & 0xffffffffu);\n            f90w[9] = (unsigned)native.status.error;\n            fuxi_sbu_log("Q90 vrfy ");\n            for (k90 = 0; k90 < 10; k90++) {\n                const char *c90;\n                for (c90 = f90_lab[k90]; *c90 != \'\\0\'; c90++) {\n                    fl90[0] = *c90; fl90[1] = \'\\0\';\n                    fuxi_sbu_log(fl90);\n                }\n                for (sh90 = 32u; sh90 > 0u; sh90 -= 4u) {\n                    fl90[0] = "0123456789abcdef"[(f90w[k90] >> (sh90 - 4u)) & 0xFu];\n                    fl90[1] = \'\\0\'; fuxi_sbu_log(fl90);\n                }\n                fuxi_sbu_log(" ");\n            }\n            fuxi_sbu_log("\\n");\n            fail(QCOM_USB_DEBUG_DOMAIN_STATE_INVALID, (int)v90);\n            (void)restore_lease(); goto out;\n        }\n    }\n'
    if dbg_text.count(verify_anchor90) != 1:
        raise SystemExit('fuxi(90): verify block not unique in QcomXnuUsbDebug.c')
    dbg_text = dbg_text.replace(verify_anchor90, verify_op90, 1)
    f91_helper = '/* fuxi(91): name the first CALLBACK_RANGE refusals on SBU. t94: the\n * verify gate shows mask=2 only - io_failed was preset upstream and\n * nobody owns it. One print per distinct address, four max; the\n * site still refuses exactly as before. */\nstatic void fuxi_miss91(uint64_t addr91)\n{\n    extern void fuxi_sbu_log(const char *);\n    static uint64_t seen91[4];\n    static unsigned n91;\n    unsigned j91;\n    unsigned sh91;\n    char fl91[2];\n    if (n91 >= 4u) return;\n    for (j91 = 0; j91 < n91; j91++)\n        if (seen91[j91] == addr91) return;\n    seen91[n91++] = addr91;\n    fuxi_sbu_log("Q91 miss ");\n    for (sh91 = 64u; sh91 > 0u; sh91 -= 4u) {\n        fl91[0] = "0123456789abcdef"[(unsigned)((addr91 >> (sh91 - 4u)) & 0xFu)];\n        fl91[1] = \'\\0\'; fuxi_sbu_log(fl91);\n    }\n    fuxi_sbu_log(" ");\n}\n'
    if dbg_text.count('static int in_range(uint64_t address, uint64_t base, uint64_t bytes)\n{') != 1:
        raise SystemExit('fuxi(91): in_range anchor not unique')
    dbg_text = dbg_text.replace('static int in_range(uint64_t address, uint64_t base, uint64_t bytes)\n{', f91_helper + 'static int in_range(uint64_t address, uint64_t base, uint64_t bytes)\n{', 1)
    f91_trio = ('        native.status.io_failed = 1;\n'
        '        native.status.error = QCOM_USB_DEBUG_CALLBACK_RANGE_FAILED;\n'
        '        return 0;')
    if dbg_text.count(f91_trio) != 6:
        raise SystemExit('fuxi(91): CALLBACK_RANGE trio count shifted: %d' % dbg_text.count(f91_trio))
    dbg_text = dbg_text.replace(f91_trio, '        fuxi_miss91(FUX91ADDR);\n' + f91_trio)
    f91_mmio = ('    if (!base) {\n'
        '        fuxi_miss91(FUX91ADDR);')
    if dbg_text.count(f91_mmio) != 1:
        raise SystemExit('fuxi(91): mmio site not unique')
    dbg_text = dbg_text.replace(f91_mmio, '    if (!base) {\n        fuxi_miss91(physical);', 1)
    if dbg_text.count('fuxi_miss91(FUX91ADDR)') != 5:
        raise SystemExit('fuxi(91): placeholder remainder != 5')
    dbg_text = dbg_text.replace('fuxi_miss91(FUX91ADDR)', 'fuxi_miss91(address)')
    f92_def = '/* fuxi(92): glue delay_us refuses usec > 10000 ("1us or 1ms"\n * contract) and raises io_failed while returning unslept - the\n * forced ladder\'s 500ms heartbeats poisoned io_failed upstream of\n * the domain verify (t96: cerr=0, mask=2, zero Q91 lines). Boot-CPU\n * cntpct busy-wait with a fuxi-only contract: no cap, no refusal,\n * no flags. */\nstatic void fuxi_sleep92(uint32_t usec)\n{\n    uint64_t start92, ticks92;\n    if (!usec || !native.status.counter_frequency) return;\n    start92 = counter();\n    ticks92 = native.status.counter_frequency * (uint64_t)usec / 1000000u;\n    while (counter() - start92 < ticks92)\n        __asm__ volatile("yield" ::: "memory");\n}\n\n'
    if dbg_text.count('static int fuxi_gdsc(uint32_t off)\n') != 1:
        raise SystemExit('fuxi(92): fuxi_gdsc anchor not unique')
    dbg_text = dbg_text.replace('static int fuxi_gdsc(uint32_t off)\n', f92_def + 'static int fuxi_gdsc(uint32_t off)\n', 1)
    for f92_old, f92_new in (('delay_us(0, 500000)', 'fuxi_sleep92(500000)'), ('delay_us(0, 50000)', 'fuxi_sleep92(50000)')):
        if dbg_text.count(f92_old) != 1:
            raise SystemExit('fuxi(92): cap-void call site shifted: %s' % f92_old)
        dbg_text = dbg_text.replace(f92_old, f92_new, 1)
    for f93_old, f93_new in (('attempts = 50000u;',
                              'attempts = 2000000u;'),
                              ('counter() - start < frequency * 5u',
                               'counter() - start < frequency * 60u')):
        if dbg_text.count(f93_old) != 1:
            raise SystemExit('fuxi(93): enum-window anchor shifted'
                             ': %s' % f93_old)
        dbg_text = dbg_text.replace(f93_old, f93_new, 1)
    # fuxi(94): t98 proved the fuxi(75) restart was invisible to the host:
    # RUN_STOP stayed off ~50ms plus init, under the xhci port
    # debounce. The host kept its device-13 session, our stop
    # beheaded its SET_ADDRESS (journal -110 x2, abort -71, the
    # only connect of the round), and the widened 60s window
    # opened to a silent bus. Hold the halt 300ms so the port
    # change debounces and xhci re-enumerates the restarted core.
    f94_widen = 'fuxi_sleep92(50000);'
    if dbg_text.count(f94_widen) != 1:
        raise SystemExit('fuxi(94): Q75 sleep site count shifted')
    dbg_text = dbg_text.replace(
        f94_widen,
        'fuxi_sleep92(300000); /* fuxi(94): visible-to-host restart halt */', 1)
    # fuxi(95): six-word DEPCMD/PHYCFG probe appended to fail()
    f95_c = '        {\n            static const char *f95_lab[6] = {\n                "epcmd0=", "epcmd1=", "epcmd2=", "par00=",\n                "u2cfg0=", "u3pr0="\n            };\n            static const unsigned f95off[6] = {\n                0xc80cu, 0xc81cu, 0xc82cu, 0xc808u, 0xc200u, 0xc208u\n            };\n            if (native.usb_va) {\n                volatile uint32_t *f95r;\n                f95r = (volatile uint32_t *)(uintptr_t)native.usb_va;\n                fuxi_sbu_log("Q95 ");\n                for (j78 = 0; j78 < 6; j78++) {\n                    const char *c95;\n                    for (c95 = f95_lab[j78]; *c95 != \'\\0\'; c95++) {\n                        fl78[0] = *c95; fl78[1] = \'\\0\';\n                        fuxi_sbu_log(fl78);\n                    }\n                    for (sh78 = 32u; sh78 > 0u; sh78 -= 4u) {\n                        fl78[0] = "0123456789abcdef"[(f95r[f95off[j78] >> 2]\n                                                      >> (sh78 - 4u)) & 0xFu];\n                        fl78[1] = \'\\0\'; fuxi_sbu_log(fl78);\n                    }\n                    fuxi_sbu_log(" ");\n                }\n                fuxi_sbu_log("\\n");\n            }\n        }\n'
    f95_anchor = '        fuxi_sbu_log("\\n");\n    }\n}\n'
    if dbg_text.count(f95_anchor) != 1:
        raise SystemExit('fuxi(95): fail() tail anchor count '
                         + str(dbg_text.count(f95_anchor)))
    dbg_text = dbg_text.replace(f95_anchor, f95_c + f95_anchor, 1)
    # fuxi(96): DCTL L1-resume scrub between stop and restart
    f96_c = '        /* fuxi(96): scrub the stuck L1 resume request (APPL1RES) and\n         * the LFU residue that knife-95 caught in DCTL bits 23:20;\n         * XFERNOTY means the core is waiting a link state change that\n         * a stuck L1 handover can never deliver. */\n        if (native.usb_va) {\n            volatile uint32_t *d96;\n            uint32_t b96, a96;\n            unsigned sh96;\n            char fl96[2];\n            d96 = (volatile uint32_t *)(uintptr_t)native.usb_va;\n            b96 = d96[0xc704u >> 2];\n            a96 = (b96 & ~0x00f00000u) | 0x00700000u;\n            d96[0xc704u >> 2] = a96;\n            fuxi_sbu_log("Q96 dctl ");\n            for (sh96 = 32u; sh96 > 0u; sh96 -= 4u) {\n                fl96[0] = "0123456789abcdef"[(b96 >> (sh96 - 4u)) & 0xFu];\n                fl96[1] = \'\\0\'; fuxi_sbu_log(fl96);\n            }\n            fuxi_sbu_log(" -> ");\n            for (sh96 = 32u; sh96 > 0u; sh96 -= 4u) {\n                fl96[0] = "0123456789abcdef"[(a96 >> (sh96 - 4u)) & 0xFu];\n                fl96[1] = \'\\0\'; fuxi_sbu_log(fl96);\n            }\n            fuxi_sbu_log("\\n");\n        }\n'
    f96_anchor = '        fuxi_sleep92(300000);'
    if dbg_text.count(f96_anchor) != 1:
        raise SystemExit('fuxi(96): halt-hold anchor count '
                         + str(dbg_text.count(f96_anchor)))
    dbg_text = dbg_text.replace(f96_anchor, f96_c + f96_anchor, 1)
    # fuxi(97): CSFTRST-reset audit dumps bracketing dwc3_init
    f97_c = '        /* fuxi(97): pre-init device-CSR and event-DMA dump at the\n         * halted stop, next to the knife-96 scrub. */\n            if (native.usb_va) {\n                volatile uint32_t *v97;\n                unsigned int i97, o97;\n                unsigned sh97;\n                char fl97[2];\n                static const unsigned f97off[12] = {\n                    0xc700u, 0xc800u, 0xc704u, 0xc70cu, 0xc200u,\n                    0xc400u, 0xc408u, 0xc410u, 0xc418u,\n                    0xc420u, 0xc428u, 0xc430u\n                };\n                v97 = (volatile uint32_t *)(uintptr_t)native.usb_va;\n                fuxi_sbu_log("Q97 halt ");\n                for (i97 = 0; i97 < 12u; i97++) {\n                    o97 = f97off[i97];\n                    for (sh97 = 32u; sh97 > 0u; sh97 -= 4u) {\n                        fl97[0] = "0123456789abcdef"[(v97[o97 >> 2]\n                                                      >> (sh97 - 4u)) & 0xFu];\n                        fl97[1] = \'\\0\'; fuxi_sbu_log(fl97);\n                    }\n                    fuxi_sbu_log(" ");\n                }\n                fuxi_sbu_log("\\n");\n            }\n'
    f98_c = '        /* fuxi(97): same twelve words after CSFTRST+start; any\n         * field identical to Q97 that should reset did not. */\n            if (native.usb_va) {\n                volatile uint32_t *v97;\n                unsigned int i97, o97;\n                unsigned sh97;\n                char fl97[2];\n                static const unsigned f97off[12] = {\n                    0xc700u, 0xc800u, 0xc704u, 0xc70cu, 0xc200u,\n                    0xc400u, 0xc408u, 0xc410u, 0xc418u,\n                    0xc420u, 0xc428u, 0xc430u\n                };\n                v97 = (volatile uint32_t *)(uintptr_t)native.usb_va;\n                fuxi_sbu_log("Q98 post ");\n                for (i97 = 0; i97 < 12u; i97++) {\n                    o97 = f97off[i97];\n                    for (sh97 = 32u; sh97 > 0u; sh97 -= 4u) {\n                        fl97[0] = "0123456789abcdef"[(v97[o97 >> 2]\n                                                      >> (sh97 - 4u)) & 0xFu];\n                        fl97[1] = \'\\0\'; fuxi_sbu_log(fl97);\n                    }\n                    fuxi_sbu_log(" ");\n                }\n                fuxi_sbu_log("\\n");\n            }\n'
    f97_anchor = 'fuxi_sleep92(300000);'
    f98_anchor = 'fuxi_sbu_log("Q75 restart rc=");'
    if dbg_text.count(f97_anchor) != 1:
        raise SystemExit('fuxi(97): sleep anchor count '
                         + str(dbg_text.count(f97_anchor)))
    if dbg_text.count(f98_anchor) != 1:
        raise SystemExit('fuxi(97): restart-print anchor count '
                         + str(dbg_text.count(f98_anchor)))
    dbg_text = dbg_text.replace(f97_anchor, f97_c + f97_anchor, 1)
    dbg_text = dbg_text.replace(f98_anchor, f98_c + f98_anchor, 1)
    # fuxi(98): RUN_STOP-drop autopsy probes in the shared driver
    dwc_src98 = staged / "usb/Dwc3.c"
    dwc_text98 = dwc_src98.read_text()
    a99_c = '        {\n            /* fuxi(98): did the core accept RUN_STOP or shrug it\n             * off? Eight DCTL+DSTS samples at ~200us spacing. */\n            extern void fuxi_sbu_log(const char *);\n            unsigned s98, w98, sh98;\n            char fl98[2];\n            for (s98 = 0; s98 < 8u; s98++) {\n                uint32_t v98[2];\n                v98[0] = rd(d, DWC3_DCTL);\n                v98[1] = rd(d, DWC3_DSTS);\n                fuxi_sbu_log("Q99A ");\n                for (w98 = 0; w98 < 2u; w98++) {\n                    for (sh98 = 32u; sh98 > 0u; sh98 -= 4u) {\n                        fl98[0] = "0123456789abcdef"[(v98[w98]\n                                                      >> (sh98 - 4u)) & 0xFu];\n                        fl98[1] = \'\\0\'; fuxi_sbu_log(fl98);\n                    }\n                    fuxi_sbu_log(" ");\n                }\n                fuxi_sbu_log("\\n");\n                d->io.delay_us(d->io.cookie, 200);\n            }\n        }\n'
    b99_c = '        {\n            /* fuxi(98): first-hand snapshot at the refusal\n             * instant; Q78 only ever sees the corpse. */\n            extern void fuxi_sbu_log(const char *);\n            static unsigned q98b;\n            unsigned w98, sh98;\n            char fl98[2];\n            if (q98b < 4u) {\n                uint32_t v98[9];\n                q98b++;\n                v98[0] = (ep << 16) | (cmd & 15u);\n                v98[1] = result;\n                v98[2] = p0; v98[3] = p1; v98[4] = p2;\n                v98[5] = rd(d, DWC3_DCTL);\n                v98[6] = rd(d, DWC3_DSTS);\n                v98[7] = rd(d, DWC3_DEVTEN);\n                v98[8] = rd(d, DWC3_DALEPENA);\n                fuxi_sbu_log("Q99B ");\n                for (w98 = 0; w98 < 9u; w98++) {\n                    for (sh98 = 32u; sh98 > 0u; sh98 -= 4u) {\n                        fl98[0] = "0123456789abcdef"[(v98[w98]\n                                                      >> (sh98 - 4u)) & 0xFu];\n                        fl98[1] = \'\\0\'; fuxi_sbu_log(fl98);\n                    }\n                    fuxi_sbu_log(" ");\n                }\n                fuxi_sbu_log("\\n");\n            }\n        }\n'
    c99_c = '        {\n            /* fuxi(98): bounded event-stream line; silence here\n             * means the cold event-DMA path is dead. */\n            extern void fuxi_sbu_log(const char *);\n            static unsigned q98c;\n            unsigned w98, sh98;\n            char fl98[2];\n            if (q98c < 24u) {\n                uint32_t v98[4];\n                q98c++;\n                v98[0] = event;\n                v98[1] = rd(d, DWC3_GEVNTCOUNT(0));\n                v98[2] = rd(d, DWC3_DALEPENA);\n                v98[3] = rd(d, DWC3_DSTS);\n                fuxi_sbu_log("Q99C ");\n                for (w98 = 0; w98 < 4u; w98++) {\n                    for (sh98 = 32u; sh98 > 0u; sh98 -= 4u) {\n                        fl98[0] = "0123456789abcdef"[(v98[w98]\n                                                      >> (sh98 - 4u)) & 0xFu];\n                        fl98[1] = \'\\0\'; fuxi_sbu_log(fl98);\n                    }\n                    fuxi_sbu_log(" ");\n                }\n                fuxi_sbu_log("\\n");\n            }\n        }\n'
    a99_anchor = '    wr(d, DWC3_DCTL, rd(d, DWC3_DCTL) | DWC3_DCTL_RUN_STOP);\n'
    b99_anchor = '        trace(d, DWC3_TRACE_COMMAND, (ep << 16) | cmd, result);\n'
    c99_anchor = '        ret = handle_event(d, event);\n'
    for name98, anc98 in (('start', a99_anchor), ('cmd-fail', b99_anchor),
                           ('event', c99_anchor)):
        if dwc_text98.count(anc98) != 1:
            raise SystemExit('fuxi(98): ' + name98 + ' anchor count '
                             + str(dwc_text98.count(anc98)))
    dwc_text98 = dwc_text98.replace(a99_anchor, a99_anchor + a99_c, 1)
    dwc_text98 = dwc_text98.replace(b99_anchor, b99_c + b99_anchor, 1)
    dwc_text98 = dwc_text98.replace(c99_anchor, c99_c + c99_anchor, 1)
    dwc_src98.write_text(dwc_text98)
    # fuxi(99): force-release ep0/ep1 SETUP-phase resources on reset
    dwc_src99 = staged / "usb/Dwc3.c"
    dwc_text99 = dwc_src99.read_text()
    e99_c = '        {\n            /* fuxi(99): Linux dwc3_gadget_reset_tracking force-ends\n             * every in-flight transfer on bus reset; this file\n             * skipped SETUP phase, orphaning the armed SETUP\n             * resource so the next ep0 STARTTRANSFER died CmdSts=1\n             * (t103 Q99B/Q95 corpse). Best-effort FORCERM. */\n            extern void fuxi_sbu_log(const char *);\n            static unsigned q99n;\n            unsigned w99, sh99;\n            char fl99[2];\n            uint32_t v99[6];\n            v99[0] = (uint32_t)d->active[0] |\n                     ((uint32_t)d->active[1] << 8);\n            v99[1] = d->resource[0];\n            if (d->active[0])\n                ep_command(d, 0, DWC3_DEPCMD_ENDTRANSFER |\n                           DWC3_DEPCMD_HIPRI_FORCERM |\n                           DWC3_DEPCMD_PARAM(d->resource[0]),\n                           0, 0, 0);\n            if (d->active[1])\n                ep_command(d, 1, DWC3_DEPCMD_ENDTRANSFER |\n                           DWC3_DEPCMD_HIPRI_FORCERM |\n                           DWC3_DEPCMD_PARAM(d->resource[1]),\n                           0, 0, 0);\n            if (q99n < 4u) {\n                q99n++;\n                v99[2] = rd(d, DWC3_DEPCMD(0));\n                v99[3] = rd(d, DWC3_DEPCMD(1));\n                v99[4] = rd(d, DWC3_DCTL);\n                v99[5] = rd(d, DWC3_DSTS);\n                fuxi_sbu_log("Q99E ");\n                for (w99 = 0; w99 < 6u; w99++) {\n                    for (sh99 = 32u; sh99 > 0u; sh99 -= 4u) {\n                        fl99[0] = "0123456789abcdef"[(v99[w99]\n                                                      >> (sh99 - 4u)) & 0xFu];\n                        fl99[1] = \'\\0\'; fuxi_sbu_log(fl99);\n                    }\n                    fuxi_sbu_log(" ");\n                }\n                fuxi_sbu_log("\\n");\n            }\n        }\n'
    e99_anchor = '        for (i = 0; i < EP_COUNT; i++) d->active[i] = 0;\n'
    if dwc_text99.count(e99_anchor) != 1:
        raise SystemExit('fuxi(99): anchor count '
                         + str(dwc_text99.count(e99_anchor)))
    dwc_text99 = dwc_text99.replace(e99_anchor, e99_c + e99_anchor, 1)
    dwc_src99.write_text(dwc_text99)
    # fuxi(173) G6: SCREENSHOT meta provenance stamp (E-17; see ALLOWED_IMPORTS
    # note). Writer fragments only - this TU keeps the zero-snprintf discipline.
    g173_anchor = '        (void)sxnu_control_writer_text(&writer, info.rle ? " encoding=rle" : " encoding=rgb");\n'
    g173_c = (
        '        /* fuxi(173): provenance stamp - until a live scanout witness\n'
        '         * exists, panel truth = naked eye + dputop census, never the\n'
        '         * shot; each shot self-reports its flip/ack state (G6). */\n'
        '        extern volatile uint32_t native_legacy_direct[14];\n'
        '        extern volatile uint32_t fuxi_display_ack_seen;\n'
        '        (void)sxnu_control_writer_text(&writer, " flips=");\n'
        '        (void)sxnu_control_writer_decimal(&writer, native_legacy_direct[0]);\n'
        '        (void)sxnu_control_writer_text(&writer, " ack=");\n'
        '        (void)sxnu_control_writer_decimal(&writer, fuxi_display_ack_seen);\n'
    )
    if dbg_text.count(g173_anchor) != 1:
        raise SystemExit('fuxi(173): shot-meta anchor count '
                         + str(dbg_text.count(g173_anchor)))
    dbg_text = dbg_text.replace(g173_anchor, g173_anchor + g173_c, 1)
    dbg_src.write_text(dbg_text)

    defines = [
        '-Oz',
        '-I' + str(staged),
        '-I' + str(staged / 'kernel'),
        '-I' + str(staged / 'include'),
        f'-DQUD_SOC_HEADER="{SOC_PROFILE}"',
        '-Dmaster_cpu=boot_cpu_id',
        '-Wno-reserved-identifier',
        '-Wno-pre-c11-compat',
        '-Wno-switch-default',
        '-Wno-missing-designated-field-initializers',
        '-Wno-unknown-warning-option',
    ]

    units = [(staged / u, Path(u).stem) for u in UPSTREAM_UNITS]
    units.append((GLUE_SOURCE, GLUE_SOURCE.stem))
    units.append((DEVICE / 'package/QcomRpmhUsb.c', 'QcomRpmhUsb'))
    objects: list[str] = []
    source_hashes = {
        str(p.relative_to(USB_ROOT)): sha256_file(p)
        for p in sorted(USB_ROOT.rglob('*'))
        if p.is_file() and p.suffix in ('.c', '.h')
    }
    source_hashes['package/BootUsbDebugGlue.c'] = sha256_file(GLUE_SOURCE)
    source_hashes['package/QcomRpmhUsb.c'] = sha256_file(DEVICE / 'package/QcomRpmhUsb.c')
    source_hashes['package/QcomRpmh.c'] = sha256_file(DEVICE / 'package/QcomRpmh.c')
    source_hashes['package/QcomRpmh.h'] = sha256_file(DEVICE / 'package/QcomRpmh.h')
    source_hashes['scripts/build-fuxi-usb-debug.py'] = sha256_file(Path(__file__).resolve())

    for src, stem in units:
        if not src.is_file():
            raise SystemExit(f'missing source unit: {src}')
        obj = OUT / f'{stem}.o'
        log_path = OUT / f'{stem}.log'
        cmd = [*flags, *defines, '-c', str(src), '-o', str(obj)]
        proc = subprocess.run(cmd, cwd=cwd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        log_path.write_bytes(proc.stdout)
        if proc.returncode != 0:
            raise SystemExit(f'Failed compiling {src} (exit {proc.returncode}):\n{proc.stdout.decode(errors="replace")}')
        objects.append(str(obj))

    archive = OUT / 'libQcomXnuUsbDebug.a'
    archive.unlink(missing_ok=True)
    subprocess.run([ar, 'rcs', str(archive), *objects], check=True)

    def symbols(mode: str) -> set[str]:
        lines = subprocess.check_output([nm, mode, '--extern-only', str(archive)], text=True).splitlines()
        return {line.split()[-1] for line in lines if line.strip() and not line.endswith(':')}

    defined = symbols('--defined-only')
    external = symbols('--undefined-only') - defined
    unexpected = external - ALLOWED_IMPORTS
    if unexpected:
        raise SystemExit(f'Unexpected external XNU imports in libQcomXnuUsbDebug.a: {sorted(unexpected)}')
    missing_exports = REQUIRED_EXPORTS - defined
    if missing_exports:
        raise SystemExit(f'Missing public QcomXnuUsbDebug exports: {sorted(missing_exports)}')

    native_imports = subprocess.check_output([nm, '--undefined-only', str(OUT / 'QcomXnuUsbDebug.o')], text=True)
    if any(s in native_imports for s in ('QcomUsbEnterIdentityDma', 'QcomUsbRestoreDma')):
        raise SystemExit('Identity DMA fallback unexpectedly referenced by QcomXnuUsbDebug.o')

    archive_sha = sha256_file(archive)
    report = {
        'soc': SOC_PROFILE,
        'compile_record_sha256': hashlib.sha256(record_bytes).hexdigest(),
        'archive_sha256': archive_sha,
        'external_imports': sorted(external),
        'public_exports': sorted(REQUIRED_EXPORTS),
        'source_sha256': source_hashes,
    }
    report_path.write_text(json.dumps(report, indent=2) + '\n')

    if archive_sha != previous_archive_sha:
        KERNEL_UNSTRIPPED.unlink(missing_ok=True)

    print(f'Built fuxi QcomXnuUsbDebug archive ({len(units)} units, {len(external)} XNU imports, sha256 {archive_sha[:16]}...)')


if __name__ == '__main__':
    main()
