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
#define FUXI_GDSCR_PHY 0x50018u
#define FUXI_GDSCR_USB30 0x39004u
#define FUXI_BCR_USB30 0x39000u
#define FUXI_BCR_QUSB2PHY 0x12000u
static vm_offset_t fuxi_tcsr_va, fuxi_eusb2_va;
/* Boot-freeze telemetry: the QUD-V box keeps redrawing verdict[6] for
 * 130s, so if a register access dies the ladder freezes at the last
 * completed step and names the fatal stage. */
#define FUXI_STEP(b) do { __atomic_fetch_or(&fuxi_qud_verdict[6], (b), __ATOMIC_RELEASE); barrier(0); } while (0)

static volatile uint32_t *fuxi_gcc(uint32_t off)
{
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
    static const uint16_t offs[]  = {0x94,0x50,0x54,0x130,0x98,0xb8,0x54,0x5c,
                                     0x60,0x60,0x58,0x68,0x68,0x6c,0x70,0x6c};
    static const uint16_t masks[] = {0x02,0x02,0x09,0x04,0x40,0x01,0x70,0xff,
                                     0x0f,0xf0,0xfe,0xfc,0x03,0x1f,0x07,0xc0};
    static const uint16_t vals[]  = {0x02,0x02,0x09,0x04,0x00,0x01,0x40,0xc8,
                                     0x00,0x00,0x00,0x20,0x01,0x10,0x00,0x40};
    unsigned int i;
    if (!fuxi_eusb2_va) return;
    for (i = 0; i < sizeof(offs) / sizeof(offs[0]); i++) {
        volatile uint32_t *p = (volatile uint32_t *)(uintptr_t)(fuxi_eusb2_va + offs[i]);
        barrier(0); *p = (*p & ~(uint32_t)masks[i]) | vals[i]; barrier(0);
    }
}
static int fuxi_usb_power_on(void)
{
    if (!fuxi_tcsr_va) return 0;
    FUXI_STEP(0x10u);
    if (!fuxi_gdsc(FUXI_GDSCR_PHY)) return 0;
    FUXI_STEP(0x20u);
    if (!fuxi_gdsc(FUXI_GDSCR_USB30)) return 0;
    FUXI_STEP(0x40u);
    fuxi_bcr_toggle(FUXI_BCR_USB30, 20);
    FUXI_STEP(0x80u);
    if (!fuxi_rcg(0x3902c, (1u << 8) | 5u)) return 0;
    FUXI_STEP(0x100u);
    if (!fuxi_rcg(0x39044, 0)) return 0;
    FUXI_STEP(0x200u);
    if (!fuxi_branch(0x39088)) return 0;
    FUXI_STEP(0x400u);
    if (!fuxi_branch(0x39018)) return 0;
    FUXI_STEP(0x800u);
    if (!fuxi_branch(0x3908c)) return 0;
    FUXI_STEP(0x1000u);
    if (!fuxi_branch(0x39024)) return 0;
    FUXI_STEP(0x2000u);
    if (!fuxi_branch(0x39028)) return 0;
    FUXI_STEP(0x4000u);
    fuxi_tcsr_rmw(0x118, 1u);
    fuxi_tcsr_rmw(0x108, 1u);
    delay_us(0, 100);
    FUXI_STEP(0x8000u);
    fuxi_bcr_toggle(FUXI_BCR_QUSB2PHY, 150);
    FUXI_STEP(0x10000u);
    fuxi_eusb2_init();
    delay_us(0, 1000);
    FUXI_STEP(0x20000u);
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
     * reached the qualified bring-up. */
    fuxi_tcsr_va = ml_io_map((vm_offset_t)FUXI_TCSR_BASE, 0x1000u);
    fuxi_eusb2_va = ml_io_map((vm_offset_t)FUXI_EUSB2_BASE, 0x200u);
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
        if (((*fuxi_gcc(FUXI_GDSCR_PHY) >> 31) & 1u) == 0 ||
            ((*fuxi_gcc(FUXI_GDSCR_USB30) >> 31) & 1u) == 0) {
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
        if (result == QusbPowerDomainOff || result == QusbResetAsserted ||
            result == QusbClockOff) {
            FUXI_STEP(0x40000u);
            if (((__atomic_load_n(&fuxi_qud_verdict[6], __ATOMIC_ACQUIRE)) & 0x20000u) == 0) {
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
    FUXI_STEP(0x100000u);
'''
    for anchor in (helper_anchor, map_anchor, refuse_anchor):
        if dbg_text.count(anchor) != 1:
            raise SystemExit(f'QcomXnuUsbDebug.c fuxi-recovery anchor not unique in {dbg_src}')
    dbg_text = dbg_text.replace(helper_anchor, helpers + helper_anchor, 1)
    dbg_text = dbg_text.replace(map_anchor, map_anchor + refclk_op, 1)
    dbg_text = dbg_text.replace(refuse_anchor, refuse_op, 1)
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
    objects: list[str] = []
    source_hashes = {
        str(p.relative_to(USB_ROOT)): sha256_file(p)
        for p in sorted(USB_ROOT.rglob('*'))
        if p.is_file() and p.suffix in ('.c', '.h')
    }
    source_hashes['package/BootUsbDebugGlue.c'] = sha256_file(GLUE_SOURCE)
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
