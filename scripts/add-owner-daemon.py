#!/usr/bin/env python3
"""Splice owner LaunchDaemons (staged bin/ + daemons/) into a FROZEN owner addon and owner trust bundle.

Boot-time launchd does not scan /System/Library/LaunchDaemons for owner jobs: it consumes the addon's
xpc/launchd.plist cache (built and detached-signed by build-boot-runtime.merge_launchd_cache), and AMFI only
executes binaries whose cdhash sits in the appended owner trust module. So an owner daemon needs all three
of: binary under wifi-bin/, its job merged into the cache + cache re-signed, and the new cdhashes appended
as one more trust module. This script does exactly that in one pass, reusing build-boot-runtime's own
merge/sign/verify code so the byte shapes match what boot expects.

usage: add-owner-daemon.py ADDON_IN ADDON_OUT TRUST_IN TRUST_OUT STAGED_DIR
STAGED_DIR holds bin/ (mach-o executables) and daemons/*.plist (org.unixnu.* labels)."""
import importlib.util
import sys
from pathlib import Path

BOARD = Path(__file__).resolve().parents[1]


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def main():
    if len(sys.argv) != 6:
        sys.exit(__doc__)
    addon_in, addon_out, trust_in, trust_out = map(Path, sys.argv[1:5])
    stage = Path(sys.argv[5]).resolve()
    bindir, daemons = stage / 'bin', stage / 'daemons'
    jobs = sorted(daemons.glob('*.plist'))
    if not bindir.is_dir() or not jobs:
        sys.exit('staged dir needs bin/ and daemons/*.plist: ' + str(stage))

    unixnu = BOARD.parent / 'UniXNU' / 'scripts'
    br = load('build_boot_runtime', unixnu / 'build-boot-runtime.py')
    aad = load('addon_add_dir', unixnu / 'addon-add-dir.py')
    import plistlib

    files = dict((n, (mode, body)) for n, mode, body in aad.read(addon_in))
    if 'xpc/launchd.plist' not in files:
        sys.exit('addon has no xpc/launchd.plist cache: ' + str(addon_in))

    work = addon_out.parent / (addon_out.name + '.owner-daemon-work')
    work.mkdir(parents=True, exist_ok=True)
    cache = work / 'launchd.plist'
    cache.write_bytes(files['xpc/launchd.plist'][1])
    merged = plistlib.loads(cache.read_bytes())
    for path in jobs:
        job = plistlib.loads(path.read_bytes())
        if not job['Label'].startswith('org.unixnu.'):
            sys.exit('owner service label required: ' + str(path))
        key = '/System/Library/LaunchDaemons/' + path.name
        if key in merged['LaunchDaemons']:
            print('already merged: ' + key)
            continue
        merged['LaunchDaemons'][key] = job
        print('merging: ' + key)
    # merge_launchd_cache asserts against the source, so write the merged dict back with the
    # same serializer it uses, then detached-sign like sign_launchd_cache does.
    import plistlib as _p
    cache.write_bytes(_p.dumps(merged, fmt=_p.FMT_XML, sort_keys=False))
    br.run('plutil', '-convert', 'binary1', str(cache))
    assert _p.loads(cache.read_bytes()) == merged
    sig_report = br.sign_launchd_cache(cache)
    print('cache:', sig_report)

    xpc = work / 'xpc'
    xpc.mkdir(exist_ok=True)
    cache.replace(xpc / 'launchd.plist')
    (work / 'launchd.plist.sig').replace(xpc / 'launchd.plist.sig')

    import subprocess
    subprocess.run([
        sys.executable, str(unixnu / 'addon-add-dir.py'),
        str(addon_in), str(addon_out),
        'xpc', str(xpc), 'wifi-bin', str(bindir), 'daemons', str(daemons),
    ], check=True)

    hashes = []
    for exe in sorted(bindir.iterdir()):
        if exe.is_file():
            h = br.verified_cdhash(exe)
            print('trust exe', exe.name, h)
            hashes.append(h)
    h = br.verified_cdhash(xpc / 'launchd.plist', xpc / 'launchd.plist.sig')
    print('trust cache', h)
    hashes.append(h)

    subprocess.run([
        sys.executable, str(unixnu / 'trust-append-module.py'),
        str(trust_in), str(trust_out), *hashes,
    ], check=True)
    print('OWNER-DAEMON-SPLICE-OK', addon_out.name, trust_out.name)


if __name__ == '__main__':
    main()
