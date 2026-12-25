#!/usr/bin/env python3
"""Build and sign fuxi-crashpeek (crash-report digest daemon) into a staging dir.

Emits bin/fuxi-crashpeek and daemons/org.unixnu.fuxi.crashpeek.plist. Splice into
the GPU addon with UniXNU scripts/addon-add-dir.py using the existing wifi-bin
(-> /usr/libexec) and daemons (-> LaunchDaemons) prefixes, exactly where
fuxi-logdump/fuxi-anisetted live (see build-111.sh for the call)."""
import plistlib
import subprocess
import sys
from pathlib import Path

DEVICE = Path(__file__).resolve().parents[1]
out = Path(sys.argv[1]).resolve()
out.mkdir(parents=True, exist_ok=True)

sdk = subprocess.check_output(['xcrun', '--sdk', 'iphoneos', '--show-sdk-path'], text=True).strip()
b = out / 'bin/fuxi-crashpeek'
b.parent.mkdir(exist_ok=True)
subprocess.run([
    'xcrun', 'clang',
    '-target', 'arm64e-apple-ios27.0',
    '-isysroot', sdk,
    '-O2', '-g0', '-fobjc-arc', '-Wall',
    '-framework', 'Foundation',
    str(DEVICE / 'package/fuxi-crashpeek.m'),
    '-o', str(b),
], check=True)
b.chmod(0o755)

ent = out / 'crashpeek-entitlements.plist'
ent.write_bytes(plistlib.dumps({
    'com.apple.private.security.no-container': True,
    'com.apple.private.security.no-sandbox': True,
    'platform-application': True,
}))
subprocess.run([
    'codesign', '--force', '--sign', '-', '--pagesize', '4096',
    '--identifier', 'org.unixnu.fuxi.crashpeek',
    '--entitlements', str(ent), str(b),
], check=True)
subprocess.run(['codesign', '--verify', '--strict', str(b)], check=True)

job = {
    'Label': 'org.unixnu.fuxi.crashpeek',
    'ProgramArguments': ['/usr/libexec/fuxi-crashpeek'],
    'RunAtLoad': True,
    'KeepAlive': {'SuccessfulExit': False},
    'ThrottleInterval': 10,
    'UserName': 'root',
    'ProcessType': 'Adaptive',
}
d = out / 'daemons/org.unixnu.fuxi.crashpeek.plist'
d.parent.mkdir(exist_ok=True)
d.write_bytes(plistlib.dumps(job))
print('CRASHPEEK-BUILT', b)
