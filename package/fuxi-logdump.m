// SPDX-License-Identifier: MIT
// fuxi iOS 27 log dump (2026-12-05), after the iOS 17 port's package/fuxi-logdump.m (ljhhkx529/unixnu-fuxi 99f33e2).
//
// The unified log is not persisted on this port, so its history cannot be read; the live stream can (what `log stream` uses:
// LoggingSupport's os_activity_stream). This daemon follows it and keeps the messages of the processes behind Apple's online
// services (App Store, accounts, FairPlay, activation, push, attestation, weather, location, trust), and prints them:
//   - to stdout, which the launchd job hands to /dev/console: the serial capture carries only critical/error/fault "FXLOG"
//     lines (rate limited, no disk writes, INFO/DEBUG omitted to keep boot overhead minimal).
// Optional: /private/var/ngpu/etc/logdump/processes.txt, one process name (or path part) per line, replaces the built-in list.
#import <Foundation/Foundation.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/sysctl.h>
#include <unistd.h>
#include <time.h>
#include <dirent.h>
#include <sys/stat.h>
#include <mach/mach.h>

// servers/bootstrap.h is not shipped in the public iPhoneOS SDK; these are libSystem's
// real symbols, declared locally (same shape as macOS's servers/bootstrap.h).
extern mach_port_t bootstrap_port;
extern kern_return_t bootstrap_look_up(mach_port_t bp, const char *service_name, mach_port_t *sp);

// The public ActivityStreamAPI.h entry, with the extra word the iOS 17 port found after proc_id; which of the two layouts this
// system uses is decided per entry from where the image path pointer is (see imagePath).
typedef struct fx_stream_entry {
    uint32_t type;
    int32_t pid;
    uint64_t proc_id;
    uint64_t word16;
    uint64_t word24;
    uint64_t word32;
    uint64_t word40;
    uint64_t word48;
    uint64_t word56;
    uint8_t rest[];
} fx_stream_entry;
typedef bool (^fx_stream_block)(fx_stream_entry *entry, int error);

static const char *const kDefaultProcesses[] = {
    "SpringBoard", "Preferences",
    "Setup", "budd", "mobileactivationd", "purplebuddy",
    "AppStore", "appstored", "itunesstored", "familycircled",
    "fuxi-anisetted", "fuxi-sapd", "installd", "fuxi-sensord", "cameracaptured",
    "wifid", "wifip2pd", "mDNSResponder", "rapportd", "PerfPowerServices", "powerd",
    "bluetoothd", "sharingd", "nearbyd", "audioaccessoryd", "SharingViewService", "HeadphoneProxService", "AirDrop",
    "AegirPoster", "PosterBoard",
    // fuxi(a56): keyboard-host + crashloop watch (a54 verdicts: InputUI/kbd/dasd/backboardd
    // were all FXLOG-invisible; keyboard RKW created 5x with onScreen:Y and zero RX reply,
    // dasd crashlooped 16 reports in one boot session, backboardd hosts display-services MIG).
    // fuxi(a57): + RemoteViewServices (the UIKeyboard remote-view host: the a56 window
    // showed InputUI scene build -> 59 s gap -> RKW with zero visibility inside it).
    "InputUI", "kbd", "dasd", "backboardd", "RemoteViewServices",
    // fuxi(a74): MG-cache builder watch. 48 clients ENOENT the MobileGestalt cache every
    // boot; MobileGestaltHelper (pid sighted as p=123) prints ZERO MGCache lines - the
    // roster is the only way to see whether it refuses, fails, or never wakes.
    "MobileGestaltHelper",
    // fuxi(a77): torch/capture upstream watch (a76 verdicts: torch icon present
    // but dead on press with ZERO cameracaptured rows; camera opens yet never
    // captures - the request dies upstream of the capture agent, so watch the
    // ControlCenter toggle and the Fig/media layer that owns it).
    "Camera", "mediaserverd", "mediaremoted", "ControlCenter",
    // fuxi(a102): WiFi-password Availability client watch. a99 (R283) caught
    // Preferences eating 3x "Availability check timed out" + NSCocoaErrorDomain
    // 4099 on com.apple.SharingServices while sharingd itself main-parked; the
    // Mach-name layer is since exhausted (a101/a102), so the client-side XPC
    // chatter in the 40 s window must speak from user land too. The iOS-27
    // wifi-pane/sheet host is the WirelessApplications family on the org port;
    // the exact 4099 client is INFERRED, not proven, so the roster carries
    // deliberate extras (a watch entry costs bandwidth only when that proc
    // emits critical/error/fault lines).
    "WirelessApplications", "preferencesd", "AppSupport", "UserEventAgent",
    "NativeAdrenoMetalPlugin.dylib",
};
static char gProcesses[96][48];
static unsigned gProcessCount;

static void loadProcesses(void)
{
    FILE *f = fopen("/private/var/ngpu/etc/logdump/processes.txt", "r");
    char line[64];
    while (f && fgets(line, sizeof line, f) && gProcessCount < 96) {
        line[strcspn(line, "\r\n#")] = 0;
        if (line[0]) strlcpy(gProcesses[gProcessCount++], line, sizeof gProcesses[0]);
    }
    if (f) fclose(f);
    if (gProcessCount) return;
    for (unsigned i = 0; i < sizeof kDefaultProcesses / sizeof kDefaultProcesses[0] && i < 96; ++i)
        strlcpy(gProcesses[gProcessCount++], kDefaultProcesses[i], sizeof gProcesses[0]);
}

static bool plausible(uint64_t p)
{
    return p >= 0x100000000ULL && p < 0x1000000000ULL;   // strings need not be aligned (round 19 kept nothing)
}

// The image path: at word40 in the layout with the extra word, else at word32. A pointer counts when it is plausible and
// points at "/". *messageOffset gets where the log message starts.
static const char *imagePath(const fx_stream_entry *e, size_t *messageOffset)
{
    // fuxi round 22: the iOS 27 entry is packed on 4 bytes (round 21 raw dump): pointers at 20 and 28. The message is taken
    // to follow the path pointer by 24 bytes, as in the older layouts (path +24 = message).
    static const size_t at[] = {28, 20, 40, 32};
    for (unsigned k = 0; k < 4; ++k) {
        uint64_t p;
        memcpy(&p, (const uint8_t *)e + at[k], 8);
        if (plausible(p) && *(const char *)(uintptr_t)p == '/') {*messageOffset = at[k] + 24; return (const char *)(uintptr_t)p;}
    }
    return NULL;
}

static bool wanted(const char *path)
{
    const char *name = strrchr(path, '/');
    name = name ? name + 1 : path;
    for (unsigned i = 0; i < gProcessCount; ++i) {
        if (!strcmp(name, gProcesses[i])) return true;
        if (strchr(gProcesses[i], '/') && strstr(path, gProcesses[i])) return true;
    }
    return false;
}

static bool noisy(const char *text)
{
    static const char *const skip[] = {
        "MediaSafetyNet", "runningboardd", "Decoded RBSProcessHandle",
        "Received state update", "Update skipped", "Hit the server",
        "CFPrefsManagedSource", "Update delivered for", "Country code",
        "country code", "Ping timer fired", "IOPowerSources",
        "com.apple.iokit.powerdxpc", "Monitoring process with pid",
        "Updating configuration of monitor", "Successfully synced configuration",
        "VirtualAudio_PlugIn.mm:5943", "VirtualAudio_PlugIn.mm:6300", "VirtualAudio_PlugIn.mm:6303",
        "Checking whether the alternate", "Alternate device specification",
        "Creating alternate vad specification",
        "HALS_IOStreamDSP.cpp:756", "HALS_IOStreamDSP.cpp:642",
        "BindingEvaluator::CreateWithBundleInfo", "Truncating a list of bindings",
        "Successfully built alternate concrete route", "Alt VAD type", "Attempt ActivateFor",
        "Using cached colistening", "Applying PolicyMute",
        "nw_", "CFPrefs", "CloudKit", "APSConnection", "CKErrorDomain",
        "Transaction created", "Transaction released", "rtaid::Manager",
        "MXAccessor.mm", "AudioSessionServerImpCommon.mm", "CMSMDebugUtility",
        "Evaluating dispatch of UIEvent", "Sending UIEvent", "CADisplayLink",
        "Reloading input views", "FigPlayMonitor", "MX_SystemStatus",
        "MX_RunningBoardServices", "DetectorNode.cpp", "Detector.cpp",
        "SpatializationManager", "SessionCore_NotificationHandlers",
        "AVAudioSessionCallbackDispatcher", "SessionMap.mm",
        "AVAudioSessionCachingUtils", "Recording audio file exists",
        "AudioSessionClock", "audioSessionClock_GetAnchorTime",
        "Sampling value:", "Flush manager", "personaAttributesForPersonaType",
        "Current reporterIDs", "Destroying reporter", "Stopping reporter",
        "Sending message. { reporterID=",
        "discoveryManager_updateDiscoveryModeForType", "figXPCConnection_validateReplyType",
        "com.apple.coremedia.endpointmanager.xpc", "exceeded 60 renewals per 60.0 minutes",
        "CILoadBinaryArchive Failed loading", "loadArchiveWithURL:",
        /* fuxi(a36): owner noise blacklist 12-28 - XPC lifecycle boilerplate
         * shared by every watched proc; faces we act on ride kernel [fuxi-*]
         * rows and the crash-peek, never these. */
        "invalidated because the", "activating connection: mach=",
        "Requesting container lookup", "Database was seeding",
        "Interface not represented in list", "RegisterRequestID",
        /* fuxi(a36b): battery/connectivity provisioning-gap boilerplate
         * (12-28 noise review: known payload faces repeating per boot;
         * kernel [fuxi-battery]/[fuxi-qrtr] rows stay as witnesses). */
        "invalidated after a failed init", "Connection has been invalidated",
        "failed to do a bootstrap look-up", "[nearbysync]", "cloud keychain",
        "user-controllable-sync", "auto-join", "AutoJoin", "Auto-Join",
        "Auto-hotspot", "WiFi Join notification", "health data",
        "battery pack", "auth state for pack", "auth not passing",
        "notChargingReason", "IPv4 Primary interface", "_handleScanResults",
        "ExtensionsCache", "marconi-bt: Unable to match",
        "available devices count: 0", "available batteryInfos count: 0",
    };
    for (unsigned i = 0; i < sizeof skip / sizeof skip[0]; ++i) if (strstr(text, skip[i])) return true;
    return false;
}

static bool urgent(const char *text)
{
    static const char *const words[] = {
        "rror", "ail", "fault", "ault", "denied", "Denied", "nvalid", "nable to", "annot",
        "imeout", "imed out", "rejected", "not allowed", "unsupported", "nsupported",
        "EXCEPTION", "Exception", "Terminating", "unrecognized", "ASSERTION", "PRECONDITION", "CAException", "ExceptionBarrier",
        "Could not", "Unknown product", "Initial route", "SubPort", "ssrc",
        "ShengAudio:", "19.2MHz", "AHSFirmwareReadyNotifier",
        "AQMEIO", "AudioQueue", "-66681", "StartIO", "StartInput",
        "DigitalMic", "PlayAndRecord", "ClientEntry.mm:921", "SynthOutput.mm:725",
        "fuxi-camera-hal", "ISPCapture", "ISP.mediacapture", "BWFigCapture", "FigCapture",
        "[fuxi-metal-refuse]", "native-metal:", "protection", "[fuxi-sensord]", "GeneralMaps", "MKMapSnapshot", "VectorKit",
        "Activation", "activation", "Buddy", "buddy", "Setup", "Passcode", "passcode", "Biometric", "Pearl", "Keybag",
        "FuxiAppleID", "FuxiStore", "FuxiMescal", "FuxiInstalld", "FuxiAutoLock", "AARequest", "AAResponse", "AAAbsintheSigner", "AKURLSessHdrs", "AKSessionHeaders",
        "AKAnisette", "AIASSession", "WireReq", "fuxi-anisetted", "fuxi-sapd", "anisette", "AuthKit", "AppleAccount", "GrandSlam",
        "AKAuthentication", "authkit", "fairplay",
        "PencilKit", "InstalledApps", "SettingsHost", "AppSystemSettings",
        "AMSBag", "AMSError", "Journaling", "Moments", "Freeform", "Podcasts", "MobileStore", "Translate",
        "AppStore", "appstored", "itunesstored", "jetpackassetd", "Music", "amsengagementd", "storekitd", "itunescloudd", "Weather", "weatherd", "kbsync", "Mescal", "FairPlay",
        "AutoJoin", "autojoin", "auto-join", "Auto-Join", "KnownNetwork", "WiFiAutoJoin", "FirstAutoJoin",
        "AppleSmartBattery", "BatteryHealth", "PLBatteryAgent", "AirPods",
        "awdl0", "AWDL", "AirDrop", "wifip2pd", "Bonjour", "8770", "[Prox]", "ProxCard",
        "SharingViewService", "HeadphoneProxService", "[fuxi-buddy]", "RemoteAlert",
        "BLE Prox", "SFBLEDevice", "ProximityEstimator", "PRProximity", "Bubble", "Type 5", "type 5",
        "Bonjour Server", "Removing up ticks", "CBAdvertiser", "Identities resolve",
        "estimatedProximity", "didEstimate", "WxSetup", "WxStatus", "Headphone", "headphone",
        "#ni_estimator", "ni_estimator", "devicePresence", "PRDaemon", "nearbyd",
        "Aegir", "NanoUniverse", "MTL", "EXC_", "SIGABRT", "SIGSEGV", "Crash", "corpse",
    };
    for (unsigned i = 0; i < sizeof words / sizeof words[0]; ++i) if (strstr(text, words[i])) return true;
    return false;
}

static double now(void)
{
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (double)t.tv_sec + t.tv_nsec / 1e9;
}

// fuxi(a46): hoisted from main() — the beat thread reads the counters for its
// status line and needs the boot instant; they were main-scope statics, which
// made the beat loop non-portable off main.
static double gStarted;
static double windowStart, bleProxLastPrint;
static unsigned windowLines, dropped, seen, kept, printed, bleProxSuppressed;



static void fuxi_crash_peek(const char *needle, size_t maxBytes, char *lastSig)
{
    // fuxi(a42): per-needle report-signature dedup + roster. The crash directory
    // is scanned every probe pass now (early dense schedule); an unchanged
    // (roster-count, newest-mtime, newest-path) signature costs ONE line instead of
    // a re-dump. The roster prints matching .ips names = the directory naming face
    // (was the report written at all, and under what name).
    char roster[16][160];
    time_t rosterM[16];
    int rosterN = 0;
    static const char *dirs[] = {
        "/var/mobile/Library/Logs/CrashReporter",
        "/Library/Logs/DiagnosticReports",
    };
    char best[1024];
    best[0] = '\0';
    time_t bestM = 0;
    for (size_t d = 0; d < sizeof(dirs) / sizeof(dirs[0]); ++d) {
        DIR *dir = opendir(dirs[d]);
        if (!dir) continue;
        struct dirent *de;
        while ((de = readdir(dir)) != NULL) {
            if (!strstr(de->d_name, needle) || !strstr(de->d_name, ".ips")) continue;
            char full[1024];
            snprintf(full, sizeof(full), "%s/%s", dirs[d], de->d_name);
            struct stat sb;
            if (stat(full, &sb) != 0) continue;
            if (rosterN < (int)(sizeof(roster) / sizeof(roster[0]))) {
                strlcpy(roster[rosterN], de->d_name, sizeof(roster[0]));
                rosterM[rosterN] = sb.st_mtime;
                ++rosterN;
            }
            if (sb.st_mtime > bestM) { bestM = sb.st_mtime; strlcpy(best, full, sizeof(best)); }
        }
        closedir(dir);
    }
    char sig[256];
    snprintf(sig, sizeof(sig), "%d:%lld:%s", rosterN, (long long)bestM, best);
    if (lastSig[0] && strcmp(sig, lastSig) == 0) {
        printf("[fuxi-jobs] cr| %s unchanged (n=%d)\n", needle, rosterN);
        fflush(stdout);
        return;
    }
    strlcpy(lastSig, sig, 256);
    for (int i = 0; i < rosterN; ++i)
        printf("[fuxi-jobs] cr| roster %s mtime=%lld\n", roster[i], (long long)rosterM[i]);
    if (!best[0]) { printf("[fuxi-jobs] cr| no %s report found\n", needle); fflush(stdout); return; }
    // fuxi(a28) knife C: wall-clock age gate (deep-a26 tension: a Dec-26
    // stale report rode a Dec-28 boot as if it were fresh blood). The crash
    // directory never clears across boots, so mtime vs now is the only
    // freshness face.
    long long age_h = ((long long)time(NULL) - (long long)bestM) / 3600;
    printf("[fuxi-jobs] cr| newest %s mtime=%lld age_h=%lld%s\n", best, (long long)bestM,
        age_h, age_h > 24 ? " STALE" : "");
    // fuxi(a43): key-window scanner replaces the head-serial dump. The a42 ride
    // (P-SAME + P-EMPTY) proved the SpringBoard .ips carries its decision content
    // BELOW the head window: the termination section, the BoardServices refusal
    // string and the faulting-thread frames all ride past the first head dump,
    // and the refusal-reason tokens are absent from the logd stream entirely.
    // Streaming the head is blind there; scan for tokens and print a byte window
    // around each hit. Same signature dedup gates the pass: a stable crash dir
    // still costs ONE line, and the scan only re-fires on a new/changed report.
    FILE *fp = fopen(best, "rb");
    if (!fp) { printf("[fuxi-jobs] cr| open-failed\n"); return; }
    static char txt[262144 + 1];
    const size_t got = fread(txt, 1, sizeof(txt) - 1, fp);
    fclose(fp);
    txt[got] = '\0';
    for (size_t i = 0; i < got; ++i)
        if (txt[i] == '\n' || txt[i] == '\r' || txt[i] == '\0') txt[i] = '~';
    printf("[fuxi-jobs] cr| scan %s size=%zu\n", needle, got);
    static const char *const toks[] = {
        "\"termination\"", "failed to find service", "sbdisplay", "BSService",
        "\"exception\"", "\"signal\"", "EXC_BREAKPOINT", "\"faultingThread\"",
        "\"triggered\"", "\"frames\":[", "display.services",
        // fuxi(a47): the both-defined fatal message head gets its OWN token with
        // a forward-biased wide window so env=%@ (our JSON) and the head of the
        // runtime info=%@ dictionary both fit in one printed row.
        "cannot be defined in both",
        // fuxi(a74): imageIndex -> binary map so the frames windows symbolicate offline
        // (dasd SIGABRT hunt).
        "\"usedImages\"",
    };
    (void)maxBytes;  // head-serial cap retired by the scanner
    size_t budget = 12800;  // a74: a73 starved before "frames":[ - dasd .ips repeats exception/termination 15x each
    for (size_t t = 0; t < sizeof(toks) / sizeof(toks[0]); ++t) {
        int hits = 0;
        // a74: these strings repeat once per crash entry in a multi-entry .ips with
        // identical content; one window carries the face (dasd: 15x each starved frames).
        const int dupTok = (!strcmp(toks[t], "\"termination\"") || !strcmp(toks[t], "\"exception\"")
            || !strcmp(toks[t], "\"signal\"") || !strcmp(toks[t], "\"faultingThread\"")
            || !strcmp(toks[t], "\"triggered\""));
        const char *p = strstr(txt, toks[t]);
        while (p && hits < 4 && budget >= 400) {
            const long off = (long)(p - txt);
            const int wide = strcmp(toks[t], "cannot be defined in both") == 0;
            // a64 (a63 ride): the dasd cr| line died right at "id":927 - the faulting
            // thread's frames array lives PAST the 340 B window. Forward-biased wide
            // window on "frames":[ so threads[0] (faultingThread:0 in every .ips seen)
            // rides the log line; capped at two windows so the 6400 B budget survives.
            const int framesTok = strcmp(toks[t], "\"frames\":[") == 0;
            const int imagesTok = strcmp(toks[t], "\"usedImages\"") == 0;
            if (framesTok && hits >= 2) break;
            if (dupTok && hits >= 1) break;
            long start = off - (wide ? 40 : framesTok ? 12 : imagesTok ? 20 : 160);
            if (start < 0) start = 0;
            int len = wide ? 1500 : framesTok ? 2400 : imagesTok ? 2000 : 340;
            if ((size_t)start + (size_t)len > got) len = (int)(got - (size_t)start);
            if ((size_t)len > budget) len = (int)budget;  // a74: clamp (old code could wrap the size_t)
            printf("[fuxi-jobs] cr| %s#%d@%ld %.*s\n", needle, hits, off, len, txt + start);
            budget -= (size_t)len;
            ++hits;
            p = strstr(p + 1, toks[t]);
        }
    }
    fflush(stdout);
}

// fuxi(a20): the payload has no launchctl (fuel hunt: zero hits on the OS volume and
// SystemCryptex), so every a18/a19 launchctl leg was dead-on-arrival (rc=32512=127).
// A bootstrap_look_up of a MachServices name IS launchd's on-demand trigger: a registered
// service returns a port, a never-started loadable job gets spawned by launchd (its birth
// lands in the kernel-side [fuxi-ex] exec witness), and an unregistered name comes back
// unknown-service (= the registration wall itself). Child processes keep a blocking spawn
// from freezing the beat loop.
// fuxi(a23) probe trim (a22 verdicts): launchctl-access legs retired (a19: launchctl is
// structurally absent, rc=32512). WindowServer + perftoolsd targets retired: the
// WindowServer BINARY is absent from BOTH payload generations (era desktop booted with
// no WindowServer on disk = red herring, never a discriminator), perftoolsd rode along.
// dasd lookup retired: its name dies with each crashloop exit, confounding the control
// face (a22: kr=0x44e while dasd exec'd 16x); the dasd .ips crash-peek stays.
static void fuxi_lookup_one(const char *name, int viaChild)
{
    if (viaChild) {
        const pid_t pid = fork();
        if (pid == 0) {
            mach_port_t sp = MACH_PORT_NULL;
            const kern_return_t kr = bootstrap_look_up(bootstrap_port, name, &sp);
            printf("[fuxi-lk*] %s kr=0x%x\n", name, kr);
            fflush(stdout);
            _exit(0);
        }
        printf("[fuxi-lk] %s child=%d\n", name, (int)pid);
        return;
    }
    mach_port_t sp = MACH_PORT_NULL;
    const kern_return_t kr = bootstrap_look_up(bootstrap_port, name, &sp);
    printf("[fuxi-lk] %s kr=0x%x%s\n", name, kr, sp != MACH_PORT_NULL ? " +port" : "");
    if (sp != MACH_PORT_NULL) mach_port_deallocate(mach_task_self(), sp);
}

static void fuxi_lookup_probe(double at)
{
    printf("[fuxi-lk] probe t=%.0f\n", at);
    fuxi_lookup_one("com.apple.logd", 0);            // control: registered and running
    // fuxi(a29) knife C2: a22-a28 probed a name that was NEVER registered.
    // The kbd job plist (launchd boot cache, offline audit 12-28) registers
    // com.apple.TextInput / .rdt / .emoji / ... but NOT "com.apple.TextInput.kbd",
    // so kr=0x44e was BY DESIGN, not a spawn black hole. rdt IS a registered
    // kbd MachService: its lookup is the real on-demand birth trigger; kbd
    // stays as the negative control and must keep answering 0x44e.
    fuxi_lookup_one("com.apple.TextInput.rdt", 1);   // registered: birth test
    fuxi_lookup_one("com.apple.TextInput.kbd", 1);   // control: unregistered name
    // fuxi(a43): the head-blocker service name itself. System-bootstrap registration
    // face of the a37/a41 SB crash cause: kr=0x44e here means "registered per-user only"
    // (the connection-activation failure lives in a domain this daemon cannot see),
    // while a port would mean it IS system-registered and the refusal sits elsewhere.
    fuxi_lookup_one("com.apple.springboard.sbdisplay", 1);
    // fuxi(a74): the keyboard-48s endpoint + the dead MG cache helper. SharingServices
    // kr splits "sharingd never checked the name in" (0x44e) from "name live, runloop
    // blocked" (0 +port while clients still 4099). mobilegestalt.xpc lookup doubles as
    // the launchd on-demand trigger - if the helper wakes and builds the cache, the
    // 48-line face cures itself and the roster proves the mechanism.
    fuxi_lookup_one("com.apple.SharingServices", 1);
    fuxi_lookup_one("com.apple.mobilegestalt.xpc", 1);
    fflush(stdout);
}

// fuxi(a46): the disk face of the BSServiceDomains mystery. a42/a43 runtime
// lookups answered nil for com.apple.springboard.sbdisplay @ com.apple.frontboard
// while the FUEL-VOLUME copy of the C101 SpringBoard.app/Info.plist declares it
// (72 keys, sbdisplay inside frontboard). The rider OS-volume copy has never
// been measured directly; every verdict so far inferred the process view from a
// copy that may not be the byte-identical rider file. One read inside the boot
// world = ground truth (presence, counts, first-16 key names).
static void fuxi_bs_probe(void)
{
    NSDictionary *info = [NSDictionary dictionaryWithContentsOfFile:
        @"/System/Library/CoreServices/SpringBoard.app/Info.plist"];
    if (!info) { printf("[fuxi-bs] SB Info.plist unreadable\n"); fflush(stdout); return; }
    id domains = info[@"BSServiceDomains"];
    if (![domains isKindOfClass:[NSDictionary class]]) {
        printf("[fuxi-bs] BSServiceDomains ABSENT from rider Info.plist (info keys=%lu)\n",
               (unsigned long)[info count]);
        fflush(stdout);
        return;
    }
    NSArray *dkeys = [[(NSDictionary *)domains allKeys] sortedArrayUsingSelector:@selector(compare:)];
    printf("[fuxi-bs] domains=%lu %s\n", (unsigned long)[dkeys count],
           [[dkeys componentsJoinedByString:@","] UTF8String]);
    id fb = [(NSDictionary *)domains objectForKey:@"com.apple.frontboard"];
    id svcs = [fb isKindOfClass:[NSDictionary class]] ? [fb objectForKey:@"Services"] : nil;
    if (![svcs isKindOfClass:[NSDictionary class]]) {
        printf("[fuxi-bs] frontboard Services MISSING\n");
        fflush(stdout);
        return;
    }
    id sbd = [(NSDictionary *)svcs objectForKey:@"com.apple.springboard.sbdisplay"];
    printf("[fuxi-bs] frontboard services=%lu sbdisplay=%s\n",
           (unsigned long)[(NSDictionary *)svcs count], sbd ? "PRESENT" : "ABSENT");
    NSArray *skeys = [[(NSDictionary *)svcs allKeys] sortedArrayUsingSelector:@selector(compare:)];
    NSArray *head = [skeys subarrayWithRange:NSMakeRange(0, [skeys count] > 16 ? 16 : [skeys count])];
    printf("[fuxi-bs] keys16 %s\n", [[head componentsJoinedByString:@","] UTF8String]);
    fflush(stdout);
}

static void fuxi_job_probe(double at, int crashPeek)
{
    printf("[fuxi-jobs] probe t=%.0f%s\n", at, crashPeek ? " +crash" : "");
    fflush(stdout);
    // fuxi(a46): disk face rides every beat (three short lines, no dedup needed).
    fuxi_bs_probe();
    // fuxi(a42): both peeks run EVERY pass; signature dedup makes repeats one line.
    static char sigDasd[256], sigSb[256];
    (void)crashPeek;  // retired gate: 3rd-pass-only dasd peek predates the dedup
    fuxi_crash_peek("dasd", 4096, sigDasd);
    static char sigBt[256];
    fuxi_crash_peek("bluetoothd", 4096, sigBt);  // a74: pid-cycle hunt (267->488 per boot)
    // fuxi(a40) SpringBoard crash witness: the a37 SB brk pc (runtime 0x1a43bdd78,
    // unslid 0x18fcadd78) = BoardServices +[BSServiceConnectionListener
    // _listenerWithManager:configuration:handler:] hitting brk #0 right after
    // __bs_set_crash_log_message - Apple's deliberate fatal on listener-registration
    // failure. The .ips carries the refused service name + errno; peek EVERY probe
    // pass so the first report on disk is harvested before the critical-crash reboot.
    printf("[fuxi-jobs] sb-peek t=%.0f\n", at);
    fflush(stdout);
    fuxi_crash_peek("SpringBoard", 12288, sigSb);
    fuxi_lookup_probe(at);
}

// fuxi(a20): timed probe passes: bootstrap lookup triggers + crash peeks.
// fuxi(a42): early dense schedule. Bandwidth is guarded by the per-needle
// report-signature dedup inside fuxi_crash_peek.
// fuxi(a46): REVIVAL. The a42 "first probe never landed = instrument timing"
// verdict was wrong: on C101 LoggingSupport, os_activity_stream_resume() never
// returns, so the post-resume loop NEVER RAN (a45 ride: stream printed from
// boot+8 s, daemon lived until the BOOTOUT sig9, zero [fuxi-jobs]/[fuxi-lk]
// beat lines). Beats now run on a detached thread started BEFORE resume().
static void fuxi_beat_loop(void)
{
    printf("[fuxi-jobs] beat-loop alive\n");
    fflush(stdout);
    for (;;) {
        // fuxi(a47): front-dense schedule against the ~50-60 s userland death
        // clock (a46 measured: 3 SB deaths + reboot announced by t~55 s).
        static const double probeAt[] = {3, 7, 12, 18, 26, 35, 45, 60, 90};
        static unsigned probeIdx, loop;
        sleep(2);
        ++loop;
        const double elapsed = now() - gStarted;
        if (probeIdx < sizeof(probeAt) / sizeof(probeAt[0]) && elapsed >= probeAt[probeIdx]) {
            fuxi_job_probe(elapsed, 1);
            ++probeIdx;
        }
        if (loop % 15 == 0) {
            printf("FXLOG status: seen %u kept %u printed %u\n", seen, kept, printed);
        }
    }
}

int main(void)
{
    @autoreleasepool {
        // Only run live console os_log streaming on usb_debug=true diagnostic builds.
        char bootargs[1024] = {0};
        size_t bootargs_len = sizeof(bootargs) - 1;
        if (sysctlbyname("kern.bootargs", bootargs, &bootargs_len, NULL, 0) != 0 ||
            !strstr(bootargs, "qcom-usb-debug=1")) {
            return 0;
        }
        // fuxi round 19: launchd did not start the job with StandardOutPath /dev/console (no AMFI exec line in round 18);
        // the console is opened here instead.
        const int console = open("/dev/console", O_WRONLY | O_NOCTTY);
        if (console >= 0) {dup2(console, 1); dup2(console, 2); if (console > 2) close(console);}
        setvbuf(stdout, NULL, _IOLBF, 0);
        loadProcesses();
        // fuxi(a47): the a46 ride proved the userland death clock is the enemy:
        // SB crashloop -> critical-crash reboot tore down everything by ~t55-60s
        // (ride time) and the first scheduled beat lost the race. The disk face
        // costs one dictionary read; run it synchronously NOW, before any
        // dlopen/stream/thread scheduling, so BS-ONDISK can never miss again.
        fuxi_bs_probe();
        void *ls = dlopen("/System/Library/PrivateFrameworks/LoggingSupport.framework/LoggingSupport", RTLD_NOW);
        void *(*forPid)(pid_t, uint32_t, fx_stream_block) = ls ? (void *(*)(pid_t, uint32_t, fx_stream_block))dlsym(ls, "os_activity_stream_for_pid") : NULL;
        void (*resume)(void *) = ls ? (void (*)(void *))dlsym(ls, "os_activity_stream_resume") : NULL;
        char *(*formatted)(void *) = ls ? (char *(*)(void *))dlsym(ls, "os_log_copy_formatted_message") : NULL;
        printf("FXLOG start: LoggingSupport %d stream %d resume %d format %d processes %u (default/error/fault only)\n",
               ls != NULL, forPid != NULL, resume != NULL, formatted != NULL, gProcessCount);
        if (!forPid || !resume || !formatted) {sleep(3600); return 1;}
        gStarted = now();  // fuxi(a46): counters hoisted to file scope
        // flags=0: stream Default/Error/Fault ONLY (omit 0x100 OS_ACTIVITY_STREAM_INFO and 0x20 OS_ACTIVITY_STREAM_DEBUG,
        // which flooded diagnosticd + fuxi-logdump with ~500k messages and ~10.7 s CPU during boot).
        void *stream = forPid(-1, 0, ^bool(fx_stream_entry *entry, int error) {
            if (error || !entry) return true;
            if (entry->type != 0x400 && entry->type != 0x480) return true;
            size_t offset = 0;
            const char *path = imagePath(entry, &offset);
            if (!path) return true;
            ++seen;
            if (!wanted(path)) return true;
            const char *name = strrchr(path, '/');
            name = name ? name + 1 : path;
            char *text = formatted((uint8_t *)entry + offset);
            if (!text) return true;
            ++kept;
            const bool isSb = !strcmp(name, "SpringBoard");
            const bool sbAllowed = !isSb || strstr(text, "FuxiAutoLock") || strstr(text, "IdleTimer") ||
                                   strstr(text, "AutoLock") || strstr(text, "RemoteAlert") ||
                                   strstr(text, "SharingViewService") || strstr(text, "HeadphoneProxService") ||
                                   strstr(text, "ProxCard") || strstr(text, "BSServiceDomains");
            const bool isSharing = !strcmp(name, "sharingd") || !strcmp(name, "HeadphoneProxService") ||
                                   !strcmp(name, "SharingViewService");
            const bool isAegir = !strcmp(name, "AegirPoster");
            const bool isPosterBoard = !strcmp(name, "PosterBoard");
            const bool posterAllowed = !isPosterBoard || strstr(text, "Aegir") || strstr(text, "crash") ||
                                       strstr(text, "Crash") || strstr(text, "error") || strstr(text, "Error") ||
                                       strstr(text, "fail") || strstr(text, "Fail") || strstr(text, "snapshot") ||
                                       strstr(text, "Snapshot");
            const bool isMdns = !strcmp(name, "mDNSResponder");
            const bool mdnsAllowed = !isMdns || strstr(text, "awdl0") || strstr(text, "AWDL") ||
                                     strstr(text, "DNSServiceRegister") || strstr(text, "DNSServiceResolve") ||
                                     strstr(text, "8770") || strstr(text, "error") || strstr(text, "Error") ||
                                     strstr(text, "fail") || strstr(text, "Fail");
            const bool isWifi = !strcmp(name, "wifid");
            const bool wifiAllowed = !isWifi || strstr(text, "AutoJoin") || strstr(text, "autojoin") ||
                                     strstr(text, "auto-join") || strstr(text, "Auto-Join") ||
                                     strstr(text, "Known") || strstr(text, "Join") || strstr(text, "join") ||
                                     strstr(text, "Keychain") || strstr(text, "keychain") ||
                                     strstr(text, "Password") || strstr(text, "password") ||
                                     strstr(text, "Unlock") || strstr(text, "unlock") ||
                                     strstr(text, "Restrict") || strstr(text, "restrict") ||
                                     strstr(text, "{IP") || strstr(text, "Primary") || strstr(text, "routable") ||
                                     strstr(text, "fail") || strstr(text, "Fail") ||
                                     strstr(text, "error") || strstr(text, "Error");
            if (sbAllowed && posterAllowed && mdnsAllowed && wifiAllowed && !noisy(text) && (urgent(text) || isWifi || isAegir || isSharing)) {
                const double t = now();
                const double at = t - gStarted;
                // Sample repetitive 40 Hz aggressive-scan BLE Prox lines to <= 1/s so they never
                // saturate the 60 lines/s cap and throttle proximity-estimator or popup errors.
                if (isSharing && (strstr(text, "BLE Prox changed ") || strstr(text, "Sending device to proximity estimator:"))) {
                    if (t - bleProxLastPrint < 1.0) {
                        ++bleProxSuppressed;
                        free(text);
                        return true;
                    }
                    bleProxLastPrint = t;
                    if (bleProxSuppressed) {
                        printf("FXLOG %9.3f sharingd (%u repetitive BLE Prox/estimator lines sampled)\n", at, bleProxSuppressed);
                        bleProxSuppressed = 0;
                    }
                }
                if (t - windowStart >= 1.0) {
                    if (dropped) printf("FXLOG %9.3f (%u critical lines throttled)\n", at, dropped);
                    windowStart = t; windowLines = 0; dropped = 0;
                }
                if (windowLines < 60u) {
                    ++windowLines;
                    ++printed;
                    if (strstr(text, "BSServiceDomains")) {
                        // fuxi(a46): the both-defined fatal (and every BSServiceDomains
                        // failure line) dumps the runtime dicts as env=<JSON-parsed>
                        // info=<Info.plist dict>. The generic 420-char cap cuts info=
                        // away; print a 700-char head plus an 1800-char window from
                        // " info=" so the runtime Info.plist face survives intact.
                        const char *iw = strstr(text, " info=");
                        printf("FXLOG %9.3f %s[%d] BSD %.700s\n", at, name, entry->pid, text);
                        if (iw) printf("FXLOG %9.3f %s[%d] infoWIN %.1800s\n", at, name, entry->pid, iw);
                    }
                    if (strstr(text, "AWRemoteClient") || strstr(text, "FuxiAutoLock")) {
                        printf("FXLOG %9.3f %s[%d] %.640s\n", at, name, entry->pid, text);
                    } else {
                        printf("FXLOG %9.3f %s[%d] %.420s\n", at, name, entry->pid, text);
                    }
                } else ++dropped;
            }
            free(text);
            return true;
        });
        printf("FXLOG stream %s\n", stream ? "open" : "failed");
        if (!stream) {sleep(3600); return 1;}
        // fuxi(a46): beats on their own thread BEFORE resume — C101's resume()
        // never returns (see fuxi_beat_loop). Park main forever afterwards.
        [NSThread detachNewThreadWithBlock:^{ fuxi_beat_loop(); }];
        resume(stream);
        for (;;) { sleep(3600); }
    }
}
