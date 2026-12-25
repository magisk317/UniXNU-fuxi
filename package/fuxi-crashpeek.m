// SPDX-License-Identifier: MIT
// fuxi(111) crashpeek: the kernel prints "ERROR: [proc:pid] FATAL exception ..." for
// the locationd respawn storm (23 kills in 90 s, same fault VA 0xdac11a30 every time),
// but the backtraces stay inside the .ips reports under the crash stash, which nothing
// in this port reads. This root LaunchDaemon watches the windbag roots and prints a
// compact digest of every watched-process report to stdout - exception / termination /
// faulting-thread frames / the referenced usedImages - enough to symbolicate host-side
// against the dyld shared cache. stdout is /dev/console (the fuxi-logdump convention),
// so the QUD capture carries the lines on the FXLOG face. Seen reports are remembered
// under /private/var/tmp so a KeepAlive restart never re-dumps; total dumps are capped.
#import <Foundation/Foundation.h>
#include <dirent.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#define MAX_WATCH 16
#define MAX_DUMP 40
#define MAX_FRAMES 24
#define kSeenFile "/private/var/tmp/fuxi-crashpeek.seen"

static const char *const kDirs[] = {
    "/private/var/windbag",
    "/private/var/mobile/Library/Logs/CrashReporter",
    "/Library/Logs/CrashReporter",
    NULL,
};

static char gWatch[MAX_WATCH][48];
static unsigned gWatchCount;
static NSMutableSet *gSeen;
static NSMutableSet *gSigSeen;   // fuxi(126): exception signatures already dumped in full
static unsigned gDumps;

static void loadWatch(void)
{
    FILE *f = fopen("/private/var/ngpu/etc/crashpeek/processes.txt", "r");
    char line[64];
    while (f && fgets(line, sizeof line, f) && gWatchCount < MAX_WATCH) {
        line[strcspn(line, "\r\n#")] = 0;
        char *s = line;
        while (*s == ' ') s++;
        if (*s) snprintf(gWatch[gWatchCount++], sizeof gWatch[0], "%s", s);
    }
    if (f) fclose(f);
    if (!gWatchCount) snprintf(gWatch[gWatchCount++], sizeof gWatch[0], "locationd");
}

static BOOL watched(NSString *name)
{
    for (unsigned i = 0; i < gWatchCount; i++) {
        NSString *w = [NSString stringWithUTF8String:gWatch[i]];
        if ([name rangeOfString:w].location != NSNotFound) return YES;
    }
    return NO;
}

static NSString *S(id v)
{
    if (!v) return @"-";
    if ([v isKindOfClass:NSString.class]) return v;
    if ([v respondsToSelector:@selector(description)]) return [v description];
    return @"-";
}
#define SU(x) (S(x).UTF8String)

static unsigned long long N(id v)
{
    return [v respondsToSelector:@selector(unsignedLongLongValue)] ? [v unsignedLongLongValue] : 0;
}

static id jparse(NSString *s)
{
    NSData *d = [s dataUsingEncoding:NSUTF8StringEncoding];
    return d ? [NSJSONSerialization JSONObjectWithData:d options:0 error:nil] : nil;
}

static void dumpFrames(NSArray *frames, const char *tag)
{
    if (![frames isKindOfClass:NSArray.class]) return;
    unsigned shown = 0;
    for (id f in frames) {
        if (shown++ >= MAX_FRAMES) { printf("[cp] %s ...more\n", tag); break; }
        printf("[cp] %s%02u img=%llu +0x%llx %s\n", tag, shown - 1,
               N(f[@"imageIndex"]), N(f[@"imageOffset"]), SU(f[@"symbol"]));
    }
}

static void markUsed(NSArray *frames, NSMutableArray *idx)
{
    if (![frames isKindOfClass:NSArray.class]) return;
    unsigned shown = 0;
    for (id f in frames) {
        if (shown++ >= MAX_FRAMES) break;
        NSNumber *i = [f[@"imageIndex"] respondsToSelector:@selector(unsignedLongLongValue)]
                          ? f[@"imageIndex"] : nil;
        if (i && ![idx containsObject:i]) [idx addObject:i];
    }
}

// fuxi(114): the compact digest is not enough - locationd and the split iOS 27
// shared cache are both stripped, so no local symbol source exists. But the raw
// .ips payload (pretty-printed JSON) carries ReportCrash's FULL parse, including
// per-thread threadState (pc/lr/sp/far/esr) that my digest dropped. Ship the
// first RAW_CAP bytes of RAW_FILES reports; the host re-joins the FXLOG-prefixed
// lines offline.
#define RAW_CAP (16u * 1024u)
#define RAW_FILES 6
static unsigned gRawDumps;

static void dumpRaw(NSString *path, NSString *name)
{
    if (gRawDumps >= RAW_FILES) return;
    NSData *d = [NSData dataWithContentsOfFile:path];
    if (!d || d.length == 0 || d.length > 2u * 1024u * 1024u) return;
    unsigned n = (unsigned)d.length < RAW_CAP ? (unsigned)d.length : RAW_CAP;
    printf("[cp RAW-BEGIN %.100s size=%u shipped=%u]\n", name.UTF8String,
           (unsigned)d.length, n);
    fwrite(d.bytes, 1, n, stdout);
    if (n < (unsigned)d.length) printf("[cp RAW-TRUNCATED]\n");
    printf("\n[cp RAW-END]\n");
    fflush(stdout);
    gRawDumps++;
}

static void dumpReport(NSString *path, NSString *name)
{
    NSString *text = [NSString stringWithContentsOfFile:path encoding:NSUTF8StringEncoding error:nil];
    if (!text) { printf("[cp] %s: read failed\n", name.UTF8String); return; }
    NSRange nl = [text rangeOfString:@"\n"];
    NSString *head = nl.location == NSNotFound ? text : [text substringToIndex:nl.location];
    NSString *body = nl.location == NSNotFound ? @"" : [text substringFromIndex:nl.location + 1];
    NSDictionary *meta = [jparse(head) isKindOfClass:NSDictionary.class] ? jparse(head) : nil;
    NSDictionary *rep = [jparse(body) isKindOfClass:NSDictionary.class] ? jparse(body) : nil;
    if (!rep) {
        // fuxi(126): an unparseable payload is itself the surprise; it ships raw as before.
        dumpRaw(path, name);
        printf("[cp] %s: no payload json\n", name.UTF8String); return;
    }

    // fuxi(126): one full dump per exception signature. A crash storm repeats the same
    // exception/signal/codes triple every respawn (t123: nine identical locationd
    // reports, six shipped raw at 16 KiB each). A repeat prints its name and its exc
    // row and holds back the frames, the used images and the raw payload; a changed
    // triple is a new signature and dumps in full. The seen-set is in-memory: after a
    // crashpeek restart one repeat gets a fresh full dump, which is the safe direction.
    NSDictionary *exc = [rep[@"exception"] isKindOfClass:NSDictionary.class] ? rep[@"exception"] : nil;
    NSString *const sig = [NSString stringWithFormat:@"%s|%s|%s", SU(exc[@"type"]), SU(exc[@"signal"]), SU(exc[@"codes"])];
    const BOOL sigRepeat = [gSigSeen containsObject:sig];
    printf("[cp] == %.160s ==%s\n", name.UTF8String, sigRepeat ? " (repeat)" : "");
    if (meta)
        printf("[cp] meta bug=%s ts=%s app=%.80s\n", SU(meta[@"bug_type"]), SU(meta[@"timestamp"]),
               SU(meta[@"app_name"] ?: meta[@"procName"]));
    printf("[cp] exc type=%.40s sig=%.20s codes=%.80s\n", SU(exc[@"type"]), SU(exc[@"signal"]),
           SU(exc[@"codes"]));
    if (sigRepeat) {
        printf("[cp] repeat of a signature dumped in full already, digest held back\n");
        fflush(stdout);
        return;
    }
    [gSigSeen addObject:sig];
    dumpRaw(path, name);
    NSDictionary *term = [rep[@"termination"] isKindOfClass:NSDictionary.class] ? rep[@"termination"] : nil;
    if (term)
        printf("[cp] term ns=%.40s code=%.20s flags=%.20s reason=%.80s\n", SU(term[@"namespace"]),
               SU(term[@"code"]), SU(term[@"flags"]), SU(term[@"reason"]));
    printf("[cp] vmri=%.160s\n", SU(rep[@"vmRegionInfo"]));
    if ([rep[@"exceptionReason"] isKindOfClass:NSString.class])
        printf("[cp] why=%.160s\n", SU(rep[@"exceptionReason"]));

    NSArray *threads = [rep[@"threads"] isKindOfClass:NSArray.class] ? (NSArray *)rep[@"threads"] : nil;
    NSArray *ui0 = [rep[@"usedImages"] isKindOfClass:NSArray.class] ? (NSArray *)rep[@"usedImages"] : nil;
    unsigned long long ft = N(rep[@"faultingThread"]);
    printf("[cp] ft=%llu threads=%lu images=%lu\n", ft,
           (unsigned long)(threads ? threads.count : 0),
           (unsigned long)(ui0 ? ui0.count : 0));
    NSMutableArray *idx = [NSMutableArray new];
    if (threads && ft < threads.count) {
        NSDictionary *t = threads[ft];
        if ([t isKindOfClass:NSDictionary.class]) {
            printf("[cp] ftq=%.80s\n", SU(t[@"queue"] ?: t[@"name"]));
            dumpFrames(t[@"frames"], "fr");
            markUsed(t[@"frames"], idx);
        }
    }
    if (ft != 0 && threads && threads.count > 0) {
        NSDictionary *t0 = threads[0];
        if ([t0 isKindOfClass:NSDictionary.class]) {
            NSArray *f0 = [t0[@"frames"] isKindOfClass:NSArray.class] ? t0[@"frames"] : nil;
            NSArray *cut = f0 && f0.count > 12 ? [f0 subarrayWithRange:NSMakeRange(0, 12)] : f0;
            dumpFrames(cut, "t0.");
            markUsed(cut, idx);
        }
    }
    NSArray *imgs = [rep[@"usedImages"] isKindOfClass:NSArray.class] ? rep[@"usedImages"] : nil;
    for (NSNumber *i in idx) {
        unsigned long long k = i.unsignedLongLongValue;
        if (!imgs || k >= imgs.count) continue;
        NSDictionary *im = imgs[k];
        if (![im isKindOfClass:NSDictionary.class]) continue;
        printf("[cp] im%-3llu base=0x%llx %.160s uuid=%.40s\n", k, N(im[@"base"]),
               SU(im[@"path"] ?: im[@"name"]), SU(im[@"uuid"]));
    }
    fflush(stdout);
}

static void scanDir(NSString *dir)
{
    DIR *d = opendir(dir.UTF8String);
    if (!d) return;
    NSMutableArray<NSString *> *names = [NSMutableArray new];
    struct dirent *de;
    while ((de = readdir(d))) {
        if (de->d_type != DT_REG && de->d_type != DT_UNKNOWN) continue;
        NSString *n = [NSString stringWithUTF8String:de->d_name];
        if ([n hasSuffix:@".ips"] && watched(n)) [names addObject:n];
    }
    closedir(d);
    for (NSString *n in [names sortedArrayUsingSelector:@selector(compare:)]) {
        if ([gSeen containsObject:n]) continue;
        NSString *p = [dir stringByAppendingPathComponent:n];
        struct stat st;
        if (stat(p.UTF8String, &st) != 0) continue;
        if (time(NULL) - st.st_mtime < 3) continue;  // ReportCrash may still be writing
        [gSeen addObject:n];
        FILE *f = fopen(kSeenFile, "a");
        if (f) { fprintf(f, "%s\n", n.UTF8String); fclose(f); }
        if (gDumps >= MAX_DUMP) {
            printf("[cp] cap %u reached, %s noted not dumped\n", MAX_DUMP, n.UTF8String);
            fflush(stdout);
            continue;
        }
        gDumps++;
        dumpReport(p, n);
    }
}

int main(void)
{
    // fuxi(113): launchd does NOT wire a job's stdout to the console (the same
    // trap fuxi-logdump documented in its round-18 note); open it explicitly.
    const int console = open("/dev/console", O_WRONLY | O_NOCTTY);
    if (console >= 0) { dup2(console, 1); dup2(console, 2); if (console > 2) close(console); }
    setvbuf(stdout, NULL, _IOLBF, 0);

    loadWatch();
    gSeen = [NSMutableSet setWithCapacity:64];
    gSigSeen = [NSMutableSet setWithCapacity:32];
    NSString *seen = [NSString stringWithContentsOfFile:@kSeenFile encoding:NSUTF8StringEncoding error:nil];
    for (NSString *line in [seen componentsSeparatedByString:@"\n"])
        if (line.length) [gSeen addObject:line];

    printf("[cp] armed, watching");
    for (unsigned i = 0; i < gWatchCount; i++) printf(" %.40s", gWatch[i]);
    printf(" seen=%lu\n", (unsigned long)gSeen.count);
    for (const char *const *D = kDirs; *D; D++) {
        DIR *d = opendir(*D);
        unsigned ips = 0, watch = 0;
        if (d) {
            struct dirent *de;
            while ((de = readdir(d))) {
                NSString *n = [NSString stringWithUTF8String:de->d_name];
                if ([n hasSuffix:@".ips"]) {
                    ips++;
                    if (watched(n)) watch++;
                }
            }
            closedir(d);
        }
        printf("[cp] dir %s %s ips=%u watched=%u\n", *D, d ? "ok" : "MISSING", ips, watch);
    }
    fflush(stdout);

    unsigned loops = 0;
    for (;;) {
        @autoreleasepool {
            for (const char *const *D = kDirs; *D; D++) {
                NSString *root = [NSString stringWithUTF8String:*D];
                scanDir(root);
                scanDir([root stringByAppendingPathComponent:@"Analytics"]);
            }
        }
        if ((++loops % 12) == 0) {
            printf("[cp] hb loops=%u seen=%lu dumps=%u\n", loops,
                   (unsigned long)gSeen.count, gDumps);
            fflush(stdout);
        }
        sleep(15);
    }
    return 0;
}
