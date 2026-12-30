// SPDX-License-Identifier: MIT
// Explicit temporary bring-up policy for an unavailable watchdog backend and
// heavy first-boot daemons (watchdogd, fairplayd.A2, etc.).
// Runs after writable scratch Data mounts, before the unchanged launchd exec.
#include <sys/param.h>
#include <sys/systm.h>
#include <sys/proc.h>
#include <sys/sysproto.h>
#include <sys/fcntl.h>
#include <sys/stat.h>
#include <pexpert/pexpert.h>
/* a72 (R245): seed-tree creation through the VFS KPI (see fuxi_seed_tree_kpi). */
#include <string.h>
#include <sys/vnode.h>
#include <sys/vnode_if.h>
#include <sys/namei.h>
#include <sys/vfs_context.h>
#include <sys/attr.h>
#include "fuxi_bid.h" // fuxi-bid: build identity, generated at build time (gitignored)

// knife-165 (B1 import, owner-approved 2026-12-27): Gunyah hwdt round knobs. All-zero = code
// absent at compile time (kernel byte-identity preserved). Tagged armed rounds flip SECS_BAKE
// to the bite seconds (e.g. 20); boot-args stay frozen in every bake (PE_parse stays optional).
#define FUXI_HWDT_SECS_BAKE 0  // boot-args bake 2026-12-30: era daily stance is un-armed (the board line used to carry fuxi-hwdt=0 over a 20 bake; the arg retires and the bake carries the era shape directly, module compiled out). Tagged armed rounds flip this to the 165a recipe (Gunyah bite 20s, knife-171d owner-approved 2026-12-27; STALL and BOX bakes stay 0; knife-166 deep-sleep caveat stays owner-accepted).
#define FUXI_HWDT_STALL_BAKE 0
#define FUXI_HWDT_BOX 0
#if FUXI_HWDT_SECS_BAKE
static void fuxi_hwdt_start(void);
#endif

static const char policy_head[] =
 "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
 "<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n"
 "<plist version=\"1.0\"><dict>";
static const char policy_watchdogd[] = "<key>com.apple.watchdogd</key><true/>";
static const char policy_tail[] = "</dict></plist>\n";
static const char lite_jobs[] =
 "com.apple.CommCenter,"
 "com.apple.photoanalysisd,com.apple.mediaanalysisd,com.apple.mediastream.mstreamd,com.apple.icloud.searchpartyd,"
 "com.apple.findmy.findmybeaconingd,com.apple.financed,com.apple.softwareupdateservicesd,"
 "com.apple.ndoagent,com.apple.biomesyncd,com.apple.email.maild,com.apple.eyereliefd,"
 "com.apple.fairplayd.A2,com.apple.passd,com.apple.mobile.obliteration,com.apple.coreduetd,"
 "com.apple.perfpowermetricd,com.apple.siriinferenced,"
 "com.apple.siriknowledged,com.apple.modelcatalogd,"
 "com.apple.coresymbolicationd,com.apple.fairplayd.H2,com.apple.aonsensed,"
 "com.apple.filesystems.fskitd,com.apple.pfd,com.apple.mobile.backupd,"
 "com.apple.lskdd,com.apple.airplayd";

static char policy[4096], jobs[200], enable_jobs[200];
volatile int sheng_watchdog_policy_status = -1;

static int sheng_boot_setup_reset(proc_t p, uint64_t scratch) {
 static const char *const files[] = {
  "/private/var/mobile/Library/Preferences/com.apple.purplebuddy.plist",
  "/private/var/mobile/Library/Preferences/com.apple.purplebuddy.notbackedup.plist"};
 for (unsigned i = 0; i < sizeof(files) / sizeof(files[0]); ++i) {
  int32_t result = 0;
  int error = copyout(files[i], scratch, strlen(files[i]) + 1);
  if (error) return error;
  struct unlink_args rm = {.path = scratch};
  error = unlink(p, &rm, &result);
  if (error && error != ENOENT) return error;
 }
 return 0;
}

// a69 (R242#1+#4): seed /private/var directory trees that no provisioning step ever creates on
// this machine. keybagd opens /private/var/keybags/systembag.kb every boot (ENOENT trio = the bag
// never gets built = Data Protections globally dead) and the UnifiedAssetFramework locker path
// under /private/var/MobileAsset is missing for the asset-set locks. mkdir chain tolerates EEXIST;
// every directory gets a [fuxi-varseed] witness line; failures never reach the policy result.
static int fuxi_seed_dir(proc_t p, uint64_t scratch, const char *path, int quiet) {
 for (size_t i = 1;; i++) {
  if (path[i] != '/' && path[i] != '\0') continue;
  int error = copyout(path, scratch, i + 1);
  if (error) { if (!quiet) printf("[fuxi-varseed] %s copyout rc=%d\n", path, error); return error; }
  struct mkdir_args md = {.path = scratch, .mode = 0755};
  int result = 0;
  error = mkdir(p, &md, &result);
  if (error && error != EEXIST) { if (!quiet) printf("[fuxi-varseed] %s rc=%d\n", path, error); return error; }
  if (path[i] == '\0') { if (!quiet) printf("[fuxi-varseed] %s rc=0\n", path); return 0; }
 }
}
static const char *const fuxi_seed_list[] = {
 "/private/var/keybags",
 "/private/var/MobileAsset/AssetsV2/locks/com.apple.UnifiedAssetFramework/com.apple.linguisticdata/shared_locks",
 /* a74 (MG-cache hunt): the SystemGroup container for the MobileGestalt cache is never
  * created in this provisioning world - 48 clients (bluetoothd/wifip2pd/dasd...) log
  * "Could not open .../com.apple.MobileGestalt.plist: No such file or directory" per
  * boot. SystemGroup paths are computed (no registration needed), so a pre-created dir
  * makes the raw path live. */
 "/private/var/containers/Shared/SystemGroup/systemgroup.com.apple.mobilegestaltcache/Library/Caches",
};
#define FUXI_SEED_N (int)(sizeof(fuxi_seed_list) / sizeof(fuxi_seed_list[0]))
static void fuxi_seed_dirs(proc_t p, uint64_t scratch) {
 for (int d = 0; d < FUXI_SEED_N; d++) fuxi_seed_dir(p, scratch, fuxi_seed_list[d], 0);
}
/* a72 (R245): the a71 syscall-path retry died EFAULT rc=14 — copyout needs a USERLAND scratch
 * inside the saved proc and the tick thread has none. Create the seed trees straight through the
 * VFS KPI instead: walk each path from root, vnode_lookupat each component, VNOP_MKDIR the
 * missing ones from kernel context. Idiom mirrors bsd/vfs/vfs_xattr.c shadow-dir creation
 * (VATTR_INIT/VNOP_MKDIR + EEXIST->VNOP_LOOKUP loser path). */
/* a73 (R247): seed dirs must be WRITABLE by their runtime owner. kbd/mobileassetd run as
 * mobile (uid 501, /private/etc/passwd); a72 created root-owned 0755 = kbd lock errors
 * persisted (t=181 linguisticdata face). keybags: keybagd plist carries no UserName = root. */
static int fuxi_seed_prefix(const char *path, const char *pre) {
	const char *a = path, *b = pre;
	while (*b) { if (*a++ != *b++) return 0; }
	return 1;
}
/* a74: per-tree owner/mode. MobileAsset locks: mobile (501). containers/MG cache: the
 * writer identity is feature-flag-conditional in com.apple.mobilegestalt.xpc.plist
 * (mobile vs _mobilegestalthelper 293), so the leaf is root-owned 0777 and both can write. */
static void fuxi_seed_owner(const char *path, uid_t *uid, gid_t *gid, int *mode) {
	*uid = 0;
	*gid = 0;
	*mode = S_IRWXU | S_IRGRP | S_IXGRP | S_IROTH | S_IXOTH;
	if (fuxi_seed_prefix(path, "/private/var/MobileAsset")) {
		*uid = 501;
		*gid = 501;
	} else if (fuxi_seed_prefix(path, "/private/var/containers")) {
		*mode = 0777;
	}
}
static int fuxi_seed_mkdir_kpi(vnode_t dvp, char *leaf, uid_t uid, gid_t gid, int mode) {
	struct componentname cn;
	struct vnode_attr va;
	vfs_context_t ctx = vfs_context_kernel();
	vnode_t np = NULLVP;
	int error;
	bzero(&cn, sizeof(cn));
	cn.cn_nameiop = LOOKUP;
	cn.cn_flags = ISLASTCN;
	cn.cn_context = ctx;
	cn.cn_pnbuf = leaf;
	cn.cn_pnlen = (int)strlen(leaf) + 1;
	cn.cn_nameptr = leaf;
	cn.cn_namelen = (int)strlen(leaf);
	VATTR_INIT(&va);
	VATTR_SET(&va, va_uid, uid);
	VATTR_SET(&va, va_gid, gid);
	VATTR_SET(&va, va_mode, (mode_t)mode);
	VATTR_SET(&va, va_type, VDIR);
	va.va_vaflags = VA_EXCLUSIVE;
	error = VNOP_MKDIR(dvp, &np, &cn, &va, ctx);
	if (error == EEXIST)
		error = VNOP_LOOKUP(dvp, &np, &cn, ctx);
	if (error == 0 && np != NULLVP)
		vnode_put(np);
	return error;
}
static int fuxi_seed_tree_kpi(const char *path) {
	uid_t uid;
	gid_t gid;
	int mode;
	fuxi_seed_owner(path, &uid, &gid, &mode);
	char buf[256];
	vfs_context_t ctx = vfs_context_kernel();
	vnode_t cur = NULLVP;
	size_t i, len;
	int error;
	len = strlen(path);
	if (path[0] != '/' || len == 0 || len >= sizeof(buf))
		return EINVAL;
	strlcpy(buf, path, sizeof(buf));
	error = vnode_lookup("/", 0, &cur, ctx);
	if (error)
		return error;
	i = 0;
	while (i < len) {
		vnode_t nxt = NULLVP;
		char *slash;
		while (i < len && buf[i] == '/')
			i++;
		if (i >= len)
			break;
		slash = strchr(&buf[i], '/');
		if (slash == NULL)
			slash = &buf[len];
		*slash = '\0';
		error = vnode_lookupat(&buf[i], VNODE_LOOKUP_NOFOLLOW, &nxt, ctx, cur);
		if (error == ENOENT) {
			error = fuxi_seed_mkdir_kpi(cur, &buf[i], uid, gid, mode);
			if (error == 0)
				error = vnode_lookupat(&buf[i], VNODE_LOOKUP_NOFOLLOW, &nxt, ctx, cur);
		}
		*slash = '/';
		if (error)
			break;
		vnode_put(cur);
		cur = nxt;
		i = (size_t)(slash - buf) + 1;
	}
	vnode_put(cur);
	return error;
}
static int fuxi_seed_done[FUXI_SEED_N];
static int fuxi_seed_last_err[FUXI_SEED_N] = { [0 ... FUXI_SEED_N - 1] = -1 }; /* a73: -1 sentinel forces first-attempt witness; a72 zero-init silently matched a real rc=0 */
void fuxi_varseed_retry(void) {
	static unsigned fuxi_seed_tries;
	int d;
	if (fuxi_seed_tries++ >= 40)
		return;
	for (d = 0; d < FUXI_SEED_N; d++) {
		int error;
		if (fuxi_seed_done[d])
			continue;
		error = fuxi_seed_tree_kpi(fuxi_seed_list[d]);
		if (error == fuxi_seed_last_err[d])
			continue;
		printf("[fuxi-varseed] %s kretry rc=%d\n", fuxi_seed_list[d], error);
		fuxi_seed_last_err[d] = error;
		if (error == 0)
			fuxi_seed_done[d] = 1;
	}
}

static int append_job_state(const char **cursor, int disabled) {
 const char *c = *cursor, *e = c;
 while (*e && *e != ',') ++e;
 if (e > c) {
  if (strlcat(policy, "<key>", sizeof(policy)) >= sizeof(policy)) return EINVAL;
  size_t at = strlen(policy);
  if (at + (size_t)(e - c) + 1 >= sizeof(policy)) return EINVAL;
  memcpy(policy + at, c, (size_t)(e - c));
  policy[at + (size_t)(e - c)] = 0;
  if (strlcat(policy, disabled ? "</key><true/>" : "</key><false/>", sizeof(policy)) >= sizeof(policy)) return EINVAL;
 }
 *cursor = *e ? e + 1 : e;
 return 0;
}

static int append_job(const char **cursor) { return append_job_state(cursor, 1); }

int sheng_boot_watchdog_policy(void *process, uint64_t scratch) {
 // fuxi-bid: one early identity line per boot (static guard covers repeated calls).
 // Deterministic by construction: both strings are git SHAs baked by the build
 // script into package/fuxi_bid.h; no timestamps reach the kernel.
 static int fuxi_bid_printed;
 if (!fuxi_bid_printed) {
 	fuxi_bid_printed = 1;
 	printf("[fuxi-bid] board=%s core=%s\n", FUXI_BID_BOARD_SHA, FUXI_BID_CORE_SHA);
 }
 #if FUXI_HWDT_SECS_BAKE
 	fuxi_hwdt_start();  // knife-165 hook: once-only; bakes gate everything downstream
 #endif
 proc_t p = process;
 int enabled = 1, error = 0, fd = -1;
 int32_t result = 0;
 PE_parse_boot_argn("disable-watchdogd", &enabled, sizeof(enabled));
 if (!PE_parse_boot_argn("disable-jobs", jobs, sizeof(jobs))) jobs[0] = 0;
 jobs[sizeof(jobs) - 1] = 0;
 if (!PE_parse_boot_argn("enable-jobs", enable_jobs, sizeof(enable_jobs))) enable_jobs[0] = 0;
 enable_jobs[sizeof(enable_jobs) - 1] = 0;
 int lite = 1;
 PE_parse_boot_argn("lite", &lite, sizeof(lite));
 if (lite != 1 && lite != 2) lite = 0;
 if (enabled != 1) enabled = 0;
 for (const char *c = enable_jobs; *c; ++c)
  if (!((*c >= 'a' && *c <= 'z') || (*c >= 'A' && *c <= 'Z') || (*c >= '0' && *c <= '9') || *c == '.' || *c == '-' || *c == ','))
   return EINVAL;
 for (const char *c = jobs; *c; ++c)
  if (!((*c >= 'a' && *c <= 'z') || (*c >= 'A' && *c <= 'Z') || (*c >= '0' && *c <= '9') || *c == '.' || *c == '-' || *c == ','))
   return EINVAL;
 int setup = 0, reset = 0;
 PE_parse_boot_argn("setup", &setup, sizeof(setup));
 PE_parse_boot_argn("data-reset", &reset, sizeof(reset));
 if (reset == 2) setup = 1;
 if (setup == 1 && (error = sheng_boot_setup_reset(p, scratch))) {
  sheng_watchdog_policy_status = error;
  printf("[fuxi-launch-policy] setup flags reset failed: %d\n", error);
  return error;
 }

	fuxi_seed_dirs(p, scratch);
 if (!enabled && !jobs[0] && !enable_jobs[0] && !lite) {
  sheng_watchdog_policy_status = 0;
  return 0;
 }
 policy[0] = 0;
 strlcat(policy, policy_head, sizeof(policy));
 if (enabled) strlcat(policy, policy_watchdogd, sizeof(policy));
 if (lite) for (const char *c = lite_jobs; *c;) { if ((error = append_job(&c))) return error; }
 if (lite == 2) {
  const char *icon_agent = "com.apple.iconservices.iconservicesagent";
  if ((error = append_job(&icon_agent))) return error;
 }
 for (const char *c = jobs; *c;) { if ((error = append_job(&c))) return error; }
 for (const char *c = enable_jobs; *c;) { if ((error = append_job_state(&c, 0))) return error; }
 strlcat(policy, policy_tail, sizeof(policy));
 const char *directory = "/private/var/db/com.apple.xpc.launchd";
 const char *path = "/private/var/db/com.apple.xpc.launchd/disabled.plist";
 if ((error = copyout(directory, scratch, strlen(directory) + 1))) goto done;
 struct mkdir_args md = {.path = scratch, .mode = 0755};
 error = mkdir(p, &md, &result);
 if (error && error != EEXIST) goto done;
 if ((error = copyout(path, scratch, strlen(path) + 1))) goto done;
 struct open_args op = {.path = scratch, .flags = O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW, .mode = 0644};
 if ((error = open(p, &op, &result))) goto done;
 fd = result;
 for (size_t sent = 0, total = strlen(policy); sent < total;) {
  size_t piece = total - sent < 0x1f0 ? total - sent : 0x1f0;
  if ((error = copyout(policy + sent, scratch + 0x200, piece))) goto done;
  struct write_args wr = {.fd = fd, .cbuf = scratch + 0x200, .nbyte = piece};
  user_ssize_t written = 0;
  if ((error = write(p, &wr, &written))) goto done;
  if (written != (user_ssize_t)piece) { error = EIO; goto done; }
  sent += piece;
 }
 struct fchown_args owner = {.fd = fd, .uid = 0, .gid = 0};
 if ((error = fchown(p, &owner, &result))) goto done;
 struct fchmod_args mode = {.fd = fd, .mode = 0644};
 if ((error = fchmod(p, &mode, &result))) goto done;
 struct fsync_args sync = {.fd = fd};
 if ((error = fsync(p, &sync, &result))) goto done;
 struct fstat64_args sa = {.fd = fd, .ub = scratch + 0x800};
 struct stat64 st = {0};
 if ((error = sys_fstat64(p, &sa, &result)) || (error = copyin(sa.ub, &st, sizeof(st)))) goto done;
 if (st.st_uid != 0 || st.st_gid != 0 || !S_ISREG(st.st_mode) || (st.st_mode & 0777) != 0644 || st.st_size != (off_t)(strlen(policy)))
  error = EINVAL;
done:
 if (fd >= 0) {
  struct close_args cl = {.fd = fd};
  int e = sys_close(p, &cl, &result);
  if (!error) error = e;
 }
 if (!error) {
  const char *marker = "/private/var/db/com.apple.xpc.launchd/disabled.migrated";
  error = copyout(marker, scratch, strlen(marker) + 1);
  if (!error) {
   struct open_args mark = {.path = scratch, .flags = O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, .mode = 0644};
   error = open(p, &mark, &result);
   if (!error) {
    struct close_args cl = {.fd = result};
    error = sys_close(p, &cl, &result);
   } else if (error == EEXIST) {
    error = 0;
   }
  }
 }
 sheng_watchdog_policy_status = error;
 printf("[fuxi-launch-policy] %d (disable-watchdogd=%d lite=%d)\n", error, enabled, lite);
 return error;
}
#if FUXI_HWDT_SECS_BAKE
#include "FuxiHwdt.inc.c"  // knife-165 (mirrors Kerfand tail-include wiring)
#endif
