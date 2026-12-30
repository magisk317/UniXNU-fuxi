// SPDX-License-Identifier: BSD-2-Clause-Patent
// Xiaomi 13 (fuxi) live stall/CPU/memory/stack diagnostic snapshot over USB serial.
// Compiled with Mach private headers (osfmk/DEVELOPMENT/startup.o.json) by build-sheng-source-storage.py.
#include <kern/task.h>
#include <kern/thread.h>
#include <kern/simple_lock.h>
#include <kern/lock_rw.h>
#include <kern/clock.h>
#include <kern/misc_protos.h>
#include <machine/machine_routines.h>
#include <arm/thread.h>
#include <vm/vm_map.h>
#if __has_include(<vm/vm_map_xnu.h>)
#include <vm/vm_map_xnu.h>
#endif
#include <ipc/ipc_space.h>
#include <ipc/ipc_entry.h>
#include <ipc/ipc_port.h>
#include <ipc/ipc_kmsg.h> /* fuxi(a24): ipc_kmsg_queue_first + ikm_header for the rdesc dead-letter peek */
#include <kern/turnstile.h> /* fuxi(a80): ts_proprietor for the K-ULINK2 turnstile carrier */
#include <pexpert/pexpert.h>
#include <string.h>
#if defined(__arm64e__)
#include <ptrauth.h>
#define FUXI_STRIP_PC(v) ((uint64_t)ptrauth_strip((void *)(uintptr_t)(v), ptrauth_key_return_address))
#else
#define FUXI_STRIP_PC(v) ((uint64_t)(v))
#endif
#if defined(__arm64e__)
#define FUXI_STRIP_DATA(v) ((uint64_t)(uintptr_t)ptrauth_strip((void *)(uintptr_t)(v), ptrauth_key_asia))
#else
#define FUXI_STRIP_DATA(v) ((uint64_t)(uintptr_t)(v))
#endif

/* fuxi(a25): read a pointer SLOT as raw bits and mask the PAC off - never
 * authenticate. The a24 ride proved the premise wrong: C101 compiles plain
 * reads of XNU_PTRAUTH_SIGNED_PTR-annotated fields (ipc_entry.ie_port,
 * ipc_port.ip_receiver) into DA-key autda instructions, and a parked-at port
 * that had died between two park scans panicked the whole kernel when its
 * stale ip_receiver failed PAC ("PAC failure ... authing x16", fault pc
 * inside fuxi_rdesc_parked at the ip_receiver auth). ptrauth_strip is pure
 * arithmetic (xpacd mask) and cannot fault - the same idiom ipc_port.h uses
 * for this very field (raw_ptr = ptrauth_strip(*(void **)&port->ip_...)). */
#if defined(__arm64e__)
static inline void *
fuxi_rawptr(const volatile void *slot)
{
	uintptr_t v = *(const volatile uintptr_t *)slot;
	return ptrauth_strip((void *)v, ptrauth_key_process_independent_data);
}
#else
static inline void *
fuxi_rawptr(const volatile void *slot)
{
	return (void *)*(const volatile uintptr_t *)slot;
}
#endif
#define FUXI_RAW(field) fuxi_rawptr((const volatile void *)&(field))

// Exact private BSD process ABI (do not mix BSD headers with Mach-private headers).
struct proc;
typedef struct proc *proc_t;
extern const char *proc_best_name(struct proc *);
extern int proc_pid(proc_t);
extern task_t proc_task(proc_t);
extern void proc_name(int pid, char *buf, int size);
extern void proc_iterate(unsigned, int (*)(proc_t, void *), void *, int (*)(proc_t, void *), void *);
extern uint64_t recount_thread_time_mach(struct thread *thread);
extern void fuxi_stall_exit_request(const char *why);  // FuxiButtonProbe.cpp, stall-exit=1
void fuxi_sbu_log(const char *line);  // this file tail: SBU mirror, fuxi-sbu=1

#define PROC_RETURNED 0
#define PROC_ALLPROCLIST (1U << 0)
#define PROC_NOWAITTRANS (1U << 2)

#define FUXI_TOP_CPU 5
#define FUXI_TOP_MEM 5
#define FUXI_WATCHED 12
#define FUXI_THR_MAX 48   /* fuxi(a35): watched thread-table depth */
#define FUXI_PREV_SLOTS 512
#define FUXI_PREV_PROBE 8

// fuxi(62): emit one witness line to BOTH the console (QUD face) and the rack SBU mirror.
static void
fuxi_emit(const char *line)
{
	printf("%s", line);
	fuxi_sbu_log(line);
}

static unsigned g_stuck_snaps;  // stall-exit=1: consecutive snapshots that saw a stalled boot
static unsigned g_plateau_snaps;  // stall-exit leg 2: consecutive snapshots where SpringBoard was not on post

static const char *const kWatchedProcs[FUXI_WATCHED] = {
	"SpringBoard",
	"backboardd",
	"InputUI",
	"kbd",
	"Spotlight",
	"Preferences",
	"audiomxd",
	"iconservicesagent",
	"lsd",
	"launchd",  /* fuxi(63): t24 named the black hole = launchd's RPC inbox (114 deep, head kid 0x400000CF frozen). It was the only watched-able prime suspect missing from the table. */
	"frameworkd",  /* fuxi(158): the RPC middleman every UI proc parks behind */
	"sharingd",  /* fuxi(a73): com.apple.SharingServices endpoint never answers all boot (R247 keyboard 48s stall); watch its parks */
};

struct fuxi_prev_thr {
	uint64_t tid;
	uint64_t cpu;
	uint32_t gen;
};

struct fuxi_cpu_row {
	char name[18];
	int pid;
	uint64_t tid;
	uint64_t delta_mach;
	uint64_t pc;
	int64_t trap;
	unsigned state;
	int pri;
};

struct fuxi_mem_row {
	char name[18];
	int pid;
	uint64_t fp_bytes;
	unsigned threads;
};

struct fuxi_watch_row {
	int present;
	int pid;
	uint64_t fp_bytes;
	uint64_t proc_delta_mach;
	unsigned threads;
	unsigned running;
	unsigned slide;
	uint64_t exec_base;  /* fuxi(158): lowest executable vm_map entry = PIE load base */
	uint64_t wr_task;     /* fuxi(a32): the task_t of this proc (krname match) */
	/* fuxi(a90) K1: same-name duplicate-instance bookkeeping.
	 * The single watch row is first-wins by design; a89 proved that
	 * structurally hides extras (kqueue owner sharingd[327] was
	 * invisible on every face). 0 = no dup seen this snapshot. */
	int dup_pid;
	uint64_t dup_fp;
	unsigned dup_thr;
	/* Main thread (first thread in task->threads) */
	int has_main;
	uint64_t main_tid;
	uint64_t main_delta_mach;
	unsigned main_state;
	int main_pri;
	unsigned main_hint;
	uint64_t main_wait_ev;
	uint64_t main_cont;
	uint64_t main_pc;
	uint64_t main_lr;
	uint64_t main_fp;
	uint64_t main_msg;       // x0 at the mach_msg trap: the message buffer
	uint32_t msg_bits;
	uint32_t msg_size;
	uint32_t msg_id;
	unsigned msg_dest;       // header msgh_remote_port (name in this task's space)
	unsigned msg_src;        // header msgh_local_port
	int msg_peer_pid;        // header-dest receiver (-1 unresolved, 0 kernel)
	int main_xr;             // KERN_* of the register-x3 dest translate (0=ok)
	unsigned xr_streak;        // fuxi(66): consecutive scans failing dest translate (rdesc gate)
	int msg_rc;              // KERN_* of the header read (-2 = not attempted)
	unsigned prt_otype;      // io_type (IKOT_*) of the register-dp port
	uint64_t prt_ko;         // PAC-stripped ip_kobject of that port
	int prt_made;            // ip_made_pid (MACH_ASSERT kernels, else -1)
	int prt_tried;           // stash ran this scan (the prt row gate)
	uint64_t prt_recv;       // PAC-stripped ip_receiver (0 = no receiver)
	unsigned prt_srights;    // send rights resident on the port
	unsigned prt_sorights;   // send-once rights
	unsigned prt_msgcnt;     // imq_msgcount: messages queued on this port
	uint64_t prt_kmsg;       // imq_messages.head: first queued entry (&kmsg->ikmsg_circle); 0 = empty
	int64_t prt_kid;         // msgh_id of first queued kmsg, read under ip_mq lock (-1 = none)
	uint32_t prt_kbits;      // msgh_bits of that kmsg
	uint32_t prt_ksz;        // msgh_size of that kmsg
	/* fuxi(72b): lock-free black-hole naming (rdesc row gate) */
	int rdesc_ok;            // parked dest resolved this scan without one lock
	unsigned rdesc_name;     // the parked header dest name
	unsigned rdesc_stype;    // io_type of the send-right port
	uint64_t rdesc_send;     // send-right port object
	uint64_t rdesc_dest;     // receiver port (ip_kobject/ip_destination union)
	int rdesc_rpid;          // made_pid of the receiver port (MACH_ASSERT)
	unsigned rdesc_rmsgcnt;  // imq_msgcount queued on the receiver port
	uint64_t rdesc_rhead;    // receiver imq_messages head (0 = queue empty)
	unsigned rdesc_streak;   // beats with this same parked dest
	/* fuxi(a24): dead-letter autopsy of the parked-at send-right port, all
	 * lock-free (t32 autopsy: ip_lock of a parked-at port from this scan is
	 * lethal). The send-right's own imq holds the in-flight request when the
	 * dest kobject is a thread (stype=2): queueing ignores the kobject type. */
	unsigned rdesc_kmc;      // send port's own imq_msgcount
	int64_t rdesc_kid;       // msgh_id of its first queued kmsg (-1 = none/unread)
	uint32_t rdesc_kbits;    // msgh_bits of that kmsg
	uint32_t rdesc_ksz;      // msgh_size of that kmsg
	int rdesc_kmade;         // ip_made_pid of the send-right port (MACH_ASSERT)
	unsigned rdesc_krn;      // ip_receiver_name: whose space holds the receive right
	uint64_t rdesc_krtask;   // ip_receiver object pointer (raw, uncrossed)
	/* fuxi(a26): waiter liveness on the parked-at send right (the "who
	 * should wake" side of the dead letters). pset via the kernel's own
	 * ip_in_pset inline; kls = raw ip_klist.slh_first (knote armed);
	 * pprio = first queued kmsg's ikm_ppriority. kmc>0 with pset=0 and
	 * kls=0 = messages queued but nobody ever armed a wait on it. */
	unsigned rdesc_pset;     // ip_in_pset(send): receive right sits in a pset
	uint64_t rdesc_kls;      // ip_klist.slh_first raw (nonzero = knote armed)
	uint32_t rdesc_pprio;    // ikm_ppriority of the first queued kmsg
	/* fuxi(a27) knife A: dead-letter addressing. rport/lport = the queued
	 * kmsg's own header ports (who addressed whom; whose reply port waits);
	 * bd0/bd1 = first two body words (MIG subcomponents and service hints
	 * live there). Plain u32 reads inside the kmsg buffer the header read
	 * already touched - zero new pointer hops. */
	uint64_t rdesc_rport;    // kmsg msgh_remote_port: KERNEL-view ipc_port*
	                         // the dead letter was addressed to (identity key:
	                         // compare to rdesc_send = the parked send right)
	uint64_t rdesc_lport;    // kmsg msgh_local_port: reply ipc_port* waiting
	                         // (0 = one-way); pointer value, never derefed
	uint32_t rdesc_bd0;      // body word 0 (guarded by ksz >= 28)
	uint32_t rdesc_bd1;      // body word 1 (guarded by ksz >= 32)
	/* fuxi(a28) knife A: identity of the parked-at port. svc = the
	 * context-verified service label pointer (0 = none/unverified);
	 * sname = ispl_service_name, sanitized ASCII (empty if unreadable);
	 * lname = launchd-space port name; dom = label's xpc domain.
	 * Cross-table key: the name maps the dead-letter port to a launchd
	 * job-cache entry offline (deep-a27 gap: which service never gets
	 * its receive). */
	uint64_t rdesc_svc;
	char rdesc_sname[48];
	uint32_t rdesc_lname;
	unsigned rdesc_dom;
	uint64_t rdesc_svw[6];    /* fuxi(a29) knife A2: raw label words +0..+40 */
	uint64_t rdesc_snp;       /* fuxi(a29): raw ispl_service_name pointer value */
	uint64_t rdesc_nwb[5];    /* fuxi(a30) knife A3: raw bytes at name target */
	uint64_t rdesc_nwb2[5];   /* fuxi(a31) knife A4: raw bytes at svcw[3] target */
	uint64_t rdesc_nwb3[5];   /* fuxi(a31): raw bytes at strip(svcw[0]) target */
	uint64_t rdesc_nwb4[5];   /* fuxi(a31): raw bytes at svc+48 (inline tail) */
	char fx[64];
	int64_t main_trap;
	/* fuxi(a33): decode of a 515-family (__semwait_signal) park: the port
	 * the main thread sleeps on, named lock-free (see fuxi_swt_semwait). */
	int swt_ok;
	uint32_t swt_name;
	uint32_t swt_ie;
	uint64_t swt_obj;
	unsigned swt_otype;
	int swt_made;
	uint64_t swt_ctx;
	uint64_t swt_kobj;
	unsigned swt_rmc;
	uint64_t main_opt;
	unsigned main_dest_port;
	unsigned main_rcv_port;
	int main_peer_pid;
	/* fuxi(a35): ulock live-word capture + full thread table */
	uint64_t main_r2;      /* saved reg2: ulock expected in ulock context */
	struct {
		uint64_t tid;
		unsigned st;
		int pri;
		int64_t trap;
		uint64_t pc;
		uint64_t lr;
		uint64_t fp;
		uint64_t wev;
		uint64_t msg;    /* fuxi(a100) J2: saved x0 = this thread's msg buffer VA */
		unsigned w;      /* 1 = saved reg1 matches main's contended uaddr */
	} thr[FUXI_THR_MAX];
	unsigned thr_n;
	/* Hottest non-main thread in this watched process */
	int has_hot;
	uint64_t hot_tid;
	uint64_t hot_delta_mach;
	unsigned hot_state;
	int hot_pri;
	int64_t hot_trap;
	uint64_t hot_pc;
	uint64_t hot_lr;
	uint64_t hot_fp;
	/* High-priority / mutex-blocked threads (for diagnosing backboardd render-server deadlocks) */
	unsigned blk_count;
	uint64_t blk_tid[4];
	unsigned blk_state[4];
	int blk_pri[4];
	int64_t blk_trap[4];
	uint64_t blk_pc[4];
	uint64_t blk_lr[4];
	uint64_t blk_fp[4];
};

struct fuxi_snap_ctx {
	uint32_t gen;
	unsigned procs_seen;
	unsigned busy_tasks;
	struct fuxi_cpu_row top_cpu[FUXI_TOP_CPU];
	struct fuxi_mem_row top_mem[FUXI_TOP_MEM];
	struct fuxi_watch_row watched[FUXI_WATCHED];
};

static struct fuxi_prev_thr gPrevThr[FUXI_PREV_SLOTS];
static struct fuxi_snap_ctx gSnap;
static uint32_t gSnapGen;

/* fuxi(72b): park streaks live OUTSIDE gSnap. The 66b rdesc gate could
 * never open: its streak rode in the watched row, which dies in the
 * per-snapshot memset, so every streak died at 1 every beat. Not a
 * missing black hole - a structurally dead gate. */
static unsigned gParkDest[FUXI_WATCHED];
static unsigned gParkStreak[FUXI_WATCHED];
static unsigned gRdescBudget = 24; /* fuxi(a26): bounds CHANGE emissions only -
					* an unchanged tuple prints once and burns nothing */
/* fuxi(a28) knife A: service-port naming. C101 dropped ip_name from
 * ipc_port (feed header proves: zero hits); the name of a launchd-minted
 * port lives on its service label instead (CONFIG_SERVICE_PORT_INFO is
 * compiled into this kernel - llvm-nm shows _ipc_service_port_label_get_info
 * and friends). Fixed-offset mirror of <ipc/ipc_service_port.h> instead of
 * the include: the CONFIG macro may not be visible in this build, and a
 * wrong conditional shape silently shifts every read. Safety doctrine:
 * ispl_sblabel (+0) is PTRAUTH and is NEVER touched (a24 autda corpse);
 * the label slot is dPAC-signed so it is read as raw iol_value bits through
 * FUXI_RAW, never via io_label_peek_kdp (emits ptrauth_auth_data on the
 * virtual key - garbage would trap); and no byte inside the label is
 * trusted before its ispl_launchd_context equals the port's own ip_context
 * (ipc_right.c:2759 sets both together when launchd labels the port - a
 * context mismatch means misidentified or recycled memory). */
struct fuxi_ispl_mirror {
	uint64_t ispl_sblabel;         /* +0  PTRAUTH - never read */
	uint64_t ispl_launchd_context; /* +8  self-verify key */
	uint32_t ispl_launchd_name;    /* +16 port name in launchd's space */
	uint32_t ispl_flags;           /* +20 throttled:1 + padding */
	uint64_t ispl_domain;          /* +24 u8 slot (XPC_DOMAIN_PORT=7) */
	uint64_t ispl_service_name;    /* +32 char * */
};

/* fuxi(a26): dead-letter signature memory for the change-gate, one per
 * watched slot. Lives OUTSIDE gSnap (66b lesson: state inside the snapshot
 * dies in the per-beat memset and the gate never opens). */
struct fuxi_rdesc_sig {
	uint64_t send;
	unsigned kmc;
	int64_t kid;
	uint32_t kbits;
	uint32_t ksz;
	unsigned krn;
	uint64_t krtask;
	unsigned pset;
	uint64_t kls;
	uint32_t pprio;
	uint64_t rport;
	uint64_t lport;
	uint32_t bd0;
	uint32_t bd1;
	uint64_t svc;      /* fuxi(a28): context-verified service label ptr */
	uint32_t lname;    /* fuxi(a28): service port name in launchd space */
};
static struct fuxi_rdesc_sig gRdescLast[FUXI_WATCHED];

static inline int
fuxi_kptr_ok(const volatile void *p)
{
	uintptr_t v = (uintptr_t)p;

	/* Kernel data lives in the high canonical half. Refuse null, poison
	 * and any value whose top byte is not the kernel sign. */
	return (v & 0xff00000000000000ull) == 0xff00000000000000ull &&
	    v != 0xffffffffffffffffull;
}

/* fuxi(a33): name the port a semwait-parked main thread sleeps on, LOCK-FREE.
 * The rdesc path only speaks for mach_msg trap -47 (see the call-site gate):
 * backboardd[67] sat 12 rides with main trap=515 (__semwait_signal) and
 * msg=0x1000001 and never one rdesc row - the header read treats 0x1000001
 * as a message pointer, fails, and the decode never ran. For a semwait trap
 * x0 is not a pointer: it IS the port name. Same doctrine as a25/a26:
 * ipc_entry_lookup is the kernel's own lock-free table read, every pointer
 * slot rides FUXI_RAW (a24 autda lesson), fuxi_kptr_ok gates every hop, and
 * the semaphore's waitq/turnstile is reported as a bare kobject value, never
 * chased. Streak gate: the same name on two consecutive scans = parked, not
 * a rotating reply semaphore caught mid-sync-XPC. */
static unsigned gSwtBudget = 8;
static mach_port_name_t gSwtDest[FUXI_WATCHED];
static unsigned gSwtStreak[FUXI_WATCHED];

struct fuxi_swt_sig {
	uint32_t name;
	uint32_t ie;
	uint64_t obj;
	uint64_t kobj;
	int made;
};

static struct fuxi_swt_sig gSwtLast[FUXI_WATCHED];

static void
fuxi_swt_semwait(struct fuxi_watch_row *wr, unsigned wslot, ipc_space_t space,
    mach_port_name_t name)
{
	if (name != 0 && gSwtDest[wslot] == name) {
		gSwtStreak[wslot]++;
	} else {
		gSwtDest[wslot] = name;
		gSwtStreak[wslot] = (name != 0) ? 1 : 0;
	}
	if (name == 0 || gSwtStreak[wslot] < 2 || gSwtBudget == 0) {
		return;
	}

	ipc_entry_t entry = ipc_entry_lookup(space, name);
	if (entry == IE_NULL) {
		return;
	}
	uint64_t objv = (uint64_t)(uintptr_t)FUXI_RAW(entry->ie_port);
	ipc_port_t port = (ipc_port_t)(uintptr_t)objv;

	struct fuxi_swt_sig sig;
	sig.name = name;
	sig.ie = (uint32_t)entry->ie_bits;
	sig.obj = objv;
	sig.kobj = 0;
	sig.made = -1;
	if (fuxi_kptr_ok(port)) {
		sig.kobj = (uint64_t)(uintptr_t)FUXI_RAW(port->ip_kobject);
#if MACH_ASSERT
		sig.made = (int)port->ip_made_pid;
#endif
	}
	if (memcmp(&gSwtLast[wslot], &sig, sizeof(sig)) == 0) {
		wr->swt_ok = 0;   /* frozen sig: this beat stays silent */
		return;
	}
	gSwtLast[wslot] = sig;
	gSwtBudget--;

	wr->swt_ok = 1;
	wr->swt_name = name;
	wr->swt_ie = sig.ie;
	wr->swt_obj = objv;
	wr->swt_kobj = sig.kobj;
	wr->swt_made = sig.made;
	wr->swt_otype = 0;
	wr->swt_ctx = 0;
	wr->swt_rmc = 0;
	if (fuxi_kptr_ok(port)) {
		wr->swt_otype = port->ip_object.io_type;
		wr->swt_ctx = (uint64_t)port->ip_context;
		wr->swt_rmc = (unsigned)port->ip_messages.imq_msgcount;
	}
}

/* fuxi(a34): F-C self-diagnosis for the a33 silence. a33 rode zero [fuxi-swt]
 * rows through a 30-beat backboardd main park on trap=515 (msg=0x1000001);
 * the decode never told us WHICH link died. Open suspects:
 *   D1 x0 is not the wait-object name for this trap (0x1000001 carries the
 *      bit-28 special-port shape, so this is plausible);
 *   D2 ipc_entry_lookup missed (silent IE_NULL return in fuxi_swt_semwait);
 *   D3 the saved-state word is stale/foreign;
 *   D4 the call-site gate never opened (the [fuxi-ui] row proves the words
 *      are read, but not that this branch ran).
 * This block fires whenever a watched main parks with trap==515 - no
 * name/streak/budget coupling with fuxi_swt_semwait - and prints the raw
 * register words, its own seen counter and the lookup verdict, once per
 * (slot,name) shape, budget 8. Facts only; interpretation stays offline.
 * Lock doctrine: ipc_entry_lookup is the kernel's own lock-free table read,
 * ie_port rides FUXI_RAW, the object is range-checked (fuxi_kptr_ok) but
 * NEVER dereferenced here. */
static uint32_t gSwtDiagName[FUXI_WATCHED];
static unsigned gSwtDiagSeen[FUXI_WATCHED];
static unsigned gSwtDiagBudget = 8;

static void
fuxi_swt_diag(struct fuxi_watch_row *wr, unsigned wslot, ipc_space_t space)
{
	gSwtDiagSeen[wslot]++;
	const uint32_t name = (uint32_t)wr->main_msg;
	if (name == 0 || gSwtDiagBudget == 0 ||
	    gSwtDiagName[wslot] == name) {
		return;   /* zero x0 stays visible in [fuxi-ui]; one row per shape */
	}
	gSwtDiagName[wslot] = name;
	gSwtDiagBudget--;

	char verdict[112] = "lookup=skip(no-space)";
	if (space != NULL) {
		ipc_entry_t entry = ipc_entry_lookup(space, (mach_port_name_t)name);
		if (entry == IE_NULL) {
			snprintf(verdict, sizeof(verdict), "lookup=MISS");
		} else {
			const uint64_t eobj =
			    (uint64_t)(uintptr_t)FUXI_RAW(entry->ie_port);
			snprintf(verdict, sizeof(verdict),
			    "lookup=HIT ie=0x%x obj=0x%llx rangok=%d",
			    (unsigned)entry->ie_bits, (unsigned long long)eobj,
			    fuxi_kptr_ok((const void *)(uintptr_t)eobj) ? 1 : 0);
		}
	}
	char db[256];
	snprintf(db, sizeof(db), "[fuxi-swt-diag] %s[%d] seen=%u x0=0x%x x1=0x%llx "
	    "x3=0x%x x5hi=0x%x trap=%lld spidx=%u idx=0x%x %s\n",
	    kWatchedProcs[wslot], wr->pid, gSwtDiagSeen[wslot], name,
	    (unsigned long long)wr->main_opt, wr->main_dest_port,
	    wr->main_rcv_port, (long long)wr->main_trap,
	    (unsigned)(name >> 28), (unsigned)(name & 0x0fffffffu), verdict);
	fuxi_emit(db);
}

/* fuxi(72b): name a parked send destination, lock-free. t32's blood
 * account honoured line by line: no ipc_port_translate_send, no
 * get_receiver_task, no ip_mq lock, no task lock, no vm_map chase of a
 * frozen owner. ipc_entry_lookup is the kernel's own lock-free table
 * read (generation and type gated, ipc_entry.c); everything after is a
 * bare field chase, and a send-right's ip_kobject union member IS the
 * destination (receiver) port.
 * fuxi(a25) correction: the a24 note "annotations compile away without
 * kernel safety checks" was WRONG for this kernel - C101 emits autda
 * DA-key authentications on plain reads of annotated fields (ie_port,
 * ip_receiver), and a port that died between two scans panicked the
 * kernel on its stale ip_receiver PAC. Every pointer slot read below
 * is FUXI_RAW: raw bits + xpacd mask, cannot fault. Gate: the same
 * non-zero header dest on two consecutive scans = a park, not a
 * flight. */
static void
fuxi_rdesc_parked(struct fuxi_watch_row *wr, unsigned wslot,
    ipc_space_t space, mach_port_name_t name)
{
	if (name != 0 && gParkDest[wslot] == name) {
		gParkStreak[wslot]++;
	} else {
		gParkDest[wslot] = name;
		gParkStreak[wslot] = (name != 0) ? 1 : 0;
	}
	if (name == 0 || gParkStreak[wslot] < 2 || gRdescBudget == 0) {
		return;
	}

	ipc_entry_t entry = ipc_entry_lookup(space, name);
	if (entry == IE_NULL ||
	    (IE_BITS_TYPE(entry->ie_bits) & MACH_PORT_TYPE_SEND) == 0) {
		return;
	}
	ipc_port_t send = (ipc_port_t)FUXI_RAW(entry->ie_port);
	if (!fuxi_kptr_ok(send)) {
		return;
	}

	wr->rdesc_ok = 1;
	wr->rdesc_name = name;
	wr->rdesc_streak = gParkStreak[wslot];
	wr->rdesc_send = (uint64_t)(uintptr_t)send;
	wr->rdesc_stype = send->ip_object.io_type;

	/* fuxi(a24): own-queue dead-letter peek, LOCK-FREE by design (see struct
	 * comment). A parked sender's queue is quiescent; every hop sits behind
	 * fuxi_kptr_ok and (fuxi(a25)) every pointer hop is a FUXI_RAW slot read,
	 * so no PAC authentication instruction lives on this path. A torn read
	 * costs an observation round, not the boot; an autda costs the boot. */
	wr->rdesc_kid = -1;
	wr->rdesc_kmc = (unsigned)send->ip_messages.imq_msgcount;
	if (wr->rdesc_kmc > 0) {
		ipc_kmsg_t kmsg = (ipc_kmsg_t)FUXI_RAW(send->ip_messages.imq_messages.head);
		if (fuxi_kptr_ok(kmsg)) {
			mach_msg_header_t *kh = ikm_header(kmsg);
			if (fuxi_kptr_ok(kh)) {
				wr->rdesc_kid = (int64_t)kh->msgh_id;
				wr->rdesc_kbits = kh->msgh_bits;
				wr->rdesc_ksz = kh->msgh_size;
				wr->rdesc_pprio = kmsg->ikm_ppriority;
				wr->rdesc_rport = (uint64_t)(uintptr_t)FUXI_RAW(kh->msgh_remote_port);
				wr->rdesc_lport = (uint64_t)(uintptr_t)FUXI_RAW(kh->msgh_local_port);
				/* body words ride the same kmsg allocation right behind the
				 * 24-byte header; ksz bounds them, kptr_ok bounds the hop. */
				if (wr->rdesc_ksz >= 28) {
					const uint32_t *wd = (const uint32_t *)(kh + 1);
					if (fuxi_kptr_ok(wd)) {
						wr->rdesc_bd0 = *wd;
						if (wr->rdesc_ksz >= 32) {
							wr->rdesc_bd1 = wd[1];
						}
					}
				}
			}
		}
	}
#if MACH_ASSERT
	wr->rdesc_kmade = (int)send->ip_made_pid;
#endif
	wr->rdesc_krn = send->ip_receiver_name;
	wr->rdesc_krtask = (uint64_t)(uintptr_t)FUXI_RAW(send->ip_receiver);
	/* fuxi(a26) waiter liveness: ip_in_pset is the kernel's own lock-free
	 * inline (a waitq_links queue test); ip_klist.slh_first is read raw
	 * like every other pointer slot on this path (a24 autda lesson) - a
	 * nonzero knote head means someone armed a kevent on this right. */
	wr->rdesc_pset = ip_in_pset(send) ? 1u : 0u;
	wr->rdesc_kls = (uint64_t)(uintptr_t)FUXI_RAW(send->ip_klist.slh_first);
	/* fuxi(a28) knife A: name the parked-at port. iol_value is the plain
	 * (unannotated) u64 alias of the label union = a bare load, stripped
	 * by FUXI_RAW; the label is gated by fuxi_kptr_ok AND the context
	 * self-verify before a single byte inside it is read. The name string
	 * is a bounded sanitized walk (47 chars, NUL or first non-print
	 * stops it) inside the label's zone allocation. */
	uint64_t lblraw = (uint64_t)(uintptr_t)FUXI_RAW(ip_to_object(send)->iol_value);
	struct fuxi_ispl_mirror *lbl = (struct fuxi_ispl_mirror *)(uintptr_t)lblraw;
	if (fuxi_kptr_ok(lbl)) {
		uint64_t lctx = (uint64_t)lbl->ispl_launchd_context;
		if (lctx != 0 && lctx == (uint64_t)send->ip_context) {
			wr->rdesc_svc = (uint64_t)(uintptr_t)lbl;
			wr->rdesc_lname = lbl->ispl_launchd_name;
			wr->rdesc_dom = (unsigned)(lbl->ispl_domain & 0xffu);
			char *sn = (char *)(uintptr_t)FUXI_RAW(lbl->ispl_service_name);
			/* fuxi(a29) knife A2: the +32 name pointer failed fuxi_kptr_ok on
			 * the a28 ride (svcname=?). Record the RAW pointer value plus the
			 * label's first six raw words so the true C101 name slot is
			 * retargeted OFFLINE from the hex window. Bare volatile loads
			 * only - +0 is PTRAUTH and is never authenticated (autda). */
			wr->rdesc_snp = (uint64_t)(uintptr_t)sn;
			{
				const volatile uint64_t *lw =
				    (const volatile uint64_t *)(uintptr_t)lbl;
				unsigned wi29;
				for (wi29 = 0; wi29 < 6; wi29++) {
					wr->rdesc_svw[wi29] = lw[wi29];
				}
			}
			if (fuxi_kptr_ok(sn)) {
				unsigned n = 0;
				while (n < sizeof(wr->rdesc_sname) - 1) {
					char c = sn[n];
					if (c == '\0') {
						break;
					}
					wr->rdesc_sname[n++] = (c >= ' ' && c < 127) ? c : '?';
				}
				wr->rdesc_sname[n] = '\0';
				/* fuxi(a30) knife A3: a29 proved sn canonical AND mapped but
				 * byte[0] non-printable -> name encoding is not a plain C
				 * string at +0 (or we sampled a mid-rewrite instant; a29
				 * caught the +32 slot flipping canonical<->signed between
				 * adjacent reads). Ship the target's raw bytes. */
				{
					const volatile uint64_t *nw =
					    (const volatile uint64_t *)(uintptr_t)sn;
					unsigned maxw =
					    (unsigned)((0x1000u - ((uintptr_t)sn & 0xFFFu)) >> 3);
					unsigned wi30;
					if (maxw > 5u) {
						maxw = 5u;
					}
					for (wi30 = 0; wi30 < maxw; wi30++) {
						wr->rdesc_nwb[wi30] = nw[wi30];
					}
				}
			}
			/* fuxi(a31) knife A4: a30 proved the +32 slot target is a
			 * small-integer object, not a name body. Sample the other
			 * three suspects raw and page-clipped: svcw[3] (only
			 * untagged pointer, foreign zone), strip(svcw[0]), and
			 * svc+48 (inline tail past the six label words). */
			{
				uint64_t tgt31[3];
				unsigned ai31;
				tgt31[0] = wr->rdesc_svw[3];
				tgt31[1] = (uint64_t)(uintptr_t)FUXI_STRIP_DATA(
					(void *)(uintptr_t)wr->rdesc_svw[0]);
				tgt31[2] = wr->rdesc_svc + 48;
				for (ai31 = 0; ai31 < 3; ai31++) {
					uint64_t *dst31;
					const volatile uint64_t *src31;
					unsigned maxw31, wi31;
					dst31 = (ai31 == 0) ? wr->rdesc_nwb2 :
						(ai31 == 1) ? wr->rdesc_nwb3 : wr->rdesc_nwb4;
					if (!fuxi_kptr_ok(
						(const void *)(uintptr_t)tgt31[ai31])) {
						continue;
					}
					src31 = (const volatile uint64_t *)
						(uintptr_t)tgt31[ai31];
					maxw31 = (unsigned)((0x1000u -
						((uintptr_t)tgt31[ai31] & 0xFFFu)) >> 3);
					if (maxw31 > 5u) {
						maxw31 = 5u;
					}
					for (wi31 = 0; wi31 < maxw31; wi31++) {
						dst31[wi31] = src31[wi31];
					}
				}
			}
		}
	}

	ipc_port_t recv = (ipc_port_t)(uintptr_t)FUXI_STRIP_DATA(send->ip_kobject);
	if (fuxi_kptr_ok(recv)) {
		wr->rdesc_dest = (uint64_t)(uintptr_t)recv;
		wr->rdesc_rmsgcnt = (unsigned)recv->ip_messages.imq_msgcount;
		wr->rdesc_rhead =
		    (uint64_t)(uintptr_t)FUXI_RAW(recv->ip_messages.imq_messages.head);
	}

	/* Owner naming: this kernel carries MACH_ASSERT (the 55g prt rows
	 * printed real made= values), so the receiver port's ip_made_pid
	 * names the creator - for a receiver, the owning process. pid to
	 * name is crosswalked offline on the [fuxi-top] tables; proc_name()
	 * here would take proc list locks proc_iterate already holds. */
#if MACH_ASSERT
	if (fuxi_kptr_ok(recv)) {
		wr->rdesc_rpid = (int)recv->ip_made_pid;
	}
#endif
	/* fuxi(a26) change-gate: a22..a25 reprinted one frozen identity tuple
	 * every beat (a25: 17 byte-identical SpringBoard rows = bandwidth with
	 * zero information). Emit only when the dead-letter signature moves;
	 * the budget now bounds change rows. kmade stays OUT of the signature
	 * (a port's creator pid never moves). */
	struct fuxi_rdesc_sig sig;
	sig.send = wr->rdesc_send;
	sig.kmc = wr->rdesc_kmc;
	sig.kid = wr->rdesc_kid;
	sig.kbits = wr->rdesc_kbits;
	sig.ksz = wr->rdesc_ksz;
	sig.krn = wr->rdesc_krn;
	sig.krtask = wr->rdesc_krtask;
	sig.pset = wr->rdesc_pset;
	sig.kls = wr->rdesc_kls;
	sig.pprio = wr->rdesc_pprio;
	sig.rport = wr->rdesc_rport;
	sig.lport = wr->rdesc_lport;
	sig.bd0 = wr->rdesc_bd0;
	sig.bd1 = wr->rdesc_bd1;
	sig.svc = wr->rdesc_svc;
	sig.lname = wr->rdesc_lname;
	if (memcmp(&gRdescLast[wslot], &sig, sizeof(sig)) == 0) {
		wr->rdesc_ok = 0;   /* frozen tuple: this beat stays silent */
		return;
	}
	gRdescLast[wslot] = sig;
	gRdescBudget--;
}
static unsigned gSnapBusy;

static uint64_t
prev_thr_delta(uint64_t tid, uint64_t now_cpu, uint32_t gen)
{
	struct fuxi_prev_thr *slot = NULL;
	struct fuxi_prev_thr *spare = NULL;
	for (unsigned p = 0; p < FUXI_PREV_PROBE; ++p) {
		struct fuxi_prev_thr *cand = &gPrevThr[(tid + p) & (FUXI_PREV_SLOTS - 1)];
		if (cand->tid == tid) {
			slot = cand;
			break;
		}
		if (!spare && (!cand->tid || (uint32_t)(gen - cand->gen) > 2)) {
			spare = cand;
		}
	}
	uint64_t delta = 0;
	if (slot) {
		if (now_cpu >= slot->cpu) {
			delta = now_cpu - slot->cpu;
		}
		slot->cpu = now_cpu;
		slot->gen = gen;
	} else {
		struct fuxi_prev_thr *dst = spare ? spare : &gPrevThr[tid & (FUXI_PREV_SLOTS - 1)];
		dst->tid = tid;
		dst->cpu = now_cpu;
		dst->gen = gen;
	}
	return delta;
}

static void
insert_top_cpu(struct fuxi_snap_ctx *ctx, const struct fuxi_cpu_row *row)
{
	if (!row->delta_mach) {
		return;
	}
	for (unsigned i = 0; i < FUXI_TOP_CPU; ++i) {
		if (row->delta_mach > ctx->top_cpu[i].delta_mach) {
			for (unsigned j = FUXI_TOP_CPU - 1; j > i; --j) {
				ctx->top_cpu[j] = ctx->top_cpu[j - 1];
			}
			ctx->top_cpu[i] = *row;
			return;
		}
	}
}

static void
insert_top_mem(struct fuxi_snap_ctx *ctx, const char *name, int pid, uint64_t fp_bytes, unsigned nthreads)
{
	if (!fp_bytes) {
		return;
	}
	for (unsigned i = 0; i < FUXI_TOP_MEM; ++i) {
		if (fp_bytes > ctx->top_mem[i].fp_bytes) {
			for (unsigned j = FUXI_TOP_MEM - 1; j > i; --j) {
				ctx->top_mem[j] = ctx->top_mem[j - 1];
			}
			strlcpy(ctx->top_mem[i].name, name ? name : "?", sizeof(ctx->top_mem[i].name));
			ctx->top_mem[i].pid = pid;
			ctx->top_mem[i].fp_bytes = fp_bytes;
			ctx->top_mem[i].threads = nthreads;
			return;
		}
	}
}

static int
watched_index(const char *name)
{
	if (!name) {
		return -1;
	}
	for (unsigned i = 0; i < FUXI_WATCHED; ++i) {
		if (!strcmp(name, kWatchedProcs[i])) {
			return (int)i;
		}
	}
	return -1;
}

static uint64_t
mach_to_ms(uint64_t ticks)
{
	uint64_t ns = 0;
	absolutetime_to_nanoseconds(ticks, &ns);
	return ns / 1000000ULL;
}


extern proc_t proc_find(int pid);
extern void bsd_getthreadname(void *uth, char *buffer);
extern int proc_rele(proc_t p);
extern vm_map_t get_task_map_reference(task_t);
extern void vm_map_deallocate(vm_map_t map);
extern kern_return_t vm_map_read_user(vm_map_t map, vm_map_address_t src_addr, void *dst_p, vm_size_t size);
/* fuxi(a35): ulock live-word reader + full watched-thread tables. a34
 * verdict: backboardd main parks trap=515 from the FIRST beat, x0=
 * 0x1000001 = UL_COMPARE_AND_WAIT|ULF_NO_ERRNO, x1=0x1020b17a4 = a lock
 * inside its own image, x3(timeout)=0; the snapshot word cannot name the
 * holder. [fuxi-ulw] re-reads 8 bytes at x1 LIVE through the usrd-
 * precedented one-shot vm_map_read_user (reference, read, release; the
 * t31/t32 lock-deref disease rode translate_send and the per-frame stack
 * walk, never this path - ~25 rides clean). [fuxi-thr] dumps every thread
 * of launchd and backboardd at seen=1 and seen=9 with w=1 marking the
 * threads whose saved reg1 equals the contended uaddr: waiters named,
 * holder = non-idle non-waiter. owner=(w>>1)&0x7fff, wait=(w>>16)&0x7fff
 * - decode stays offline; facts only. */
static unsigned gUlwBudget = 6;
static uint32_t gUlwLast[FUXI_WATCHED];   /* live word+1; 0xFFFFFFFF=dead */

static int
fuxi_ulw_live(struct fuxi_watch_row *wr, unsigned wslot, task_t t)
{
	if (gUlwBudget == 0 || wr->main_opt == 0 ||
	    wr->main_opt >= 0x8000000000ull) {
		return -1000;
	}
	uint32_t w[2] = { 0, 0 };
	int rc = -1000;
	vm_map_t umap = get_task_map_reference(t);
	if (umap != NULL) {
		rc = (int)vm_map_read_user(umap, (vm_map_address_t)wr->main_opt,
		    w, sizeof(w));
		vm_map_deallocate(umap);
	}
	const int fresh = (rc == 0) ? (gUlwLast[wslot] != w[0] + 1) :
	    (gUlwLast[wslot] != 0xFFFFFFFFu);
	if (!fresh) {
		return rc;
	}
	gUlwLast[wslot] = (rc == 0) ? (w[0] + 1) : 0xFFFFFFFFu;
	gUlwBudget--;
	char db[256];
	snprintf(db, sizeof(db), "[fuxi-ulw] %s[%d] addr=0x%llx rc=%d "
	    "live=0x%08x/0x%08x arg0=0x%llx exp=0x%llx dec locked=%u owner=0x%x "
	    "wait=0x%x\n",
	    kWatchedProcs[wslot], wr->pid,
	    (unsigned long long)wr->main_opt, rc, w[0], w[1],
	    (unsigned long long)wr->main_msg, (unsigned long long)wr->main_r2,
	    (unsigned)(w[0] & 1u), (unsigned)((w[0] >> 1) & 0x7fffu),
	    (unsigned)((w[0] >> 16) & 0x7fffu));
	fuxi_emit(db);
	return rc;
}

/* fuxi(a39): fp-chain walk of backboardd's MAIN stack while it parks
 * trap=515. a35/a36/a38 verdict: the ulock word at x1 reads ALL ZERO
 * (UL_COMPARE_AND_WAIT, exp=0, no owner, no wait bit) = a completion-style
 * wait for a nonzero store that never comes; the holder decode is dead and
 * the decisive read is WHICH init frame armed the wait. t31's per-frame
 * walk death rode launchd's frozen map lock; backboardd's map answers the
 * one-shot [fuxi-ulw] read with rc=0 on every ride (a35/a36/a38), so the
 * walk runs backboardd-only, on the SAME beat right after that rc==0
 * liveness witness, once per boot, frame cap 12, with chain-geometry
 * gates (fp strictly rising, per-frame delta <= 0x10000, PAC-masked).
 * Facts only; symbolication stays offline (C101 DSC a2s + exec_base for
 * main-binary frames). */
static unsigned gFpwBudget = 1;

static void
fuxi_fp_walk_bbd(struct fuxi_watch_row *wr, unsigned wslot, task_t t)
{
	if (gFpwBudget == 0 || strcmp(kWatchedProcs[wslot], "backboardd") != 0 ||
	    wr->main_fp == 0 || wr->main_fp >= 0x8000000000ull) {
		return;
	}
	uint64_t cur = wr->main_fp & 0x0000FFFFFFFFFFFFull;
	vm_map_t umap = get_task_map_reference(t);
	if (umap == NULL) {
		return;
	}
	char db[768];
	int o = snprintf(db, sizeof(db), "[fuxi-fpw] backboardd[%d]", wr->pid);
	if (o < 0 || o >= (int)sizeof(db)) {
		o = (int)sizeof(db) - 1;
	}
	unsigned n = 0;
	int lastrc = -1000;
	int capped = 0;
	while (cur != 0) {
		uint64_t w2[2] = { 0, 0 };
		lastrc = (int)vm_map_read_user(umap, (vm_map_address_t)cur,
		    w2, sizeof(w2));
		if (lastrc != 0) {
			break;
		}
		const uint64_t lr = FUXI_STRIP_PC(w2[1]);
		if (o < (int)sizeof(db) - 64) {
			int u = snprintf(db + o, sizeof(db) - (size_t)o,
			    " f%u fp=0x%llx lr=0x%llx", n,
			    (unsigned long long)cur,
			    (unsigned long long)lr);
			if (u > 0) {
				o += u;
				if (o >= (int)sizeof(db)) {
					o = (int)sizeof(db) - 1;
				}
			}
		}
		n++;
		const uint64_t nxt = w2[0] & 0x0000FFFFFFFFFFFFull;
		if (nxt <= cur || nxt - cur > 0x10000ull) {
			lastrc = -9001;   /* chain geometry broke */
			break;
		}
		cur = nxt;
		if (n >= 12u) {
			capped = 1;
			break;
		}
	}
	vm_map_deallocate(umap);
	gFpwBudget--;   /* one shot per boot, partial lines spend it too */
	if (o < (int)sizeof(db) - 1) {
		snprintf(db + o, sizeof(db) - (size_t)o,
		    " frames=%u stoprc=%d%s\n", n, lastrc,
		    capped ? " capped" : "");
	}
	fuxi_emit(db);
}

/* fuxi(a78): [fuxi-ulink] names the kernel ulock mirror behind a main-thread
 * trap=515 park. sys_ulock.c parks on the thread's ts_waitq with event
 * ULOCK_TO_EVENT(ull) = the ull_t pointer itself, so wait_event decodes
 * directly: ull_owner@0 is the holder thread resolved from the lock word at
 * wait time - authoritative even where the a35 live-word decode is family-
 * blind (a77 sharingd word 0x7a11 with op=0x1000002 = UL_UNFAIR_LOCK|
 * ULF_NO_ERRNO stores the owner tid in bits[18:2] = 7812; [fuxi-ulw]'s
 * COMPARE_AND_WAIT >>1 decode printed 0x3d08 = 2x7812 = artifact, and
 * tid=7812 appears nowhere in the a77 capture = the holder process was
 * never named). Only the config-stable head of ull_t is read (owner@0,
 * key.ulk_addr@8, ulk_task@16, key_type@24); everything past it hides
 * behind a config-dependent lock member. Owner thread fields ride the same
 * lock-free snapshot discipline as the thread table; the owner's process is
 * named by pointer-matching scan_proc's per-snapshot task side table (the
 * C101 EXPORT_HDRS view blocks the kernel-side bsd chase outright).
 * key_addr==main_opt cross-checks the decode against the captured x1.
 * Forks: U-OWNER holder named / U-NULL kernel mirror orphaned (the a35
 * zero-word face) / U-BAD wev is not the ull (gate is trap==515, so this
 * would be a real alias, not a mach-wait misfire). */
/* fuxi(a78): task-identity side table, refilled every snapshot by scan_proc.
 * [fuxi-ulink] names an owner thread's process by comparing the task POINTER
 * only. On arm64e struct thread carries no task pointer at all (t_task is
 * #if __x86_64__ || __arm__); the immutable ot->t_tro->tro_task chain feeds
 * the match instead. pid/name are captured
 * safely inside proc_iterate (proc_best_name); the emit side never
 * dereferences a slot. CONFIG_TASK_MAX=512 bounds the process count. */
#define FUXI_TASKLIST_MAX 640
struct fuxi_task_slot {
	uint64_t task;
	uint64_t proc;
	int pid;
	char name[20];
};
static struct fuxi_task_slot gFuxiTaskList[FUXI_TASKLIST_MAX];
static unsigned gFuxiTaskListCount;
static unsigned gUlinkBudget = 6;

/* fuxi(a93b) K-RECV-NAME: name the process that OWNS a port's receive
 * right. The ispl label ladder failed on both a92 dead-letter ports
 * (ctx 0x228 and 0x15e0f4000 both self-verify-fail) and on the a92
 * U-WQ wait-port (ctx 0x0), so take the object road instead: ip_kobject
 * -> ipc_space (this gen's struct names its task directly: task_t
 * is_task, ipc_space.h:149, ptrauth-signed -> FUXI_RAW strip, the house
 * idiom; no ip-space inflight detour this gen) -> crosswalk the task
 * through the per-beat gFuxiTaskList snapshot (the same table the [fsc]
 * roster fills, refilled every beat ahead of the ulink faces). proc_t
 * is deliberately OPAQUE in this package (line 62), so no live struct
 * proc field is ever touched: pid and name ride the snapshot's copies.
 * Spaces of tasks outside the current snapshot (kernel-internal,
 * already exited, or the beat-zero window) fall out as recvpid=? -
 * honest unknown. Tagged slots ride FUXI_RAW (raw bits + xpacd mask,
 * a25/a26 doctrine: never auth); every deref sits behind fuxi_kptr_ok,
 * so a zone-reused object yields an error code, never a fault. */
static int
/* fuxi(a94) K-RECV-ERR: R269 - the (void)-cast helper left 12 rows of
 * recvpid=? with no gate attribution. The helper now reports its own
 * failure code plus the raw robj/taskv and the snapshot size on every
 * path, resolved or not; both callsites print them. */
fuxi_port_owner_name(ipc_port_t port, char *out, unsigned outlen,
    int *errp, uint64_t *objp, uint64_t *tvp, unsigned *cntp,
    natural_t *srp, natural_t *sor, uint32_t *kmp, uint64_t *win)
{
	uint64_t robj;
	ipc_space_t sp;
	uint64_t taskv;
	unsigned k;
	const volatile uint64_t *kb;

	*errp = -1;
	*objp = 0;
	*tvp = 0;
	*cntp = gFuxiTaskListCount;
	/* fuxi(a95) FIELD-TRIAD+WINDOW: R270 - err=-2 with robj=0 cannot split
	 * "ip_kobject offset wrong" vs "genuinely a dead-name right".
	 * This generation has NO ip_bits member (ipc_port.h is restructured
	 * onto named waitq bitfields), so instead of a kind word read the
	 * named right fields (ip_srights/ip_sorights/
	 * ip_messages.imq_msgcount) and an 8-qword window centred on
	 * &ip_kobject (kb[-2..5]; kb[0]=ip_kobject raw incl. auth tag) -
	 * the window shows whether the space pointer lives at a neighbour
	 * offset. Both print unconditionally on the U-RECV-NAME row. */
	*srp = port->ip_srights;
	*sor = port->ip_sorights;
	*kmp = (uint32_t)port->ip_messages.imq_msgcount;
	kb = (const volatile uint64_t *)(uintptr_t)&port->ip_kobject;
	for (k = 0; k < 8u; k++) {
		win[k] = (uint64_t)kb[(int)k - 2];
	}
	if (outlen < 40u) {
		return -1;
	}
	out[0] = '\0';
	robj = (uint64_t)(uintptr_t)FUXI_RAW(port->ip_kobject);
	*objp = robj;
	if (robj == 0 || !fuxi_kptr_ok((const volatile void *)(uintptr_t)robj)) {
		*errp = -2;
		return -2;
	}
	sp = (ipc_space_t)(uintptr_t)robj;
	taskv = (uint64_t)(uintptr_t)FUXI_RAW(sp->is_task);
	*tvp = taskv;
	if (taskv == 0 || !fuxi_kptr_ok((const volatile void *)(uintptr_t)taskv)) {
		*errp = -5;
		return -5;
	}
	for (k = 0; k < gFuxiTaskListCount; k++) {
		if (gFuxiTaskList[k].task == taskv) {
			break;
		}
	}
	if (k >= gFuxiTaskListCount) {
		*errp = -8;
		return -8;
	}
	*errp = 0;
	snprintf(out, outlen, "recvpid=%d comm=%16s",
	    gFuxiTaskList[k].pid, gFuxiTaskList[k].name);
	return 0;
}


static void fuxi_ulink_wq(thread_t ot, const char *pn, int pid);
static unsigned gPeerBudget = 2;
static unsigned gPeerRowBudget = 12;
static uint64_t gPeerSeen[128]; /* fuxi(a82): static dedup table;
                                * a81's local [64] hit its cap
                                * (uniq=64) and blind-scanned */
static unsigned gRphBudget = 2;
static unsigned gKnotBudget = 4u;
static unsigned gRphRowBudget = 8;
static void fuxi_ulink_peerq(thread_t ot, const char *pn, int pid,
    ipc_port_t wedged);
static void fuxi_ulink_rphold(ipc_port_t wedged, const char *pn,
    int pid, uint64_t self_task);
/* fuxi(a97) K-PDUP: per-boot (port, kid, ksz) seen-table gating the
 * U-PEER-Q emission. a92-a95 rode the same w00t handshake leftovers
 * re-emitting full rows + U-RECV-NAME pairs every snapshot (a95 census:
 * idx102 pos0-5 shown three times inside ONE census). */
struct fuxi_peer_key {
	uint64_t qv;
	int64_t kid;
	uint32_t ksz;
	unsigned cnt;
};
static struct fuxi_peer_key gPeerKeySeen[16];
static unsigned gPeerKeyN;

static void
fuxi_ulink_main(struct fuxi_watch_row *wr, unsigned wslot)
{
	/* fuxi(a92) K-ANYWAIT: a91 verdict (R267) - the ulock park MIGRATED
	 * between threads across boots. a90: main(tid454) sat trap=515 with
	 * the ull holder tid4655 on -47; a91 flipped it - main(tid441) sat
	 * -47 (mach receive on its own 0xa603, dp/rp named by the rdesc
	 * path) and worker tid4597 held the 515 ulock wait (wev=ull). The
	 * old main_trap==515 gate is a per-boot ROLE assignment, not an
	 * invariant: a91 rode fully armed (IMG tokens verified) but the
	 * gate never opened. Generalize: scan the thread table - already
	 * filled by fuxi_thr_table's walk before this runs - for ANY
	 * watched thread with trap==515 and a non-zero wait event; that
	 * wev is the ts_waitq event = ull pointer, exactly the a78 decode
	 * for main. wti/wtid name which thread shape rode. Thread order
	 * keeps the a90 main-first shape winning when both exist; single
	 * first-waiter shot (a91 showed exactly one). match= is only
	 * meaningful for the main waiter (opt captured for main only);
	 * -1 = a worker holds the wait. db grows 256->384 for the wider
	 * header so the otask/onm tail is not squeezed out. */
	unsigned wti = 0xFFFFFFFFu;
	{
		unsigned thi;
		for (thi = 0; thi < wr->thr_n; thi++) {
			if (wr->thr[thi].trap == 515 &&
			    wr->thr[thi].wev != 0) {
				wti = thi;
				break;
			}
		}
	}
	if (gUlinkBudget == 0u || wti == 0xFFFFFFFFu) {
		return;
	}
	gUlinkBudget--;
	thread_t uot = NULL;
	const uint64_t ullp = wr->thr[wti].wev;
	const int wmain = (wr->has_main &&
	    wr->main_tid == wr->thr[wti].tid) ? 1 : 0;
	char db[384];
	int o;
	if ((ullp & 7u) != 0 ||
	    !fuxi_kptr_ok((const volatile void *)(uintptr_t)ullp)) {
		snprintf(db, sizeof(db), "[fuxi-ulink] %s[%d] ull=0x%llx U-BAD\n",
		    kWatchedProcs[wslot], wr->pid, (unsigned long long)ullp);
		fuxi_emit(db);
		return;
	}
	const uint64_t *ull = (const uint64_t *)(uintptr_t)ullp;
	const uint64_t owner = ull[0];
	const uint64_t key_addr = ull[1];
	const uint32_t ktype = (uint32_t)(ull[3] & 0xFFFFFFFFu);
	o = snprintf(db, sizeof(db),
	    "[fuxi-ulink] %s[%d] ull=0x%llx key=0x%llx type=%u wti=%u "
	    "wtid=%llu match=%d",
	    kWatchedProcs[wslot], wr->pid, (unsigned long long)ullp,
	    (unsigned long long)key_addr, ktype, wti,
	    (unsigned long long)wr->thr[wti].tid,
	    (wmain != 0 && key_addr == wr->main_opt) ? 1 :
	    (wmain != 0 ? 0 : -1));
	if (o < 0 || o >= (int)sizeof(db) - 48) {
		fuxi_emit(db);
		return;
	}
	if (owner == 0) {
		snprintf(db + o, sizeof(db) - (size_t)o, " U-NULL\n");
	} else if ((owner & 7u) != 0 ||
	    !fuxi_kptr_ok((const volatile void *)(uintptr_t)owner)) {
		snprintf(db + o, sizeof(db) - (size_t)o, " owner=0x%llx U-BAD\n",
		    (unsigned long long)owner);
	} else {
		const thread_t ot = (thread_t)(uintptr_t)owner;
		uot = ot;
		/* fuxi(a91) K-HOLDER: name WHAT the ulock holder thread parks
		 * on. R266 converged the WiFi-4099 head-blocker to
		 * sharingd[73] itself: main waits on a ulock whose ull owner
		 * is tid 4655 of the SAME task (a90 U-OWNER otid=4655
		 * opid=73), and a89 rode the same tuple (otid=4914). The
		 * per-snapshot thread walk already captured every thread's
		 * saved state into wr->thr[] (tid/st/pri/trap/pc/lr/fp/wev)
		 * BEFORE fuxi_ulink fires (ulink runs post-walk on
		 * main_trap==515), so the holder decode is a pure print
		 * increment: match ot->thread_id in the table, echo its
		 * trap/pc/lr. trap=515 => holder itself ulock-parked
		 * (second lock: chase its opt uaddr next ride); -47/368/375
		 * families decode offline; ohit=0 => holder lives in another
		 * task (cross-task holder, new face). Zero new kernel
		 * reads: this rides bytes the observer already copied. */
		int ohit = 0;
		int64_t otrap = 0;
		uint64_t opc = 0, olr = 0;
		{
			unsigned thi;
			for (thi = 0; thi < wr->thr_n; thi++) {
				if (wr->thr[thi].tid == ot->thread_id) {
					ohit = 1;
					otrap = wr->thr[thi].trap;
					opc = wr->thr[thi].pc;
					olr = wr->thr[thi].lr;
					break;
				}
			}
		}
		o += snprintf(db + o, sizeof(db) - (size_t)o,
		    " U-OWNER otid=%llu ost=0x%x opri=%d owev=0x%llx ocont=0x%llx"
		    " ohit=%d otrap=%lld opc=0x%llx olr=0x%llx",
		    (unsigned long long)ot->thread_id, (unsigned)ot->state,
		    ot->sched_pri,
		    (unsigned long long)(uint64_t)ot->wait_event,
		    (unsigned long long)(uint64_t)ot->continuation,
		    ohit, (long long)otrap,
		    (unsigned long long)opc, (unsigned long long)olr);
		if (o < (int)sizeof(db) - 48) {
			const uint64_t otask = (uint64_t)(uintptr_t)ot->t_tro->tro_task;
			unsigned zi;
			int opid = -1;
			const char *onm = "?";
			if (otask != 0) {
				for (zi = 0; zi < gFuxiTaskListCount; zi++) {
					if (gFuxiTaskList[zi].task == otask) {
						opid = gFuxiTaskList[zi].pid;
						onm = gFuxiTaskList[zi].name;
						break;
					}
				}
			}
			snprintf(db + o, sizeof(db) - (size_t)o,
			    " otask=0x%llx opid=%d onm=%s\n",
			    (unsigned long long)otask, opid, onm);
		} else {
			db[o++] = '\n';
			db[o] = 0;
		}
	}
	fuxi_emit(db);
	if (uot != NULL) {
		fuxi_ulink_wq(uot, kWatchedProcs[wslot], wr->pid);
	}
}

/* fuxi(a80) K-ULINK2: name the mach queue the ulock holder parks on.
 * a78/a79 U-OWNER rides: the holder tid sits st=TH_WAIT(0x1) with
 * continuation _ipc_mqueue_receive_continue while wait_event reads 0x0
 * (a mach receive through the waitq API stores no event word - the
 * workq waiter tid6229 on the same ride proves wev itself is readable).
 * thread->waitq (feed thread.h: "wait queue this thread is enqueued
 * on", set at waitq.c:574, NULLed on wake) is the pointer that names
 * the destination. Read its waitq_type tag (WQT_TURNSTILE 0x2,
 * WQT_PORT 0x3, WQT_PORT_SET 0x5): a port waitq container_of's back to
 * the ipc_port through ip_waitq; a turnstile waitq container_of's to
 * the turnstile (ts_waitq is its first member) and ts_proprietor names
 * the turnstile's protected port (ts_thread is DEVELOPMENT-only and is
 * NOT touched). Then the proven a24-a31 dead-letter kit: imq_msgcount
 * plus the head kmsg kid/ksz (kid decodes offline against the C101 MIG
 * table like 6001013), the ispl label self-verify ladder copied from
 * the a28 knife, and the svcw[3] name window that resolved
 * com.apple.backboard.display.services in a31. kmc>0 => a request
 * landed and sits unconsumed; kmc=0 => reply-wait shape. Every read is
 * a lock-free scalar or a FUXI_RAW slot behind fuxi_kptr_ok; no ptrauth
 * slot is ever authenticated. Forks: U-WQ-BAD (no waitq word at all) /
 * U-WQ port-named / U-WQ wqt=2 turnstile-carried port / U-WQ-OTHER
 * (global/queue/pset - tagged, not chased). */
static void
fuxi_ulink_wq(thread_t ot, const char *pn, int pid)
{
	const uint64_t wq = (uint64_t)(uintptr_t)ot->waitq.wq_q;
	char db[512];
	int o;
	unsigned wqt;
	uint64_t portv = 0;
	ipc_port_t p;
	unsigned kmc, rname;
	uint64_t ctx;
	const struct fuxi_ispl_mirror *lbl;
	uint64_t lctx;
	int lbl_ok = 0;
	unsigned lname = 0, dom = 0;
	char nm[48];
	uint64_t snp = 0;
	uint64_t svw[6];
	uint64_t nwb2[5];
	ipc_kmsg_t kmsg;

	if (wq == 0 || (wq & 7u) != 0 ||
	    !fuxi_kptr_ok((const volatile void *)(uintptr_t)wq)) {
		snprintf(db, sizeof(db), "[fuxi-ulink] U-WQ %s[%d] "
		    "wq=0x%llx U-WQ-BAD\n", pn, pid,
		    (unsigned long long)wq);
		fuxi_emit(db);
		return;
	}
	wqt = (unsigned)((const struct waitq *)(uintptr_t)wq)->waitq_type;
	if (wqt == 0x3u) {	/* WQT_PORT */
		portv = wq - (uint64_t)__builtin_offsetof(struct ipc_port,
		    ip_waitq);
	} else if (wqt == 0x2u) {	/* WQT_TURNSTILE */
		portv = (uint64_t)((const struct turnstile *)(uintptr_t)wq)
		    ->ts_proprietor;
	}
	o = snprintf(db, sizeof(db), "[fuxi-ulink] U-WQ %s[%d] wq=0x%llx "
	    "wqt=%u", pn, pid, (unsigned long long)wq, wqt);
	if (wqt != 0x3u && wqt != 0x2u) {
		snprintf(db + o, sizeof(db) - (size_t)o, " U-WQ-OTHER\n");
		fuxi_emit(db);
		return;
	}
	if (portv == 0 || (portv & 7u) != 0 ||
	    !fuxi_kptr_ok((const volatile void *)(uintptr_t)portv)) {
		snprintf(db + o, sizeof(db) - (size_t)o,
		    " port=0x%llx U-WQ-BAD\n", (unsigned long long)portv);
		fuxi_emit(db);
		return;
	}
	p = (ipc_port_t)(uintptr_t)portv;
	kmc = (unsigned)p->ip_messages.imq_msgcount;
	rname = (unsigned)p->ip_receiver_name;
	ctx = (uint64_t)(uintptr_t)FUXI_RAW(p->ip_context);
	if (o < (int)sizeof(db) - 160) {
		/* fuxi(a97) K-WQEMPTY: a kmc==0 row cannot carry a kid by
		 * construction (no kmsg to peek). Make the silence explicit:
		 * a95 rode "kmc=0" bare and the kid-absence was re-litigated
		 * offline every single ride. */
		o += snprintf(db + o, sizeof(db) - (size_t)o,
		    " port=0x%llx kmc=%u%s rname=%u ctx=0x%llx\n",
		    (unsigned long long)portv, kmc,
		    kmc == 0u ? " NO-KMSG" : "", rname,
		    (unsigned long long)ctx);
	}
	fuxi_emit(db);
	/* fuxi(a93) K-RECV-NAME: the wait-port may be ispl-unlabelled
	 * (a92: rname=32051 ctx=0x0) - name its owner process. */
	{
		char rn[64] = "";
		int rce = 0;
		uint64_t rjb = 0, rtv = 0;
		unsigned ntk = 0;
		natural_t srt = 0, sor = 0;
		uint32_t kmcT = 0;
		uint64_t rnd[8] = { 0 };
		(void) fuxi_port_owner_name(p, rn, sizeof(rn),
		    &rce, &rjb, &rtv, &ntk, &srt, &sor, &kmcT, rnd);
		snprintf(db, sizeof(db), "[fuxi-ulink] U-RECV-NAME %s[%d] wq "
		    "%s err=%d robj=0x%llx taskv=0x%llx ntasks=%u "
		    "srt=%u sor=%u kmc=%u win=0x%llx,0x%llx,0x%llx,0x%llx,0x%llx,"
		    "0x%llx,0x%llx,0x%llx\n", pn, pid,
		    rn[0] != '\0' ? rn : "recvpid=?", rce,
		    (unsigned long long)rjb, (unsigned long long)rtv, ntk,
		    (unsigned)srt, (unsigned)sor, kmcT,
		    (unsigned long long)rnd[0], (unsigned long long)rnd[1],
		    (unsigned long long)rnd[2], (unsigned long long)rnd[3],
		    (unsigned long long)rnd[4], (unsigned long long)rnd[5],
		    (unsigned long long)rnd[6], (unsigned long long)rnd[7]);
		fuxi_emit(db);
	}
	nm[0] = '\0';
	svw[0] = svw[1] = svw[2] = svw[3] = svw[4] = svw[5] = 0;
	nwb2[0] = nwb2[1] = nwb2[2] = nwb2[3] = nwb2[4] = 0;
	if (ctx != 0 && (ctx & 7u) == 0 &&
	    fuxi_kptr_ok((const volatile void *)(uintptr_t)ctx)) {
		lbl = (const struct fuxi_ispl_mirror *)(uintptr_t)ctx;
		lctx = (uint64_t)lbl->ispl_launchd_context;
		if (lctx != 0 && lctx == ctx) {
			const char *sn;
			unsigned n, wi;
			lbl_ok = 1;
			lname = (unsigned)lbl->ispl_launchd_name;
			dom = (unsigned)(lbl->ispl_domain & 0xffu);
			sn = (const char *)(uintptr_t)
			    FUXI_RAW(lbl->ispl_service_name);
			snp = (uint64_t)(uintptr_t)sn;
			if (fuxi_kptr_ok(sn)) {
				n = 0;
				while (n < sizeof(nm) - 1) {
					char c = sn[n];
					if (c == '\0') {
						break;
					}
					nm[n++] = (c >= ' ' && c < 127) ? c
					    : '?';
				}
				nm[n] = '\0';
			}
			{
				const volatile uint64_t *lw =
				    (const volatile uint64_t *)(uintptr_t)lbl;
				for (wi = 0; wi < 6; wi++) {
					svw[wi] = lw[wi];
				}
			}
			{
				/* a31 proven name target: svcw[3],
				 * page-clipped. */
				const uint64_t tgt = svw[3];
				if ((tgt & 7u) == 0 && fuxi_kptr_ok(
				    (const volatile void *)(uintptr_t)tgt)) {
					const volatile uint64_t *nw =
					    (const volatile uint64_t *)
					    (uintptr_t)tgt;
					unsigned maxw = (unsigned)((0x1000u -
					    ((uintptr_t)tgt & 0xFFFu)) >> 3);
					if (maxw > 5u) {
						maxw = 5u;
					}
					for (wi = 0; wi < maxw; wi++) {
						nwb2[wi] = nw[wi];
					}
				}
			}
		}
		snprintf(db, sizeof(db), "[fuxi-ulink] U-WQN %s[%d] "
		    "ok=%d lname=%u dom=%u snp=0x%llx name=%s\n",
		    pn, pid, lbl_ok, lname, dom,
		    (unsigned long long)snp, nm);
		fuxi_emit(db);
		snprintf(db, sizeof(db), "[fuxi-ulink] U-WQH %s[%d] "
		    "svw=0x%llx 0x%llx 0x%llx 0x%llx 0x%llx 0x%llx "
		    "nwb2=0x%llx 0x%llx 0x%llx 0x%llx 0x%llx\n", pn, pid,
		    (unsigned long long)svw[0], (unsigned long long)svw[1],
		    (unsigned long long)svw[2], (unsigned long long)svw[3],
		    (unsigned long long)svw[4], (unsigned long long)svw[5],
		    (unsigned long long)nwb2[0], (unsigned long long)nwb2[1],
		    (unsigned long long)nwb2[2], (unsigned long long)nwb2[3],
		    (unsigned long long)nwb2[4]);
		fuxi_emit(db);
	}
	if (kmc > 0) {
		kmsg = (ipc_kmsg_t)FUXI_RAW(p->ip_messages.imq_messages.head);
		if (fuxi_kptr_ok(kmsg)) {
			mach_msg_header_t *kh = ikm_header(kmsg);
			if (fuxi_kptr_ok(kh)) {
				snprintf(db, sizeof(db),
				    "[fuxi-ulink] U-WQK %s[%d] kid=%lld "
				    "ksz=%u kbits=0x%x rport=0x%llx "
				    "lport=0x%llx\n", pn, pid,
				    (long long)kh->msgh_id,
				    (unsigned)kh->msgh_size,
				    (unsigned)kh->msgh_bits,
				    (unsigned long long)(uint64_t)(uintptr_t)
				    FUXI_RAW(kh->msgh_remote_port),
				    (unsigned long long)(uint64_t)(uintptr_t)
				    FUXI_RAW(kh->msgh_local_port));
				fuxi_emit(db);
			}
		}
	}
	if (kmc == 0) {
		fuxi_ulink_peerq(ot, pn, pid, p);
	}
}

/* fuxi(a101) K-NAMED-RECV: name the port the parked receiver addressed.
 * a100 J2 proved the shape: the ulock holder of the 515-parked thread
 * itself sits in mach-receive (-47) on a request (sharingd otid=4710
 * rport=0x600f size=0; backboardd otid=437 rport=0x5f07 id=0x10000000) -
 * lock held across blocking receive. The rport there is a name in the
 * HOLDER's own space, and the J2 gate (ohit==1) puts the holder inside
 * the task whose referenced space the census call site passes down, so
 * the lookup runs in the right space with zero borrowed-task tricks.
 * Table read rides the house lock-free lookup ipc_entry_lookup (a33/
 * a34/72b precedent from this very context, ~15 proven rides a26-a34):
 * this generation is DIRECT-INDEX - ipc_entry.c:169 index = name >> 8
 * (port.h:278), name's low 8 bits carry the generation tag (port.h:279),
 * generation+type gated inside the lookup (ipc_entry.c:176-177) - the
 * feed's hash table (ipc_entry.h ie_index/ie_dist) maps object-to-name
 * and plays NO part in this path. A gen-tag miss surfaces as the honest
 * rerr=-2 and the entry is gone anyway; bits= prints the raw entry bits
 * where readable. The ie_port object pointer is validated with
 * fuxi_kptr_ok BEFORE any touch (house order: a33 objv check, 72b
 * send-port check), then the object type rides the kernel's own macros -
 * any-port and not-kobject (ipc_object.h:294-297, enum IOT_* in
 * ipc_types.h:224-256: service/connection/notification ports are their
 * own IOT classes, which is exactly why equality against one value would
 * reject the very ports this hunts; IKOT_* kobjects like task ports are
 * refused), and the entry bits carry a send or receive right (its
 * cross-check pair). The io_type scalar read is the proven lock-free
 * shape (cf. the 72b rdesc_stype read). The service label reuses the
 * a28 ispl self-verify ladder verbatim. Gate codes self-report on the
 * one line it prints: rerr=-1 no space (NULL space arg), -2 name not in
 * table (index out of table or gen mismatch), -3 entry not a live port
 * (bogus object pointer, port set, kobject, or no send/receive right),
 * -4 no readable ispl label (self-minted port: the honest sharingd
 * answer), -5 budget spent. Dedup per (slot,name) per boot, own budget
 * 6 - never coupled to J2's read budget. Every pointer hop FUXI_RAW
 * behind fuxi_kptr_ok; zero ptrauth auth, zero copyin/copyinstr, zero
 * locks. */
/* fuxi(a102): the a101 ride spent the six-shot window before
 * the backboardd receive leg (rport 0x5f07) ever surfaced - the leg-
 * appearance lottery (fold92). Window widened 6->10; the emission stays
 * (slot,name)-deduped per boot, so the widen costs rows only on legs
 * that actually spoke. */
static unsigned gRnameBudget = 10;
struct fuxi_rname_key {
	unsigned wslot;
	mach_port_name_t name;
};
static struct fuxi_rname_key gRecvNameSeen[16];
static unsigned gRecvNameN;

static void
fuxi_recv_rname(const char *pn, int pid, uint64_t otid,
    mach_port_name_t name, ipc_space_t space, unsigned wslot)
{
	char nm[40];
	char db[256];
	unsigned bucket = (unsigned)(name & 0xffu);
	unsigned ie_idx = (unsigned)(name >> 8);
	unsigned bits = 0;
	int rerr;

	nm[0] = '\0';
	if (gRnameBudget == 0u) {
		rerr = -5;
	} else {
		unsigned ki;
		int dup = 0;

		for (ki = 0; ki < gRecvNameN; ki++) {
			if (gRecvNameSeen[ki].wslot == wslot &&
			    gRecvNameSeen[ki].name == name) {
				dup = 1;
				break;
			}
		}
		if (dup != 0) {
			return;	/* this (proc,name) spoke already */
		}
		if (gRecvNameN <
		    sizeof(gRecvNameSeen) / sizeof(gRecvNameSeen[0])) {
			gRecvNameSeen[gRecvNameN].wslot = wslot;
			gRecvNameSeen[gRecvNameN].name = name;
			gRecvNameN++;
		}
		gRnameBudget--;
		if (space == NULL) {
			rerr = -1;
		} else {
			ipc_entry_t entry = ipc_entry_lookup(space, name);

			if (entry == IE_NULL) {
				rerr = -2;	/* index or gen gate (feed
						 * ipc_entry.c:169-179) */
			} else {
				ipc_port_t port;
				uint8_t otype;

				bits = (unsigned)entry->ie_bits;
				port = (ipc_port_t)(uintptr_t)FUXI_RAW(
				    entry->ie_port);
				if (!fuxi_kptr_ok(port)) {
					rerr = -3;	/* bogus object ptr */
				} else {
					otype = port->ip_object.io_type;
					if (!io_is_any_port_type(otype) ||
					    io_is_kobject_type(otype) ||
					    (IE_BITS_TYPE(entry->ie_bits) &
					    (MACH_PORT_TYPE_SEND |
					    MACH_PORT_TYPE_RECEIVE))
					    == 0) {
						rerr = -3;	/* pset / kobject */
					} else {
						const uint64_t ctx =
						    (uint64_t)(uintptr_t)
						    FUXI_RAW(port->ip_context);

						rerr = -4;	/* no label */
						if (ctx != 0 &&
						    (ctx & 7u) == 0 &&
						    fuxi_kptr_ok((const void *)
						    (uintptr_t)ctx)) {
							const struct
							    fuxi_ispl_mirror *lbl =
							    (const struct
							    fuxi_ispl_mirror *)
							    (uintptr_t)ctx;

							if ((uint64_t)
							    lbl->ispl_launchd_context
							    == ctx) {
								const char *sn =
								    (const char *)
								    (uintptr_t)FUXI_RAW(
								    lbl->ispl_service_name);
								unsigned n = 0;

								if (fuxi_kptr_ok(sn)) {
									while (n <
									    sizeof(nm) -
									    1) {
										char c =
										    sn[n];

										if (c == '\0') {
											break;
										}
										nm[n++] =
										    (c >= ' ' &&
										    c < 127) ? c
											    : '?';
									}
									nm[n] = '\0';
								}
								if (nm[0] != '\0') {
									rerr = 0;
								}
							}
						}
					}
				}
			}
		}
	}
	snprintf(db, sizeof(db), "[fuxi-ulink] U-RECV-RNAME proc=%s[%d] "
	    "otid=%llu rport=0x%x rsvc=%s bucket=%u ie_idx=%u bits=0x%x "
	    "rerr=%d\n", pn, pid, (unsigned long long)otid,
	    (unsigned)name, (rerr == 0 && nm[0] != '\0') ? nm : "?",
	    bucket, ie_idx, bits, rerr);
	fuxi_emit(db);
}

/* fuxi(a100) J1: decoupled trap=515 ulock-holder census. The a92 K-ANYWAIT
 * scan (fuxi_ulink_main) only speaks through fuxi_thr_table's gate - three
 * fixed names AND seen-sightings #1/#9 only - so a 515 park in any other
 * watched process, or a role flip after sighting #9, rides invisible (a99
 * R283: the tuple axis demoted precisely because observation was gated).
 * Generalize per house doctrine: run every snapshot for EVERY watched row;
 * scan wr->thr[] (filled by this beat's walk) for ANY thread with
 * trap==515 and a non-zero wait event; decode the wait word exactly the
 * a78/a92 U-OWNER way (ull[0] = owner thread; cross-task holders get the
 * a92 otask/opid/onm tail through gFuxiTaskList). Noise control is the a26
 * change-gate: one emission per (proc,tid,owner,otrap,bad) CHANGE, gate
 * tables live OUTSIDE gSnap (66b lesson: streaks inside gSnap die at the
 * per-snapshot memset), and the per-boot cap rides the line as
 * cap=<remaining>. No unconditional hot-path print: the beat on a frozen
 * tuple burns nothing.
 * J2 rides the same scan: when the holder itself parks on mach-receive
 * (otrap==-47) and lives in this task (ohit=1), read its 24-byte
 * user-space mach_msg header from the saved-x0 msg VA (thr[].msg - the
 * same provenance as the -47 rpc line's main_msg) with vm_map_read_user
 * off the task lock (the 2654 rpc reader and 55a precedent). Layout
 * pinned by osfmk/mach/message.h mach_msg_user_header_t
 * (xnu_static_assert_struct_size(..., 24), message.h:663-671): all-six
 * natural_t/integral slots bits@0 size@4 remote@8 local@12 voucher@16
 * id@20 (typedefs message.h:230-232). Failure legs self-report: rc=-1
 * no msg VA recorded, rc=-2 not a user VA, rc=-3 vm_map_read_user failed
 * (kr= carries the raw code), rc=-4 no map, rc=-5 read budget spent.
 * gUrecvBudget bounds the vm reads; the emission rides J1's change gate
 * (a U-RECV line is printed only with the U-515 line whose holder tuple
 * changed - the gate cannot see the header itself; never bare per-beat). */
struct fuxi_c515_gate {
	uint64_t tid;
	uint64_t owner;
	int64_t otrap;
	uint8_t bad;	/* 1 = ulock word failed the kptr gate */
	uint8_t used;
};
static struct fuxi_c515_gate gC515Gate[FUXI_WATCHED][4];
static unsigned gC515Budget = 24;
static unsigned gUrecvBudget = 8;
static unsigned gUrecvCutFired;

static void
fuxi_c515_census(struct fuxi_watch_row *wr, unsigned wslot, task_t task,
    ipc_space_t space)
{
	const char *pn = kWatchedProcs[wslot];
	unsigned thi;

	for (thi = 0; thi < wr->thr_n; thi++) {
		const uint64_t ullp = wr->thr[thi].wev;
		unsigned gi;
		struct fuxi_c515_gate *gs = NULL;
		uint64_t owner = 0, otid = 0, otask = 0, muva = 0;
		int64_t otrap = 0;
		int opid = -1, ohit = 0, oi = -1, bad = 0;
		const char *onm = "?";
		char db[320];
		int o;

		if (wr->thr[thi].trap != 515 || ullp == 0) {
			continue;
		}
		if ((ullp & 7u) != 0 ||
		    !fuxi_kptr_ok((const volatile void *)(uintptr_t)ullp)) {
			bad = 1;
		} else {
			const uint64_t *ull =
			    (const uint64_t *)(uintptr_t)ullp;

			owner = ull[0];
			if (owner == 0) {
				/* U-NULL shape: no holder recorded (a92). */
			} else if ((owner & 7u) != 0 ||
			    !fuxi_kptr_ok(
			    (const volatile void *)(uintptr_t)owner)) {
				bad = 1;
			} else {
				const thread_t ot =
				    (thread_t)(uintptr_t)owner;
				unsigned t2;

				otid = ot->thread_id;
				for (t2 = 0; t2 < wr->thr_n; t2++) {
					if (wr->thr[t2].tid == otid) {
						ohit = 1;
						oi = (int)t2;
						otrap = wr->thr[t2].trap;
						break;
					}
				}
				if (ohit == 0) {
					/* cross-task holder: name the
					 * process the a92 tail does. */
					unsigned zi;

					otask = (uint64_t)(uintptr_t)
					    ot->t_tro->tro_task;
					for (zi = 0; zi < gFuxiTaskListCount;
					    zi++) {
						if (gFuxiTaskList[zi].task
						    == otask) {
							opid =
							    gFuxiTaskList[zi].pid;
							onm =
							    gFuxiTaskList[zi].name;
							break;
						}
					}
				}
			}
		}
		/* a26 change gate: one row per (tid,owner,otrap,bad) change. */
		for (gi = 0; gi < 4u; gi++) {
			if (gC515Gate[wslot][gi].used &&
			    gC515Gate[wslot][gi].tid == wr->thr[thi].tid) {
				gs = &gC515Gate[wslot][gi];
				break;
			}
		}
		if (gs != NULL && gs->owner == owner && gs->otrap == otrap &&
		    gs->bad == (uint8_t)bad) {
			continue;	/* frozen tuple: beat stays silent */
		}
		if (gC515Budget == 0u) {
			return;	/* capped: census stays silent */
		}
		gC515Budget--;
		if (gs == NULL) {
			for (gi = 0; gi < 4u; gi++) {
				if (!gC515Gate[wslot][gi].used) {
					gs = &gC515Gate[wslot][gi];
					break;
				}
			}
			if (gs == NULL) {
				gs = &gC515Gate[wslot][0]; /* full: recycle */
			}
			gs->used = 1;
		}
		gs->tid = wr->thr[thi].tid;
		gs->owner = owner;
		gs->otrap = otrap;
		gs->bad = (uint8_t)bad;
		o = snprintf(db, sizeof(db), "[fuxi-ulink] U-515 proc=%s[%d] "
		    "tid=%llu ulock=0x%llx ohit=%d otid=%llu otrap=%lld "
		    "cap=%u", pn, wr->pid,
		    (unsigned long long)wr->thr[thi].tid,
		    (unsigned long long)ullp, ohit,
		    (unsigned long long)otid, (long long)otrap,
		    gC515Budget);
		if (o > 0 && o < (int)sizeof(db) - 96) {
			if (bad != 0) {
				o += snprintf(db + o, sizeof(db) - (size_t)o,
				    " ullbad=1 owner=0x%llx",
				    (unsigned long long)owner);
			}
			if (ohit == 0 && otask != 0) {
				o += snprintf(db + o, sizeof(db) - (size_t)o,
				    " otask=0x%llx opid=%d onm=%s",
				    (unsigned long long)otask, opid, onm);
			}
		}
		snprintf(db + (o > 0 ? o : 0),
		    sizeof(db) - (size_t)(o > 0 ? o : 0), "\n");
		fuxi_emit(db);
		if (ohit == 0 || otrap != -47 || oi < 0) {
			continue;
		}
		/* J2: decode the parked receiver's in-flight user header. */
		muva = wr->thr[oi].msg;
		if (muva == 0) {
			snprintf(db, sizeof(db), "[fuxi-ulink] U-RECV "
			    "proc=%s[%d] otid=%llu rc=-1 no-imh\n",
			    pn, wr->pid, (unsigned long long)otid);
			fuxi_emit(db);
			continue;
		}
		if (muva >= 0x8000000000ull) {
			snprintf(db, sizeof(db), "[fuxi-ulink] U-RECV "
			    "proc=%s[%d] otid=%llu muva=0x%llx "
			    "rc=-2 bad-va\n", pn, wr->pid,
			    (unsigned long long)otid,
			    (unsigned long long)muva);
			fuxi_emit(db);
			continue;
		}
		if (gUrecvBudget == 0u) {
			if (gUrecvCutFired == 0u) {
				gUrecvCutFired = 1u;
				snprintf(db, sizeof(db), "[fuxi-ulink] "
				    "U-RECV proc=%s[%d] otid=%llu "
				    "rc=-5 budget\n", pn, wr->pid,
				    (unsigned long long)otid);
				fuxi_emit(db);
			}
			continue;
		}
		{
			struct {
				uint32_t bits;
				uint32_t size;
				uint32_t dest;
				uint32_t local;
				uint32_t voucher;
				uint32_t id;
			} h;
			vm_map_t rmap = get_task_map_reference(task);
			kern_return_t kr;

			if (rmap == NULL) {
				snprintf(db, sizeof(db), "[fuxi-ulink] "
				    "U-RECV proc=%s[%d] otid=%llu "
				    "muva=0x%llx rc=-4 no-map\n",
				    pn, wr->pid, (unsigned long long)otid,
				    (unsigned long long)muva);
				fuxi_emit(db);
				continue;
			}
			gUrecvBudget--;
			kr = vm_map_read_user(rmap,
			    (vm_map_address_t)muva, &h, sizeof(h));
			vm_map_deallocate(rmap);
			if (kr != KERN_SUCCESS) {
				snprintf(db, sizeof(db), "[fuxi-ulink] "
				    "U-RECV proc=%s[%d] otid=%llu "
				    "muva=0x%llx rc=-3 vmread-fail kr=%d\n",
				    pn, wr->pid, (unsigned long long)otid,
				    (unsigned long long)muva, (int)kr);
				fuxi_emit(db);
				continue;
			}
			snprintf(db, sizeof(db), "[fuxi-ulink] U-RECV "
			    "proc=%s[%d] otid=%llu muva=0x%llx size=%u "
			    "rport=0x%x lport=0x%x id=0x%x rc=0\n",
			    pn, wr->pid, (unsigned long long)otid,
			    (unsigned long long)muva,
			    (unsigned)h.size, (unsigned)h.dest,
			    (unsigned)h.local, (unsigned)h.id);
			fuxi_emit(db);
			/* fuxi(a101) K-NAMED-RECV: name the destination
			 * the parked holder addressed (own line, own
			 * budget, gate codes self-reported). */
			fuxi_recv_rname(pn, wr->pid, otid,
			    (mach_port_name_t)h.dest, space, wslot);
		}
	}
}

/* fuxi(a81) K-PEERQ: name WHO HOLDS the request the wedged worker never got
 * a reply to. a80 locked the shape: the holder tid parks on a direct port
 * waitq (wqt=3) with kmc==0 - the reply-wait form. The request sharingd
 * sent (carrying that parked-on port as msgh_local_port) either still sits
 * in a peer port's queue, or was consumed and is stuck deeper.
 * Walk the owner's OWN ipc table directly through the kernel's own inline
 * accessors is_active_table + ipc_entry_table_get/count (the very call chain
 * a26..a34 rode ~15 times from this context via ipc_entry_lookup), but
 * skipping the name-generation gate - a synthetic-name scan would blind
 * every recycled (gen!=0) slot to the culprit. We gate on
 * IE_BITS_TYPE != NONE plus fuxi_kptr_ok(object) instead. The culprit
 * satisfies msgh_local_port == the wedged port (hit=1). Peer identity:
 * ip_made_pid (creator, MACH_ASSERT-proven in this kernel) plus the a28
 * ispl label ladder on ip_context. Zero queued peers => the request was
 * consumed and the pile-up lives deeper in the peer task (next knife's
 * target). Doctrine unchanged: pointer slots ride FUXI_RAW, every hop sits
 * behind fuxi_kptr_ok, no ptrauth slot is ever authenticated, and only the
 * queue HEAD is peeked (link-walking adds no new readability proof). */
/* fuxi(a83): assert-free table fetch. The kernel inline is_active_table accessor carries
 * assert(table != NULL) at ipc_space.h:220 (MACH_ASSERT is live in this
 * build): a82 K-RPHOLD walked a task whose space has no table, the assert
 * panicked, panic-cave parked the diag thread mid-scan - zero U-RPH rows,
 * no U-RPH-SUM (which is unconditional), frd heartbeat stops dead after
 * the last U-PEER-Q row, and the assert text surfaces only on the uart
 * leg. Same smr_serialized_load the accessor uses underneath, minus the
 * assert; both call sites already fuxi_kptr_ok-guard the result, so a
 * table-less space now skips instead of killing the observer. */
static inline ipc_entry_table_t
fuxi_is_table(ipc_space_t space)
{
	return smr_serialized_load(&space->is_table);
}

static void
fuxi_ulink_peerq(thread_t ot, const char *pn, int pid, ipc_port_t wedged)
{
	if (gPeerBudget == 0u) {
		return;
	}
	gPeerBudget--;
	char db[1024];
	const uint64_t otask = (uint64_t)(uintptr_t)ot->t_tro->tro_task;
	if (otask == 0 || !fuxi_kptr_ok((const void *)(uintptr_t)otask)) {
		snprintf(db, sizeof(db), "[fuxi-ulink] U-PEER %s[%d] "
		    "U-PEER-NOTASK\n", pn, pid);
		fuxi_emit(db);
		return;
	}
	task_t tk = (task_t)(uintptr_t)otask;
	ipc_space_t space = (ipc_space_t)(uintptr_t)FUXI_RAW(tk->itk_space);
	if (!fuxi_kptr_ok(space)) {
		snprintf(db, sizeof(db), "[fuxi-ulink] U-PEER %s[%d] "
		    "U-PEER-NOSPACE\n", pn, pid);
		fuxi_emit(db);
		return;
	}
	ipc_entry_table_t table = fuxi_is_table(space);
	if (!fuxi_kptr_ok(table)) {
		snprintf(db, sizeof(db), "[fuxi-ulink] U-PEER %s[%d] "
		    "U-PEER-NOTABLE\n", pn, pid);
		fuxi_emit(db);
		return;
	}
	uint32_t count = (uint32_t)ipc_entry_table_count(table);
	if (count > 4096u) {
		count = 4096u; /* bounds-gate: sharingd-class spaces are small */
	}
	unsigned nseen = 0;
	int seen_ovf = 0;
	unsigned pdup_supp = 0;	/* fuxi(a97) K-PDUP rows suppressed */
	int pdup_ovf = 0;		/* seen-table full: emit-all resumed */
	uint32_t idx;
	unsigned scanned = 0, sends = 0, uniq = 0, queued = 0, hits = 0;
	for (idx = 1; idx < count; idx++) {
		ipc_entry_t entry = ipc_entry_table_get(table, idx);
		if (entry == NULL) {
			continue;
		}
		scanned++;
		const uint32_t type =
		    (uint32_t)IE_BITS_TYPE(entry->ie_bits);
		if ((type & MACH_PORT_TYPE_SEND) == 0) {
			continue;
		}
		sends++;
		ipc_port_t q = (ipc_port_t)(uintptr_t)FUXI_RAW(
		    entry->ie_port);
		if (!fuxi_kptr_ok(q) || q == wedged) {
			continue;
		}
		const uint64_t qv = (uint64_t)(uintptr_t)q;
		uint32_t zi;
		int dup = 0;
		for (zi = 0; zi < nseen; zi++) {
			if (gPeerSeen[zi] == qv) {
				dup = 1;
				break;
			}
		}
		if (dup != 0) {
			continue;
		}
		if (nseen < 128u) {
			gPeerSeen[nseen++] = qv;
			uniq++;
		} else {
			seen_ovf = 1; /* full table: scan anyway, rows
			               * stay budget-capped */
		}
		unsigned kmcq = (unsigned)q->ip_messages.imq_msgcount;
		if (kmcq == 0) {
			continue;
		}
		queued++;
		int made = -1;
#if MACH_ASSERT
		made = (int)q->ip_made_pid;
#endif
		const uint64_t ctx = (uint64_t)(uintptr_t)FUXI_RAW(
		    q->ip_context);
		/* fuxi(a84) K-PQWAIT: waiter-liveness trio on the queued peer
		 * port, all a26-proven lock-free reads: pset = receive right
		 * sits in a port set (libdispatch mach source), kls = knote
		 * list armed (kqueue receiver), rname = port name in its
		 * owning space. Forks: PQ-NOBODY pset=0&&kls=0 (nobody ever
		 * armed a receiver: launchd-side pathology) / PQ-INPSET
		 * pset=1 (chase the set's waitq next) / PQ-KNOTED kls!=0
		 * (kqueue receiver lost-wakeup family, cf. a55l lsd). */
		unsigned pq_pset = ip_in_pset(q) ? 1u : 0u;
		uint64_t pq_kls = (uint64_t)(uintptr_t)FUXI_RAW(
		    q->ip_klist.slh_first);
		unsigned pq_rname = 0;
#if MACH_ASSERT
		pq_rname = (unsigned)q->ip_receiver_name;
#endif
		char nm[40];
		nm[0] = '\0';
		if (ctx != 0 && (ctx & 7u) == 0 &&
		    fuxi_kptr_ok((const void *)(uintptr_t)ctx)) {
			const struct fuxi_ispl_mirror *lbl =
				    (const struct fuxi_ispl_mirror *)(uintptr_t)ctx;
			if ((uint64_t)lbl->ispl_launchd_context == ctx) {
					const char *sn = (const char *)(uintptr_t)
						    FUXI_RAW(lbl->ispl_service_name);
					if (fuxi_kptr_ok(sn)) {
							unsigned n = 0;
							while (n < sizeof(nm) - 1) {
									char c = sn[n];
									if (c == '\0') {
											break;
									}
									nm[n++] = (c >= ' ' &&
										    c < 127) ? c : '?';
							}
							nm[n] = '\0';
					}
			}
		}
		/* fuxi(a82) K-PEERQ2: walk up to 6 queued kmsgs per
		 * peer; a81 peeked only the head and idx35 rode kmc=2
		 * with the second packet unread. ikm_link is the FIRST
		 * member of struct ipc_kmsg (feed ipc_kmsg.h:145), so
		 * a circle-chain pointer IS the kmsg; the circle is
		 * sentinel-less (feed circle_queue.h: elt->next ==
		 * cq->head ends the list), so next==first closes it.
		 * Hit judged per position. */
		uint64_t cur = (uint64_t)(uintptr_t)FUXI_RAW(
		    q->ip_messages.imq_messages.head);
		const uint64_t firstv = cur;
		unsigned pos;
		for (pos = 0u; pos < 6u && pos < kmcq; pos++) {
			int64_t kid = 0;
			uint32_t ksz = 0, kbits = 0;
			uint64_t lport = 0;
			int hit = 0;
			int pdup = 0;	/* fuxi(a97): row already printed this boot */
			if (cur == 0u || (cur & 7u) != 0u ||
			    !fuxi_kptr_ok((const void *)(uintptr_t)cur)) {
					break;
			}
			mach_msg_header_t *kh =
				    ikm_header((ipc_kmsg_t)(uintptr_t)cur);
			if (fuxi_kptr_ok(kh)) {
					kid = (int64_t)kh->msgh_id;
					ksz = (uint32_t)kh->msgh_size;
					kbits = (uint32_t)kh->msgh_bits;
					lport = (uint64_t)(uintptr_t)FUXI_RAW(
						    kh->msgh_local_port);
			}
			hit = (lport != 0 && lport ==
				    (uint64_t)(uintptr_t)wedged) ? 1 : 0;
			/* fuxi(a97) K-PDUP: suppress rows already printed this
			 * boot. a92-a95 re-printed the same w00t leftovers
			 * (U-PEER-Q row + U-RECV-NAME pair) every snapshot;
			 * the a95 census digest showed idx=102 pos0-5 three
			 * times in ONE file. Row identity = {port, kid, ksz}.
			 * hit accounting stays in front (hits++ untouched);
			 * a DUP of a HIT row is never suppressed. Table full
			 * => emit-all resumes (pdup_ovf honest). */
			{
				unsigned ki2;
				int dupe = 0;
				const unsigned kcap =
				    (unsigned)(sizeof(gPeerKeySeen) /
				    sizeof(gPeerKeySeen[0]));
				for (ki2 = 0u; ki2 < gPeerKeyN; ki2++) {
					if (gPeerKeySeen[ki2].qv == qv &&
					    gPeerKeySeen[ki2].kid == kid &&
					    gPeerKeySeen[ki2].ksz == ksz) {
						gPeerKeySeen[ki2].cnt++;
						dupe = 1;
						break;
					}
				}
				if (dupe == 0 && gPeerKeyN < kcap) {
					gPeerKeySeen[gPeerKeyN].qv = qv;
					gPeerKeySeen[gPeerKeyN].kid = kid;
					gPeerKeySeen[gPeerKeyN].ksz = ksz;
					gPeerKeySeen[gPeerKeyN].cnt = 1;
					gPeerKeyN++;
				} else if (dupe == 0) {
					pdup_ovf = 1;
				}
				if (dupe != 0 && hit == 0) {
					pdup = 1;
					pdup_supp++;
				}
			}
			/* fuxi(a91) K-KSTR: four-char-code decode of msgh_id
			 * beside the decimal kid. R266 lesson: the a89/a90
			 * kid=1999646836 pile-up sat on ONE ride before the
			 * offline split finally read 0x77303074='w00t' (the
			 * XPC connection handshake magic) - the identity was
			 * self-evident the moment it printed. Decode only
			 * when all four bytes are printable ASCII; else the
			 * token stays empty (E-16 family insurance). */
			char kstr[5];
			{
				const uint32_t kv32 = (uint32_t)kid;
				unsigned kb;
				kstr[0] = '\0';
				for (kb = 0u; kb < 4u; kb++) {
					const char c = (char)((kv32 >>
					    (24 - 8 * kb)) & 0xffu);
					if (c < ' ' || c > '~') {
						kstr[0] = '\0';
						break;
					}
					kstr[kb] = c;
					kstr[kb + 1u] = '\0';
				}
			}
			if (hit != 0) {
					hits++;
			}
			if (pdup == 0 && gPeerRowBudget != 0u) {
					gPeerRowBudget--;
					snprintf(db, sizeof(db), "[fuxi-ulink] U-PEER-Q "
						    "%s[%d] idx=%u pos=%u bits=0x%x "
						    "port=0x%llx kmc=%u kid=%lld kstr=%s ksz=%u "
						    "kbits=0x%x lport=0x%llx hit=%d made=%d "
						    "ctx=0x%llx svc=%s pset=%u kls=0x%llx rname=%u\n",
						    pn, pid, (unsigned)idx, pos, type,
						    (unsigned long long)qv, kmcq,
						    (long long)kid, kstr, ksz,
						    kbits,
						    (unsigned long long)lport, hit, made,
						    (unsigned long long)ctx, nm, pq_pset,
				    (unsigned long long)pq_kls, pq_rname);
					fuxi_emit(db);
			/* fuxi(a93) K-RECV-NAME: name the process holding the
			 * receive right of this peer port - the silent-service
			 * candidate (a92: both w00t dead ports lost ispl naming). */
			{
				char rn[64] = "";
				int rce = 0;
				uint64_t rjb = 0, rtv = 0;
				unsigned ntk = 0;
				natural_t srt = 0, sor = 0;
				uint32_t kmcT = 0;
				uint64_t rnd[8] = { 0 };
				(void) fuxi_port_owner_name(
				    (ipc_port_t)(uintptr_t)qv, rn, sizeof(rn),
				    &rce, &rjb, &rtv, &ntk, &srt, &sor, &kmcT, rnd);
				snprintf(db, sizeof(db), "[fuxi-ulink] U-RECV-NAME "
				    "%s[%d] peer idx=%u pos=%u %s err=%d "
				    "robj=0x%llx taskv=0x%llx ntasks=%u "
				    "srt=%u sor=%u kmc=%u win=0x%llx,0x%llx,0x%llx,"
				    "0x%llx,0x%llx,0x%llx,0x%llx,0x%llx\n",
				    pn, pid,
				    (unsigned)idx, pos,
				    rn[0] != '\0' ? rn : "recvpid=?", rce,
				    (unsigned long long)rjb,
				    (unsigned long long)rtv, ntk,
				    (unsigned)srt, (unsigned)sor, kmcT,
				    (unsigned long long)rnd[0],
				    (unsigned long long)rnd[1],
				    (unsigned long long)rnd[2],
				    (unsigned long long)rnd[3],
				    (unsigned long long)rnd[4],
				    (unsigned long long)rnd[5],
				    (unsigned long long)rnd[6],
				    (unsigned long long)rnd[7]);
				fuxi_emit(db);
			}
			}
			if (pos + 1u >= kmcq) {
					break;
			}
			const volatile uint64_t *chain =
				    (const volatile uint64_t *)(uintptr_t)cur;
			const uint64_t nxt = (uint64_t)FUXI_RAW(*chain);
			if (nxt == 0u || nxt == firstv || (nxt & 7u) != 0u ||
				    !fuxi_kptr_ok((const void *)(uintptr_t)nxt)) {
						break;
				}
			cur = nxt;
		}
		/* fuxi(a85) K-KNOTWALK: when a queued peer port carries an
		 * armed knote chain (PQ-KNOTED branch of a84), walk it through
		 * ip_klist's linkage: C101 event_private.h orders kn_tqe (TAILQ,
		 * 16B) then kn_link (SLIST, 8B) then kn_selnext (SLIST, 8B) - the
		 * klist walk pointer is word index 3, a plain (unannotated)
		 * pointer. Emit a raw 12-word window per knote, decoded OFFLINE
		 * against bsd/sys/event_private.h: +40 word packs kn_status bits
		 * and kn_kq_packed (low 42, no shift/base), +48 kn_hook (manually
		 * PAC-ed), +56 watched-resource union (ptrauth-signed: xpacd-mask
		 * offline), +64 kn_id, +72 bytes carry {filter,filtid} (filtid 31
		 * = EVFILTID_MACH_PORT, 32 = MACH_PORT_SET), +80 kn_udata.
		 * In-kernel: plain volatile words only, zero ptrauth auth (a56),
		 * kptr guard per hop, 4 ports per boot. */
		if (pq_kls != 0u && gKnotBudget != 0u) {
			uint64_t kn = pq_kls;
			unsigned ki;
			gKnotBudget--;
			for (ki = 0u; ki < 4u && kn != 0u; ki++) {
				const volatile uint64_t *kwv;
				int n2;
				unsigned wv;
				if ((kn & 7u) != 0u || !fuxi_kptr_ok(
				    (const void *)(uintptr_t)kn)) {
					break;
				}
				kwv = (const volatile uint64_t *)
				    (uintptr_t)kn;
				n2 = snprintf(db, sizeof(db), "[fuxi-ulink] "
				    "U-KNOT %s[%d] idx=%u kn=%u p=0x%llx",
				    pn, pid, (unsigned)idx, ki,
				    (unsigned long long)kn);
				for (wv = 0u; wv < 12u && n2 > 0 &&
				    n2 < (int)sizeof(db) - 24; wv++) {
					n2 += snprintf(db + (size_t)n2,
					    sizeof(db) - (size_t)n2,
					    " w%u=0x%llx", wv,
					    (unsigned long long)kwv[wv]);
				}
				if (n2 > 0 && n2 < (int)sizeof(db) - 2) {
					db[n2++] = '\n';
					db[n2] = '\0';
					fuxi_emit(db);
				}
				/* fuxi(a86) K-KQDUMP: a85 decoded the sole
				 * armed-klist backlog port's knote as an
				 * EVFILT_MACHPORT kevent whose kn_kq_packed
				 * (bits[22..63] of the +32 word, 42-bit
				 * sign-extended) names a kqueue. C101
				 * eventvar.h puts struct proc *kq_p at
				 * +0xb8 of the common kqueue core (observed
				 * core size 0xc8), shared by all kqueue
				 * flavours, so the owner process is one
				 * plain word away - named ONLY by pointer-
				 * matching the snapshot side table (zero
				 * proc derefs, zero proc_pid() on the
				 * candidate: a20/a21 instrument-suicide
				 * doctrine). Double signature - this
				 * knote's tqe_prev == kq+0xc8 (queue or
				 * bucket-0 head slot) AND that slot holds
				 * this very knote - gates the owner match;
				 * a bogus decode can never pass both. The
				 * packed core word (+0xb0: kq_state|
				 * kq_level|kq_count) and words 23..28 ride
				 * along for offline decode (KQ_SLEEP 0x2 =
				 * owner parked in kevent RIGHT NOW). a87:
				 * the slot signature is proven on the window
				 * words ALREADY IN HAND BEFORE the first kq
				 * deref - a86's bad shift decoded into the
				 * unmapped top hole, the top-byte kptr guard
				 * waved it through and the scan thread died
				 * silently on the probe read. */
				if (ki == 0u) {
					uint64_t kqv = (uint64_t)(((int64_t)
					    kwv[4]) >> 22);
					uint64_t slot = (uint64_t)kwv[1];
					if (kqv != 0u && ((kqv & 7u) == 0u) &&
					    slot == kqv + 0xc8u &&
					    fuxi_kptr_ok(
					    (const void *)(uintptr_t)kqv)) {
						const volatile uint64_t *kv;
						int n3, w3, opid, sigok, sigok2, hits;
						int opidv = -1; /* fuxi(a91)
						                 * K-HYG: real
						                 * pid of the
						                 * kqueue owner */
						const char *onm;
						uint64_t cand, pcv;
						kv = (const volatile uint64_t *)
						    (uintptr_t)kqv;
						sigok = (slot == kqv + 0xc8u &&
						    (uint64_t)kv[25] == kn) ?
						    1 : 0;
						/* a88: a87's +0xb8 kq_p read landed
						 * one word RIGHT of this tree's core
						 * (16B lck_spin_t head puts kq_p at
						 * +0xa0, kq_knopes head at +0xa8);
						 * dump the full core window and match
						 * EVERY word against the side table -
						 * offline anchor picks the layout,
						 * inline MATCHes name the keeper. */
						/* fuxi(a89): tree source is ground truth - 16B lck_spin_t
						 * head puts kq_state/level/count at +0x10, kq_p at
						 * +0x18, kq_knlocks at +0x20; a88's eight empty
						 * heads were kqworkq buckets 5..12 with the
						 * suppressed head at +0xf8, so the base is a
						 * genuine kqworkq and a87/a88 read kq_p and the
						 * state word from bucket slots. Read the true
						 * core words (kv[2..8]), name kq_p=kv[3] by
						 * side-table pointer match, and cross-check the
						 * knote's own QoS-bucket head word 5+2*qidx
						 * (inside the range a88 already read: qidx<13
						 * caps it at word 29). knote word4 unpacks
						 * kn_status:12|qos:10|kq:42 - dump status and
						 * the qos bits for the KN_DROPPING lead. */
						unsigned qidx = (unsigned)((kwv[4]
						    >> 12) & 0xfu);
						uint64_t bq = 0;
						if (qidx < 13u) {
							bq = (uint64_t)kv[5 + 2 * qidx];
						}
						sigok2 = (bq == kn) ? 1 : 0;
						hits = 0;
						for (w3 = 2; w3 < 9; w3++) {
							pcv = (uint64_t)kv[w3];
							if (pcv == 0u) {
								continue;
							}
							for (opid = 0; opid < (int)
							    gFuxiTaskListCount; opid++) {
								if (gFuxiTaskList[opid].proc
								    == pcv) {
									hits++;
									break;
								}
							}
						}
						cand = (uint64_t)kv[3];
						opid = -1;
						onm = "?";
						if (cand != 0u) {
							for (opid = 0; opid < (int)
							    gFuxiTaskListCount; opid++) {
								if (gFuxiTaskList[opid].proc
								    == cand) {
									onm = gFuxiTaskList[
									    opid].name;
									opidv = gFuxiTaskList[
									    opid].pid;
									break;
								}
							}
							if (onm[0] == '?') {
								opid = -1;
								opidv = -1;
							}
						}
						n3 = snprintf(db, sizeof(db),
						    "[fuxi-ulink] U-KQ %s[%d] "
						    "idx=%u kq=0x%llx sig=%d "
						    "kkn=0x%llx qidx=%u bq=0x%llx "
						    "sig2=%d hits=%d kqp=0x%llx "
						    "owner=%s[pid=%d oi=%d] st=0x%x lvl=%u "
						    "cnt=%u knl=0x%llx knst=0x%x "
						    "qovr=%u fd=%u",
						    pn, pid, (unsigned)idx,
						    (unsigned long long)kqv, sigok,
						    (unsigned long long)kn, qidx,
						    (unsigned long long)bq, sigok2,
						    hits,
						    (unsigned long long)cand,
						    onm, opidv, opid,
						    (unsigned)(kv[2] & 0xffffu),
						    (unsigned)((kv[2] >> 16) &
						    0xffffu),
						    (unsigned)(kv[2] >> 32),
						    (unsigned long long)kv[4],
						    (unsigned)(kwv[4] & 0xfffu),
						    (unsigned)((kwv[4] >> 16) & 7u),
						    (unsigned)((kwv[4] >> 19) & 1u));
						for (w3 = 2; w3 < 9 && n3 > 0 &&
						    n3 < (int)sizeof(db) - 80; w3++) {
							pcv = (uint64_t)kv[w3];
							n3 += snprintf(db + (size_t)n3,
							    sizeof(db) - (size_t)n3,
							    " c%d=0x%llx", w3,
							    (unsigned long long)pcv);
							if (pcv != 0u) {
								for (opid = 0; opid < (int)
								    gFuxiTaskListCount;
								    opid++) {
									if (gFuxiTaskList[opid].proc
									    == pcv) {
										n3 += snprintf(
										    db + (size_t)n3,
										    sizeof(db) -
										    (size_t)n3,
										    "M(%s/%d)",
										    gFuxiTaskList[
										    opid].name,
										    gFuxiTaskList[
										    opid].pid);
										break;
									}
								}
							}
						}
						if (n3 > 0 &&
						    n3 < (int)sizeof(db) - 2) {
							db[n3++] = '\n';
							db[n3] = '\0';
							fuxi_emit(db);
						}
					}
				}
				kn = (uint64_t)kwv[3];
			}
		}
	}
	snprintf(db, sizeof(db), "[fuxi-ulink] U-PEER-SUM %s[%d] "
	    "count=%u scanned=%u sends=%u uniq=%u queued=%u hits=%u "
	    "ovf=%d supp=%u pdupovf=%d wedged=0x%llx\n", pn, pid, count, scanned, sends,
	    uniq, queued, hits, seen_ovf, pdup_supp, pdup_ovf,
	    (unsigned long long)(uint64_t)(uintptr_t)wedged);
	fuxi_emit(db);
	if (hits == 0) {
		fuxi_ulink_rphold(wedged, pn, pid, otask);
	}
}

/* fuxi(a82) K-RPHOLD: cross-task reply-right hunt. a81 K-PEERQ rode the
 * zero-hit branch: the request sharingd sent (msgh_local_port == the
 * wedged reply port) is NOT queued in any peer reachable from sharingd's
 * own send rights - it was consumed and no reply ever came. Whoever must
 * answer holds a SEND right to that reply port: the right was minted by
 * the request's msgh_local_port copyin and now lives in exactly the task
 * that swallowed the request. Hunt: walk the snapshot task side table
 * (gFuxiTaskList, refilled every snapshot by scan_proc; a78 proven),
 * open each task's itk_space through the same lock-free accessors peerq
 * rode, and flag every SEND-family entry whose ie_port == the wedged
 * port. Identity per hit: holder pid/name from the slot table, entry
 * idx+type, plus the wedged port's own maker/ispl label (computed once).
 * Doctrine unchanged: FUXI_RAW slots, fuxi_kptr_ok per hop, no ptrauth
 * auth, scalar reads only, hard budgets (rows + total entry-scan).
 * RPHOLD-ZERO (holders=0 with budget intact) => the right never landed
 * as a table entry (in-flight kmsg or right died) => the next knife
 * walks holder threads directly. */
static void
fuxi_ulink_rphold(ipc_port_t wedged, const char *pn, int pid,
    uint64_t self_task)
{
	if (gRphBudget == 0u) {
		return;
	}
	gRphBudget--;
	char db[320];
	const uint64_t wedgedv = (uint64_t)(uintptr_t)wedged;
	int wmade = -1;
	const uint64_t wctx = (uint64_t)(uintptr_t)FUXI_RAW(
		    wedged->ip_context);
	char nm[40];
	unsigned ti;
	unsigned holders = 0, scanned_tasks = 0;
	unsigned trunc_tasks = 0;
	unsigned budget = 400000u;
	int budget_hit = 0;

	nm[0] = '\0';
#if MACH_ASSERT
	wmade = (int)wedged->ip_made_pid;
#endif
	if (wctx != 0 && (wctx & 7u) == 0 &&
		    fuxi_kptr_ok((const void *)(uintptr_t)wctx)) {
		const struct fuxi_ispl_mirror *lbl =
			    (const struct fuxi_ispl_mirror *)(uintptr_t)wctx;
		if ((uint64_t)lbl->ispl_launchd_context == wctx) {
				const char *sn = (const char *)(uintptr_t)
					    FUXI_RAW(lbl->ispl_service_name);
				if (fuxi_kptr_ok(sn)) {
						unsigned n = 0;
						while (n < sizeof(nm) - 1) {
								char c = sn[n];
									if (c == '\0') {
											break;
								}
								nm[n++] = (c >= ' ' &&
									    c < 127) ? c : '?';
						}
						nm[n] = '\0';
				}
		}
	}
	for (ti = 0; ti < gFuxiTaskListCount; ti++) {
		const uint64_t tv = gFuxiTaskList[ti].task;
		ipc_space_t space;
		ipc_entry_table_t table;
		uint32_t count, idx;

		if (tv == 0u || tv == self_task ||
			    !fuxi_kptr_ok((const void *)(uintptr_t)tv)) {
				continue;
		}
		space = (ipc_space_t)(uintptr_t)FUXI_RAW(
			    ((task_t)(uintptr_t)tv)->itk_space);
		if (!fuxi_kptr_ok(space)) {
				continue;
		}
		table = fuxi_is_table(space);
		if (!fuxi_kptr_ok(table)) {
				continue;
		}
		scanned_tasks++;
		count = (uint32_t)ipc_entry_table_count(table);
		if (count > 4096u) {
				count = 4096u;
				trunc_tasks++;
		}
		for (idx = 1; idx < count; idx++) {
			ipc_entry_t entry = ipc_entry_table_get(table, idx);
			uint32_t type;
			ipc_port_t o;

			if (budget == 0u) {
					budget_hit = 1;
					break;
			}
			budget--;
			if (entry == NULL) {
					continue;
			}
			type = (uint32_t)IE_BITS_TYPE(entry->ie_bits);
			if ((type & MACH_PORT_TYPE_SEND) == 0) {
					continue;
			}
			o = (ipc_port_t)(uintptr_t)FUXI_RAW(entry->ie_port);
			if ((uint64_t)(uintptr_t)o != wedgedv) {
					continue;
			}
			holders++;
			if (gRphRowBudget != 0u) {
					gRphRowBudget--;
					snprintf(db, sizeof(db), "[fuxi-ulink] U-RPH "
						    "%s[%d] holder=%s[%d] idx=%u "
						    "type=0x%x wmade=%d wctx=0x%llx svc=%s\n",
						    pn, pid, gFuxiTaskList[ti].name,
						    gFuxiTaskList[ti].pid, (unsigned)idx,
						    (unsigned)type, wmade,
						    (unsigned long long)wctx, nm);
					fuxi_emit(db);
			}
		}
		if (budget_hit != 0) {
				break;
		}
	}
	snprintf(db, sizeof(db), "[fuxi-ulink] U-RPH-SUM %s[%d] "
			"holders=%u tasks=%u trunc=%u budget_left=%u "
			"exhausted=%d wmade=%d wctx=0x%llx svc=%s\n",
			pn, pid, holders, scanned_tasks, trunc_tasks, budget,
			budget_hit, wmade, (unsigned long long)wctx, nm);
	fuxi_emit(db);
}

static unsigned gThrSeen[FUXI_WATCHED];
static unsigned gThrRowBudget = 300;
/* fuxi(a100) J3: the seen==1 sighting captures a just-launched
 * process (a99 sharingd rode n=1 seen=1 while [fuxi-ui] counted
 * thr=3-4: the table was never truncated - the dump TIMING was.
 * seen==9 may never come before a capture ends. The late pass
 * guarantees one mature-state dump per watched proc at t>=300s;
 * rows ride the shared gThrRowBudget (cut line self-reports).
 * State lives OUTSIDE gSnap: late flags inside the snapshot row
 * would die at the per-beat memset (66b lesson). */
static unsigned gThrLate[FUXI_WATCHED];
static unsigned gFuxiLastSec;

static void
fuxi_thr_table(struct fuxi_watch_row *wr, unsigned wslot)
{
	const char *pn = kWatchedProcs[wslot];
	/* fuxi(a77): sharingd joins the thread-table print. Its threads were always
	 * captured (watched since a73) but never shown; the SharingServices endpoint
	 * is served by a NON-main thread and main sits trap=515 at cpu=0 forever,
	 * so [fuxi-top] (CPU-active samples) structurally cannot see the stall. */
	/* fuxi(a100) J3: the t>=300 late pass speaks for EVERY
	 * watched name, once per boot; early legs keep the a77
	 * three-name + sightings 1/9 shape (positive control).
	 */
	const int late = (gFuxiLastSec >= 300 && gThrLate[wslot] == 0);

	if (!late && strcmp(pn, "launchd") != 0 &&
	    strcmp(pn, "backboardd") != 0 &&
	    strcmp(pn, "sharingd") != 0) {
		return;
	}
	gThrSeen[wslot]++;
	if (gThrSeen[wslot] != 1 && gThrSeen[wslot] != 9 && !late) {
		return;
	}
	if (late != 0) {
		gThrLate[wslot] = 1;	/* one-shot per proc per boot */
	}
	char db[256];
	snprintf(db, sizeof(db), "[fuxi-thr] %s[%d] n=%u seen=%u "
	    "late=%d base=0x%llx\n",
	    pn, wr->pid, wr->thr_n, gThrSeen[wslot], late,
	    (unsigned long long)wr->exec_base);
	fuxi_emit(db);
	for (unsigned i = 0; i < wr->thr_n; i++) {
		if (gThrRowBudget == 0) {
			snprintf(db, sizeof(db),
			    "[fuxi-thr] %s[%d] row-budget-cut at i=%u\n",
			    pn, wr->pid, i);
			fuxi_emit(db);
			return;
		}
		gThrRowBudget--;
		const uint64_t pc = wr->thr[i].pc;
		const uint64_t base = wr->exec_base;
		const uint64_t off = (base != 0 && pc >= base &&
		    pc - base < 0x40000000ull) ? pc - base : ~0ull;
		snprintf(db, sizeof(db), "[fuxi-thr] %s[%d] i=%u tid=%llu "
		    "st=0x%x pri=%d trap=%lld pc=0x%llx off=0x%llx lr=0x%llx "
		    "fp=0x%llx w=%u wev=0x%llx\n",
		    pn, wr->pid, i,
		    (unsigned long long)wr->thr[i].tid, wr->thr[i].st,
		    wr->thr[i].pri, (long long)wr->thr[i].trap,
		    (unsigned long long)pc, (unsigned long long)off,
		    (unsigned long long)wr->thr[i].lr,
			    (unsigned long long)wr->thr[i].fp, wr->thr[i].w,
		    (unsigned long long)wr->thr[i].wev);
		fuxi_emit(db);
	}
	fuxi_ulink_main(wr, wslot);
}

static void
fuxi_print_user_stack(const char *name, int pid, uint64_t fp)
{
	/* fuxi(71): per-frame vm_map_read_user walk REMOVED. t31 scan died
	 * right after the "stk p=1 walk" pulse - frame reads into launchd's
	 * frozen vm_map (map lock held by the parked owner). Rows keep every
	 * kernel-side field; only the user stack line goes away. */
	(void)name;
	(void)pid;
	(void)fp;
}

/* fuxi(126): the quiet gates. A scan row that repeats for the same pid prints
 * the first and the second time it is seen and then at powers of two (4, 8,
 * 16, ...), the house idiom from qrtr_send_why. The tables count repeats; they
 * never hold the right to speak: an unknown pid or a full table prints. */
static int
fsc_repeat_gate(uint32_t pid, unsigned which)
{
	static struct { uint32_t key; unsigned count; } fsc_gate[2][16];
	unsigned i;
	for (i = 0; i < 16u; i++) {
		if (fsc_gate[which][i].key == pid && fsc_gate[which][i].count) {
			fsc_gate[which][i].count++;
			return (fsc_gate[which][i].count & (fsc_gate[which][i].count - 1u)) == 0;
		}
		if (!fsc_gate[which][i].count) {
			fsc_gate[which][i].key = pid;
			fsc_gate[which][i].count = 1;
			return 1;
		}
	}
	return 1; /* the table is full: print rather than hide */
}

/* fuxi(126): the per-scan process roster is a heartbeat over every live process.
 * A pid speaks the first time it is seen and on every scan while its name is
 * watched; later repeats fold into the suppressed count the [fuxi-snap] row
 * carries. A hash collision counts as a first sight: the roster never hides a
 * new process to save a line. */
static uint32_t g_fsc_pid_seen[512];
/* fuxi(158): lowest executable vm_map entry = the main-executable load base.
 * atos needs a per-PIE load address: launchd[1] prints task_shared_region_slide
 * = 0xffffffff (other procs print the real DSC slide, e.g. 0x7448000, and every
 * DSC-shaped pc in this capture resolves with it) while its parked main pc
 * (0x100cf36d4 family) sits in launchd's OWN text, not the DSC. try_lock_read
 * only: a map write-locked by a parked thread yields base=0 instead of wedging
 * the scan (t31/t32 deref-into-frozen lesson); under the read lock the splay
 * links are stable and NO user memory is read. Called after task_unlock, on a
 * vm_map_reference'd map. */
/* fuxi(158b): the map list walk on the iOS 27 lock model. struct _vm_map
 * carries an interlock (ilock, lck_rw); entry list unlinking asserts
 * assert_vm_map_ilk_owned(map, LCK_RW_TYPE_EXCLUSIVE) (vm_map_store.c
 * unlink_timestamp++ site), so a try-acquired SHARED ilock pins the list
 * links AND entry liveness. Entry CONTENTS may still shift (bounds-move
 * without unlink) - fine for a diagnostics-only base. try-lock: never
 * block the scan; lock-free reads are the house style (t31/t32/t55
 * deref-into-locked-wedges). Header macros: vm_map_first_entry(map) =
 * hdr.links.next (address-sorted doubly-linked list), terminator
 * vm_map_to_entry(map). Called after task_unlock on a referenced map. */
static uint64_t
fuxi_exec_base(vm_map_t map)
{
	uint64_t base = 0;

	if (!lck_rw_try_lock(&map->ilock, LCK_RW_TYPE_SHARED)) {
		return 0;
	}
	for (vm_map_entry_t e = vm_map_first_entry(map);
	     e != vm_map_to_entry(map); e = e->vme_next) {
		if ((e->protection & VM_PROT_EXECUTE) != 0) {
			base = (uint64_t)e->vme_start;
			break;
		}
	}
	lck_rw_unlock(&map->ilock, LCK_RW_TYPE_SHARED);
	return base;
}

static uint32_t g_fsc_roster_suppressed;

/* fuxi(a102) K-LD-NAMED: census of launchd's OWN bootstrap namespace. The
 * a101 verdict (fold92) exhausted the Mach-name layer in both directions:
 * the stuck request rides sharingd's self-minted unlabeled right
 * (U-RECV-RNAME rerr=-4) and launchd's holding port rides unlabeled too
 * (U-RPH-SUM wmade=73 svc= empty). The debt lives one layer down, at the
 * XPC-connection / launchd connection-activation plane. This knife walks
 * launchd's own ipc table and surfaces every ispl-labeled (service-
 * registered) port of the Sharing family with its dead-letter shape. The
 * walk is the proven rphold lock-free table ride (fuxi_is_table +
 * ipc_entry_table_count/get + IE_BITS_TYPE gate + FUXI_RAW + fuxi_kptr_ok
 * per hop, SEND-family entries - a bootstrap registration publishes a send
 * right into launchd's table, the same filter rphold rode); the label read
 * is the a28 ispl self-verify ladder verbatim. Bandwidth: two walks per
 * boot (first launchd sighting + one mature re-walk at t>=300, the J3
 * shape); the late pass reprints only rows whose (kmc,kid,kls,pset) moved
 * against the early snapshot - gate tables live OUTSIDE gSnap (66b lesson)
 * and NOTHING prints per beat. Leg counts self-report on the SUM row:
 * unlabeled (ctx==0, self-minted), mirrorfail (ctx readable but the ispl
 * self-verify fails), unnamed (mirror valid, service string unreadable),
 * dead (object ptr fails fuxi_kptr_ok or a non-port io_type).
 * Fork readout (row-level): MATCH=1 kmc>0 = dead letters pile ON the
 * activation port itself -> launchd's handoff is the dead end (positive
 * proof); MATCH=1 kmc=0 = port clean, the client never reached it -> the
 * client talks to sharingd's own port (retarget the instrument); labeled>0
 * with MATCH=0 = the registration shape changed (disproves a74's kr=0x0
 * registration); labeled=0 = no ispl-labeled port in launchd's table at
 * all (wrong layer assumption, re-scout). Zero ptrauth auth, zero copyin,
 * zero locks; every hop FUXI_RAW behind fuxi_kptr_ok (a25/a26 doctrine). */
static unsigned gLdNamedBudget = 2;      /* walks per boot: early + late */
static unsigned gLdNamedRowBudget = 64;  /* printed U-LAUNCHD-NAMED rows */
static unsigned gLdPass;                 /* 0=none 1=early done 2=late done */
struct fuxi_ld_prev {
	uint32_t idx;
	natural_t kmc;
	long long kid;
	uint64_t kls;
	uint32_t pset;
};
static struct fuxi_ld_prev gLdPrev[64];
static unsigned gLdPrevN;

static void
fuxi_ld_named_census(struct fuxi_watch_row *wr, unsigned wslot,
    ipc_space_t space)
{
	char db[256];
	char nm[40];
	ipc_entry_table_t table;
	uint32_t count, idx;
	unsigned scanned = 0, labeled = 0, sharing = 0, unlabeled = 0;
	unsigned mirrorfail = 0, unnamed = 0, dead = 0, trunc = 0;
	unsigned rows_this_pass = 0, late;

	if (strcmp(kWatchedProcs[wslot], "launchd") != 0 || space == NULL ||
	    gLdNamedBudget == 0u || gLdPass >= 2u) {
		return;
	}
	if (gLdPass == 1u && gFuxiLastSec < 300u) {
		return;		/* the late walk waits for the maturity window */
	}
	late = (gLdPass == 1u) ? 1u : 0u;
	gLdNamedBudget--;

	table = fuxi_is_table(space);
	if (!fuxi_kptr_ok(table)) {
		snprintf(db, sizeof(db), "[fuxi-ulink] U-LAUNCHD-NAMED-SUM "
		    "pid=%d pass=%u leg=-1 no-table scanned=0\n",
		    wr->pid, late);
		fuxi_emit(db);
		gLdPass++;
		return;
	}
	count = (uint32_t)ipc_entry_table_count(table);
	if (count > 4096u) {
		count = 4096u;
		trunc = 1;
	}
	for (idx = 1; idx < count; idx++) {
		ipc_entry_t entry = ipc_entry_table_get(table, idx);
		uint32_t type, kbits = 0, ksz = 0, pset;
		ipc_port_t o;
		uint64_t ctx, kls;
		natural_t kmc;
		long long kid = -1;
		int wmade = -1, match, pi, same = 0;
		const struct fuxi_ispl_mirror *lbl;
		const char *sn;
		ipc_kmsg_t kmsg;

		if (entry == NULL) {
			continue;
		}
		scanned++;
		type = (uint32_t)IE_BITS_TYPE(entry->ie_bits);
		if ((type & MACH_PORT_TYPE_SEND) == 0) {
			continue;
		}
		o = (ipc_port_t)(uintptr_t)FUXI_RAW(entry->ie_port);
		if (!fuxi_kptr_ok(o) ||
		    !io_is_any_port_type(o->ip_object.io_type) ||
		    io_is_kobject_type(o->ip_object.io_type)) {
			dead++;
			continue;
		}
		ctx = (uint64_t)(uintptr_t)FUXI_RAW(o->ip_context);
		nm[0] = '\0';
		if (ctx == 0 || (ctx & 7u) != 0 ||
		    !fuxi_kptr_ok((const void *)(uintptr_t)ctx)) {
			unlabeled++;
		} else {
			lbl = (const struct fuxi_ispl_mirror *)
			    (uintptr_t)ctx;
			if ((uint64_t)lbl->ispl_launchd_context != ctx) {
				mirrorfail++;
			} else {
				sn = (const char *)(uintptr_t)FUXI_RAW(
				    lbl->ispl_service_name);
				if (fuxi_kptr_ok(sn)) {
					unsigned n;
					for (n = 0; n < sizeof(nm) - 1; n++) {
						char c = sn[n];
						if (c == '\0') {
							break;
						}
						nm[n] = (c >= ' ' &&
						    c < 127) ? c : '?';
					}
					nm[n] = '\0';
				}
				if (nm[0] == '\0') {
					unnamed++;
				} else {
					labeled++;
				}
			}
		}
		/* The Sharing family is the only row class this knife
		 * prints; every other labeled port feeds the SUM counts
		 * (their counts still fork the layer question, and the
		 * unlabeled/mirrorfail/unnamed legs split WHY a table
		 * port has no name). Case-insensitive house substring
		 * (strcasestr is not this file's vocabulary - two
		 * passes instead). */
		match = (nm[0] != '\0' && (strnstr(nm, "Sharing", sizeof(nm)) != NULL ||
		    strnstr(nm, "sharing", sizeof(nm)) != NULL)) ? 1 : 0;
		if (match == 0) {
			continue;
		}
		sharing++;
		kmc = (natural_t)o->ip_messages.imq_msgcount;
		kls = (uint64_t)(uintptr_t)FUXI_RAW(o->ip_klist.slh_first);
		pset = ip_in_pset(o) ? 1u : 0u;
#if MACH_ASSERT
		wmade = (int)o->ip_made_pid;
#endif
		kmsg = (ipc_kmsg_t)FUXI_RAW(
		    o->ip_messages.imq_messages.head);
		if (fuxi_kptr_ok(kmsg)) {
			mach_msg_header_t *kh = ikm_header(kmsg);
			if (fuxi_kptr_ok(kh)) {
				kid = (long long)kh->msgh_id;
				ksz = (uint32_t)kh->msgh_size;
				kbits = (uint32_t)kh->msgh_bits;
			}
		}
		if (late != 0u) {	/* change gate against the snapshot */
			for (pi = 0; (unsigned)pi < gLdPrevN; pi++) {
				if (gLdPrev[pi].idx != idx) {
					continue;
				}
				same = (gLdPrev[pi].kmc == kmc &&
				    gLdPrev[pi].kid == kid &&
				    gLdPrev[pi].kls == kls &&
				    gLdPrev[pi].pset == pset);
				break;
			}
			if (same != 0) {
				continue;
			}
		}
		if (late == 0u && gLdPrevN <
		    sizeof(gLdPrev) / sizeof(gLdPrev[0])) {
			gLdPrev[gLdPrevN].idx = idx;
			gLdPrev[gLdPrevN].kmc = kmc;
			gLdPrev[gLdPrevN].kid = kid;
			gLdPrev[gLdPrevN].kls = kls;
			gLdPrev[gLdPrevN].pset = pset;
			gLdPrevN++;
		}
		if (gLdNamedRowBudget == 0u) {
			continue;	/* counted, not printed */
		}
		gLdNamedRowBudget--;
		rows_this_pass++;
		snprintf(db, sizeof(db), "[fuxi-ulink] U-LAUNCHD-NAMED "
		    "pass=%u idx=%u svc=%s kmc=%u kid=%lld kbits=0x%x "
		    "ksz=%u kls=0x%llx pset=%u made=%d ctx=0x%llx MATCH=1\n",
		    late, (unsigned)idx, nm, (unsigned)kmc, kid, kbits, ksz,
		    (unsigned long long)kls, pset, wmade,
		    (unsigned long long)ctx);
		fuxi_emit(db);
	}
	snprintf(db, sizeof(db), "[fuxi-ulink] U-LAUNCHD-NAMED-SUM "
	    "pid=%d pass=%u scanned=%u labeled=%u sharing=%u unlabeled=%u "
	    "mirrorfail=%u unnamed=%u dead=%u rows=%u trunc=%u "
	    "budget_left=%u\n",
	    wr->pid, late, scanned, labeled, sharing, unlabeled, mirrorfail,
	    unnamed, dead, rows_this_pass, trunc, gLdNamedBudget);
	fuxi_emit(db);
	gLdPass++;
}

static int
scan_proc(proc_t p, void *arg)
{
	struct fuxi_snap_ctx *ctx = (struct fuxi_snap_ctx *)arg;
	const char *name = proc_best_name(p);
	const int pid = proc_pid(p);
	task_t task = proc_task(p);
	if (!task) {
		return PROC_RETURNED;
	}
	++ctx->procs_seen;
	{
		char nb[48];
		snprintf(nb, sizeof(nb), "[fsc] p=%d %s\n", pid, name != NULL ? name : "?");
		const uint32_t ph = (((uint32_t)pid * 2654435761u) >> 23) & 511u;
		const int fresh = g_fsc_pid_seen[ph] != (uint32_t)pid;
		if (fresh)
			g_fsc_pid_seen[ph] = (uint32_t)pid;
		if (fresh) {
			fuxi_emit(nb);
		} else {
			g_fsc_roster_suppressed++;
		}
	}

	const uint64_t fp_bytes = (pid > 0) ? get_task_phys_footprint(task) : 0ULL;
	/* fuxi(a78): refill task-identity side table (see fuxi_ulink_main). */
	if (gFuxiTaskListCount < FUXI_TASKLIST_MAX) {
		struct fuxi_task_slot *ts = &gFuxiTaskList[gFuxiTaskListCount++];
		ts->task = (uint64_t)(uintptr_t)task;
		ts->proc = (uint64_t)(uintptr_t)p;
		ts->pid = pid;
		snprintf(ts->name, sizeof(ts->name), "%s", name != NULL ? name : "?");
	}
	const int widx = watched_index(name);

	if (!task_lock_try(task)) {
		++ctx->busy_tasks;
		return PROC_RETURNED;
	}

	const unsigned total_thr = (unsigned)task->thread_count;
	const unsigned slide = task->task_shared_region_slide;
	ipc_space_t space = NULL;
	vm_map_t map = NULL;
	if (widx >= 0) {
		if (task->itk_space) {
			space = task->itk_space;
			is_reference(space);
		}
		if (task->map) {
			map = task->map;
			vm_map_reference(map);
		}
	}

	struct fuxi_watch_row *wr = (widx >= 0) ? &ctx->watched[widx] : NULL;
	if (wr != NULL && wr->present && wr->pid != pid) {
		/* fuxi(a90) K1 DUP-NAME: one event per boot per name
		 * (static latch: the wr census fields reset per
		 * snapshot so they cannot serve as the latch). */
		static uint8_t gDupFired[sizeof(kWatchedProcs) /
		    sizeof(kWatchedProcs[0])];

		if (!gDupFired[widx]) {
			gDupFired[widx] = 1;
			char dd[160];

			snprintf(dd, sizeof(dd),
				"[fuxi-ulink] U-DUPNAME %s first=%d dup=%d "
				"dup_fp=%lluMB dup_thr=%u\n",
				kWatchedProcs[widx], wr->pid, pid,
				(unsigned long long)(fp_bytes >> 20), total_thr);
			fuxi_emit(dd);
		}
		wr->dup_pid = pid;
		wr->dup_fp = fp_bytes;
		wr->dup_thr = total_thr;
	}
	if (wr && !wr->present) {
		wr->present = 1;
		wr->pid = pid;
		wr->wr_task = (uint64_t)(uintptr_t)task;
		wr->fp_bytes = fp_bytes;
		wr->threads = total_thr;
		wr->slide = slide;
		wr->exec_base = 0;
		wr->main_peer_pid = -1;
		wr->msg_peer_pid = -1;
		wr->prt_tried = 0;
		wr->prt_otype = 0;
		wr->prt_ko = 0;
		wr->prt_recv = 0;
		wr->prt_srights = 0;
		wr->prt_sorights = 0;
		wr->prt_msgcnt = 0;
		wr->prt_kmsg = 0;
		wr->prt_made = -1;
		wr->prt_kid = -1;
		wr->prt_kbits = 0;
		wr->prt_ksz = 0;
		wr->swt_ok = 0;
		wr->rdesc_ok = 0;
		wr->rdesc_name = 0;
		wr->rdesc_stype = 0;
		wr->rdesc_send = 0;
		wr->rdesc_dest = 0;
		wr->rdesc_rpid = -1;
		wr->rdesc_rmsgcnt = 0;
		wr->rdesc_rhead = 0;
		wr->rdesc_streak = 0;
		wr->rdesc_kmc = 0;
		wr->rdesc_kid = -1;
		wr->rdesc_kbits = 0;
		wr->rdesc_ksz = 0;
		wr->rdesc_kmade = -1;
		wr->rdesc_krn = 0;
		wr->rdesc_krtask = 0;
		wr->rdesc_pset = 0;
		wr->rdesc_kls = 0;
		wr->rdesc_pprio = 0;
		wr->rdesc_rport = 0;
		wr->rdesc_lport = 0;
		wr->rdesc_bd0 = 0;
		wr->rdesc_bd1 = 0;
		wr->rdesc_svc = 0;
		wr->rdesc_sname[0] = '\0';
		wr->rdesc_lname = 0;
		wr->rdesc_dom = 0;
		wr->rdesc_snp = 0;
		{
			unsigned rz29;
			for (rz29 = 0; rz29 < 6; rz29++) {
				wr->rdesc_svw[rz29] = 0;
			}
			for (rz29 = 0; rz29 < 5; rz29++) {
				wr->rdesc_nwb[rz29] = 0;
			}
			for (rz29 = 0; rz29 < 5; rz29++) {
				wr->rdesc_nwb2[rz29] = 0;
			}
			for (rz29 = 0; rz29 < 5; rz29++) {
				wr->rdesc_nwb3[rz29] = 0;
			}
			for (rz29 = 0; rz29 < 5; rz29++) {
				wr->rdesc_nwb4[rz29] = 0;
			}
		}
	} else {
		wr = NULL;
	}

	if (wr) {
		wr->thr_n = 0;
	}
	unsigned visited = 0;
	thread_t thread;
	queue_iterate(&task->threads, thread, thread_t, task_threads) {
		if (visited++ >= 128) {
			break;
		}
		// fuxi: read without the thread's sched_lock. simple_lock_try on it panicked "Invalid spinlock" (lck_spin_try_lock_nopreempt,
		// locks_arm.c:343) on every boot with this snapshot enabled. The task lock held here keeps the thread on task->threads and its
		// memory alive; the fields are diagnostics only, so a torn value is acceptable.
		bool irq = ml_set_interrupts_enabled(false);
		const uint64_t tid = thread->thread_id;
		const unsigned st = (unsigned)thread->state;
		const int pri = thread->sched_pri;
		const unsigned hint = (unsigned)thread->block_hint;
		const uint64_t wait_ev = (uint64_t)thread->wait_event;
		const uint64_t cont = (uint64_t)thread->continuation;
		const uint64_t now_cpu = recount_thread_time_mach(thread);
		uint64_t pc = 0, lr = 0, fp = 0, opt = 0, r2 = 0;
		int64_t trap = 0;
		unsigned dest_port = 0, rcv_port = 0;
		uint64_t msg = 0;
		arm_saved_state_t *upcb = thread->machine.upcb;
		if (upcb && is_saved_state64(upcb)) {
			pc = FUXI_STRIP_PC((uint64_t)get_saved_state_pc(upcb));
			lr = FUXI_STRIP_PC((uint64_t)get_saved_state_lr(upcb));
			fp = (uint64_t)get_saved_state_fp(upcb);
			msg = (uint64_t)get_saved_state_reg(upcb, 0);
			trap = (int64_t)get_saved_state_reg(upcb, 16);
			opt = (uint64_t)get_saved_state_reg(upcb, 1);
			r2 = (uint64_t)get_saved_state_reg(upcb, 2);
			dest_port = (unsigned)get_saved_state_reg(upcb, 3);
			rcv_port = (unsigned)(get_saved_state_reg(upcb, 5) >> 32);
		}
		ml_set_interrupts_enabled(irq);
		// Probe: the GPU addon plugin names a parked thread "fx ..." with its status bar hook state (build-fuxi-gpu-addon.py).
		if (wr) {
			void *uth = get_bsdthread_info(thread);
			if (uth) {
				char tname[64] = "";
				bsd_getthreadname(uth, tname);
				if (tname[0] == 'f' && tname[1] == 'x' && tname[2] == ' ') {
					strlcpy(wr->fx, tname, sizeof(wr->fx));
				}
			}
		}

		const uint64_t delta = prev_thr_delta(tid, now_cpu, ctx->gen);
		if (delta && !(st & TH_IDLE)) {
			struct fuxi_cpu_row crow;
			memset(&crow, 0, sizeof(crow));
			strlcpy(crow.name, name ? name : "?", sizeof(crow.name));
			crow.pid = pid;
			crow.tid = tid;
			crow.delta_mach = delta;
			crow.pc = pc;
			crow.trap = trap;
			crow.state = st;
			crow.pri = pri;
			insert_top_cpu(ctx, &crow);
		}

		if (wr) {
			wr->proc_delta_mach += delta;
			if ((st & TH_RUN) && !(st & TH_IDLE)) {
				++wr->running;
			}
			if (wr->thr_n < FUXI_THR_MAX) {
				const unsigned ti = wr->thr_n++;
				wr->thr[ti].tid = tid;
				wr->thr[ti].st = st;
				wr->thr[ti].pri = pri;
				wr->thr[ti].trap = trap;
				wr->thr[ti].pc = pc;
				wr->thr[ti].lr = lr;
				wr->thr[ti].fp = fp;
				wr->thr[ti].wev = wait_ev;
				wr->thr[ti].msg = msg;
				wr->thr[ti].w = (visited > 1 && wr->main_trap == 515 &&
				    wr->main_opt != 0 && opt == wr->main_opt) ? 1u : 0u;
			}
			if (visited == 1) {
				wr->has_main = 1;
				wr->main_tid = tid;
				wr->main_delta_mach = delta;
				wr->main_state = st;
				wr->main_pri = pri;
				wr->main_hint = hint;
				wr->main_wait_ev = wait_ev;
				wr->main_cont = cont;
				wr->main_pc = pc;
				wr->main_lr = lr;
				wr->main_fp = fp;
				wr->main_msg = msg;
				wr->main_trap = trap;
				wr->main_opt = opt;
				wr->main_dest_port = dest_port;
				wr->main_rcv_port = rcv_port;
				wr->main_r2 = r2;
				if (wr->thr_n > 0) {
					wr->thr[0].w = (trap == 515) ? 1u : 0u;
				}
			} else {
				if (delta > wr->hot_delta_mach) {
					wr->has_hot = 1;
					wr->hot_tid = tid;
					wr->hot_delta_mach = delta;
					wr->hot_state = st;
					wr->hot_pri = pri;
					wr->hot_trap = trap;
					wr->hot_pc = pc;
					wr->hot_lr = lr;
					wr->hot_fp = fp;
				}
				if (wr->blk_count < 4 && (trap == 301 || (pri >= 50 && trap != -47 && trap != 368))) {  /* fuxi(158): was widx==1; a34: 368=workq_kernreturn worker parks, settled face cut at source */
					unsigned bi = wr->blk_count++;
					wr->blk_tid[bi] = tid;
					wr->blk_state[bi] = st;
					wr->blk_pri[bi] = pri;
					wr->blk_trap[bi] = trap;
					wr->blk_pc[bi] = pc;
					wr->blk_lr[bi] = lr;
					wr->blk_fp[bi] = fp;
				}
			}
		}
	}

	task_unlock(task);
	if (wr) {
		char cb[48];
		snprintf(cb, sizeof(cb), "[fsc] p=%d collected\n", wr->pid);
		if (fsc_repeat_gate((uint32_t)wr->pid, 0u))
			fuxi_emit(cb); /* fuxi(126): 1st, 2nd, 4th, 8th ... sighting */
		if (map) {
			wr->exec_base = fuxi_exec_base(map);
		}
	}

	if (wr) {
		wr->prt_tried = 0;
		wr->prt_otype = 0;
		wr->prt_ko = 0;
		wr->prt_recv = 0;
		wr->prt_srights = 0;
		wr->prt_sorights = 0;
		wr->prt_msgcnt = 0;
		wr->prt_kmsg = 0;
		wr->prt_made = -1;
		wr->prt_kid = -1;
		wr->prt_kbits = 0;
		wr->prt_ksz = 0;
		wr->swt_ok = 0;
		wr->rdesc_ok = 0;
		wr->rdesc_name = 0;
		wr->rdesc_stype = 0;
		wr->rdesc_send = 0;
		wr->rdesc_dest = 0;
		wr->rdesc_rpid = -1;
		wr->rdesc_rmsgcnt = 0;
		wr->rdesc_rhead = 0;
		wr->rdesc_streak = 0;
		wr->rdesc_kmc = 0;
		wr->rdesc_kid = -1;
		wr->rdesc_kbits = 0;
		wr->rdesc_ksz = 0;
		wr->rdesc_kmade = -1;
		wr->rdesc_krn = 0;
		wr->rdesc_krtask = 0;
		wr->rdesc_pset = 0;
		wr->rdesc_kls = 0;
		wr->rdesc_pprio = 0;
		wr->rdesc_rport = 0;
		wr->rdesc_lport = 0;
		wr->rdesc_bd0 = 0;
		wr->rdesc_bd1 = 0;
		wr->rdesc_svc = 0;
		wr->rdesc_sname[0] = '\0';
		wr->rdesc_lname = 0;
		wr->rdesc_dom = 0;
		wr->rdesc_snp = 0;
		{
			unsigned rz29;
			for (rz29 = 0; rz29 < 6; rz29++) {
				wr->rdesc_svw[rz29] = 0;
			}
			for (rz29 = 0; rz29 < 5; rz29++) {
				wr->rdesc_nwb[rz29] = 0;
			}
			for (rz29 = 0; rz29 < 5; rz29++) {
				wr->rdesc_nwb2[rz29] = 0;
			}
			for (rz29 = 0; rz29 < 5; rz29++) {
				wr->rdesc_nwb3[rz29] = 0;
			}
			for (rz29 = 0; rz29 < 5; rz29++) {
				wr->rdesc_nwb4[rz29] = 0;
			}
		}
	}
	/* fuxi(71): dest-port witness REMOVED. t32 scan died inside
	 * ipc_port_translate_send() on lsd's parked name 0x2b0b - the ip_lock
	 * of the very port its owner parked on, taken while proc_iterate held
	 * the proc list lock. rdesc never fired once in 7 rounds; the prt
	 * field set rode on this translate's success path and goes with it.
	 * 55e discipline: never lock-deref a port a frozen task owns. */
	if (wr) {
		wr->msg_rc = -2;   /* header read not attempted this scan */
		wr->msg_bits = 0;
		wr->msg_size = 0;
		wr->msg_dest = 0;
		wr->msg_id = 0;
		wr->msg_src = 0;
		wr->msg_peer_pid = -1;
	}
	/* The message buffer is the record of a mach_msg wait; the registers
	 * only hint. 64-bit mach_msg_header_t: bits@0 size@4 dest@8 src@16
	 * id@24. A SEND|RCV wait (id != 0, dest != 0) is a request whose reply
	 * never arrived: dest names the callee once translated, id names the
	 * MIG routine. Same reader as the stack walk, off the task lock.
	 */
	if (wr && wr->has_main && wr->main_trap == -47 && space &&
	    wr->main_msg && wr->main_msg < 0x8000000000ull) {
		char ub[48];
		snprintf(ub, sizeof(ub), "[fsc] p=%d usrd\n", wr->pid);
		if (fsc_repeat_gate((uint32_t)wr->pid, 1u))
			fuxi_emit(ub); /* fuxi(126): 1st, 2nd, 4th, 8th ... sighting */
		struct {
			uint32_t bits;
			uint32_t size;
			uint32_t dest;
			uint32_t local;
			uint32_t voucher;
			uint32_t id;
		} h;
		vm_map_t wmap = get_task_map_reference(task);

		if (wmap != NULL) {
			wr->msg_rc = (int)vm_map_read_user(wmap,
			    (vm_map_address_t)wr->main_msg, &h, sizeof(h));
			if (wr->msg_rc == KERN_SUCCESS) {
				wr->msg_bits = h.bits;
				wr->msg_size = h.size;
				wr->msg_id = h.id;
				wr->msg_dest = h.dest;
				wr->msg_src = h.local;
				/* fuxi(71): msg-dest translate_send REMOVED (same
				 * lock-deref disease; t31 survived it only by lottery).
				 * msg_peer_pid stays -1; the rpc line itself survives.
				 * fuxi(72b): the naming reunion runs lock-free below. */
				fuxi_rdesc_parked(wr, (unsigned)widx, space,
				    (mach_port_name_t)h.dest);
			}
			else {
				wr->msg_size = 0;
			}
			vm_map_deallocate(wmap);
			fuxi_sbu_log("[fsc] usrd-ok\n");
		}
	}
	/* fuxi(a33): a semwait park (trap 515) names its port directly in x0 -
	 * the -47 header-read path above never runs for it. Same space, same
	 * locks-off doctrine, own budget and streak gate. */
	if (wr && wr->has_main && wr->main_trap == 515) {
		/* fuxi(a34): the diag speaks unconditionally first (D4
		 * probe); the a33 decode keeps its old shape behind it. */
		fuxi_swt_diag(wr, (unsigned)widx, space);
		if (space && wr->main_msg && wr->main_msg < 0x8000000000ull) {
			fuxi_swt_semwait(wr, (unsigned)widx, space,
			    (mach_port_name_t)wr->main_msg);
		}
	}
	/* fuxi(a35): thread tables for both head-blocker suspects (budgeted,
	 * name-gated inside) + the live ulock word while main parks on 515. */
	if (wr) {
		fuxi_thr_table(wr, (unsigned)widx);
		if (wr->has_main && wr->main_trap == 515) {
			if (fuxi_ulw_live(wr, (unsigned)widx, task) == 0) {
				fuxi_fp_walk_bbd(wr, (unsigned)widx, task);
			}
		}
	}
	/* fuxi(a100) J1+J2: decoupled 515 census + parked-receiver
	 * decode: every watched row, every beat (change-gated and
	 * budget-capped inside - no unconditional emission). */
	if (wr) {
		fuxi_c515_census(wr, (unsigned)widx, task, space);
		/* fuxi(a102) K-LD-NAMED: launchd bootstrap-namespace
		 * census - launchd row only, two walks + row budget
		 * capped inside, never per beat. */
		fuxi_ld_named_census(wr, (unsigned)widx, space);
	}
	if (space) {
		is_release(space);
	}

	/* The main thread's user call chain is walked when the row is printed (fuxi_print_user_stack), so nothing
	 * is collected here: the walk costs a vm_map_read_user per frame and only a blocked main thread needs it. */
	if (map) {
		vm_map_deallocate(map);
	}

	insert_top_mem(ctx, name, pid, fp_bytes, total_thr);
	return PROC_RETURNED;
}

/* fuxi(159): counters carried by the core patch native-4k-signature-hash-cache
 * (cs_native4k_prepare in ubc_cs_blob_add: whole-file IO_NOCACHE re-reads +
 * double-pass hashing for F_ADDFILESIGS_RETURN(97) DSC signature attach).
 * nm-proved symbols in the current kernel.macho. ticks are mach_absolute_time
 * deltas; the rd/(rd+h) ratio is unit-free, print raw. */
extern unsigned long cs_native4k_full_blocks;
extern unsigned long cs_native4k_page_checks;
extern unsigned long cs_native4k_ready_blobs;
extern uint64_t cs_native4k_read_ticks;
extern uint64_t cs_native4k_hash_ticks;
extern uint64_t cs_native4k_bytes;
// fuxi(164): trap-v5-min needs the DPU flip counter (defined in the
// legacy-display glue, extern "C" volatile uint32_t[14]; index 0 = flips).
extern volatile uint32_t native_legacy_direct[14];

void fuxi_stall_diag_tick(unsigned sec);

void
fuxi_stall_diag_tick(unsigned sec)
{
	/* fuxi(a71): deferred varseed retry — /private/var turns writable only when launchd
	 * mounts Data; the bsd_init pass saw EROFS. Bounded + change-gated printing. */
	extern void fuxi_varseed_retry(void);
	if (sec >= 30)
		fuxi_varseed_retry();
	if (__atomic_exchange_n(&gSnapBusy, 1, __ATOMIC_ACQUIRE)) {
		return;
	}
	gFuxiLastSec = sec;	/* fuxi(a100) J3: tick clock */
	memset(&gSnap, 0, sizeof(gSnap));
	gFuxiTaskListCount = 0;
	gSnap.gen = ++gSnapGen;
	/* fuxi(a26): per-beat "[fsc] gen=N iterate" retired (instrument-face
	 * demotion): the [fuxi-snap] header printed right after the iterate
	 * carries the same gen with real payload; the standalone row was
	 * pure bandwidth. */
	proc_iterate(PROC_ALLPROCLIST | PROC_NOWAITTRANS, scan_proc, &gSnap, NULL, NULL);

	{
		char ln[96];

		snprintf(ln, sizeof(ln), "\n[fuxi-snap t=%us] gen=%u procs=%u busy=%u suppressed=%u\n",
		    sec, gSnap.gen, gSnap.procs_seen, gSnap.busy_tasks, g_fsc_roster_suppressed);
		printf("%s", ln);
		fuxi_sbu_log(ln);
	}

	/* fuxi(159): cs scan ladder - print only when any counter moved since
	 * last print, so the capture shows the per-blob progress of the
	 * signature-attach sweep aligned with the launchd fd ladder. */
	{
		static uint64_t prev_rd, prev_h, prev_b;
		static unsigned long prev_blk, prev_pg, prev_blb;
		uint64_t rd = __atomic_load_n(&cs_native4k_read_ticks, __ATOMIC_RELAXED);
		uint64_t h = __atomic_load_n(&cs_native4k_hash_ticks, __ATOMIC_RELAXED);
		uint64_t b = __atomic_load_n(&cs_native4k_bytes, __ATOMIC_RELAXED);
		unsigned long blk = __atomic_load_n(&cs_native4k_full_blocks, __ATOMIC_RELAXED);
		unsigned long pg = __atomic_load_n(&cs_native4k_page_checks, __ATOMIC_RELAXED);
		unsigned long blb = __atomic_load_n(&cs_native4k_ready_blobs, __ATOMIC_RELAXED);

		if (rd != prev_rd || h != prev_h || b != prev_b ||
		    blk != prev_blk || pg != prev_pg || blb != prev_blb) {
			char ln[160];

			snprintf(ln, sizeof(ln),
			    "[fuxi-cs t=%us] rd=%llu h=%llu bytes=%llu blocks=%lu pages=%lu blobs=%lu\n",
			    sec, (unsigned long long)rd, (unsigned long long)h,
			    (unsigned long long)b, blk, pg, blb);
			printf("%s", ln);
			fuxi_sbu_log(ln);
			prev_rd = rd; prev_h = h; prev_b = b;
			prev_blk = blk; prev_pg = pg; prev_blb = blb;
		}
	}

	/* stall-exit=1: a boot this stuck never recovers (a healthy boot runs ~100 procs by t=35s), so after twelve
	 * stuck snapshots hand the device back to fastboot: FuxiButtonProbe writes the PMIC reboot-reason cell and
	 * PSCI-resets. The 60 s floor and ten-proc ceiling keep a slow-but-live boot out of the trigger. */
	if (sec >= 60 && gSnap.procs_seen < 10) {
		if (++g_stuck_snaps == 12) {
			char ln[96];

			snprintf(ln, sizeof(ln), "[fuxi-stall-exit] procs=%u stuck for %u snapshots at t=%us\n",
			    gSnap.procs_seen, g_stuck_snaps, sec);
			printf("%s", ln);
			fuxi_sbu_log(ln);
			fuxi_stall_exit_request("launchd stall");
		}
	} else {
		g_stuck_snaps = 0;
	}

	/* Stall-exit leg 2: SpringBoard not on post. The launchd rule above is blind
	 * to a boot whose process tree fully grew but whose UI relay died at the Apple
	 * logo (50w/50y/50wt: procs>=280, auto-leg never armed). Plain absence is not
	 * the signal either: a logo-hang SpringBoard stays spawned-but-frozen, so the
	 * trap-v2 absence criterion (archive/fuxi-trapv2-20261223) never fired on its
	 * positive control. On post means grown: footprint >= 32 MB and >= 16 threads.
	 * Measured 12-23 QUD pairs: the hung SB sits at 10 MB / 7 threads for ten
	 * minutes, the desktop SB settles at ~100 MB / 22-31 threads with dcpu bursts
	 * (six idle-but-live dcpu=0 snapshots on desktop, so cpu delta is NOT used).
	 * Floor 300 s plus twelve ~30 s snapshots hands back near t+660 s, far outside
	 * a slow-but-live boot (healthy RAM boots reach desktop around 180 s). */
	const struct fuxi_watch_row *sb = &gSnap.watched[0];
	int sb_on_post = sb->present && (sb->fp_bytes >= (32ull << 20) || native_legacy_direct[0] > 0u); /* trap-v4: fp-only (51c rationale kept). trap-v5-min: ALSO exempt draws with DPU flips > 0 - the fp-only bell censored the two candidate-healthy shapes (t138 escaped only via fp=46MB luck, t140 N-shape killed at the fixed 635 bell with flips=15 climbing). Loss-lottery draws always have flips=0, so L-side behavior is bit-identical. Owner-approved 2026-12-26. */
	if (sec >= 300 && !sb_on_post) {
		if (++g_plateau_snaps == 12) {
			char ln[160];

			snprintf(ln, sizeof(ln), "[fuxi-stall-exit] SpringBoard not on post for %u snapshots at t=%us (present=%d fp=%lluMB thr=%u procs=%u)\n",
			    g_plateau_snaps, sec, sb->present, (unsigned long long)(sb->fp_bytes >> 20),
			    sb->threads, gSnap.procs_seen);
			printf("%s", ln);
			fuxi_sbu_log(ln);
			fuxi_stall_exit_request("boot plateau");
		}
	} else {
		g_plateau_snaps = 0;
	}

	/* Top 5 active CPU threads over the last interval (skipped on baseline gen==1) */
	if (gSnap.gen > 1) {
		for (unsigned i = 0; i < FUXI_TOP_CPU; ++i) {
			const struct fuxi_cpu_row *r = &gSnap.top_cpu[i];
			if (!r->delta_mach) {
				break;
			}
			const uint64_t ms = mach_to_ms(r->delta_mach);
			if (ms < 50) {
				break;
			}
			char tb[128];
			snprintf(tb, sizeof(tb), "[fuxi-top] #%u %s[%d] tid=%llu cpu=%llums st=0x%x pri=%d trap=%lld pc=0x%llx\n",
			    i + 1, r->name, r->pid, (unsigned long long)r->tid, (unsigned long long)ms,
			    r->state, r->pri, (long long)r->trap, (unsigned long long)r->pc);
			fuxi_emit(tb);
		}
	}

	/* Top 5 memory processes */
	{
		char mb[256];
		int mat = snprintf(mb, sizeof(mb), "[fuxi-mem]");
		for (unsigned i = 0; i < FUXI_TOP_MEM; ++i) {
			const struct fuxi_mem_row *m = &gSnap.top_mem[i];
			if (!m->fp_bytes) {
				break;
			}
			mat += snprintf(mb + mat, sizeof(mb) - (size_t)mat, " %s[%d]=%lluMB(%ut)",
			    m->name, m->pid, (unsigned long long)(m->fp_bytes >> 20), m->threads);
		}
		mat += snprintf(mb + mat, sizeof(mb) - (size_t)mat, "\n");
		(void)mat;
		fuxi_emit(mb);
	}

	/* Watched UI processes: main thread + peer resolution + user stack + hot helper thread */
	for (unsigned i = 0; i < FUXI_WATCHED; ++i) {
		const struct fuxi_watch_row *w = &gSnap.watched[i];
		if (!w->present) {
			continue;
		}
		char peer_buf[20] = "-";
		if (w->main_peer_pid == 0) {
			strlcpy(peer_buf, "kernel", sizeof(peer_buf));
		} else if (w->main_peer_pid > 0) {
			proc_name(w->main_peer_pid, peer_buf, sizeof(peer_buf));
			if (!peer_buf[0]) {
				strlcpy(peer_buf, "?", sizeof(peer_buf));
			}
		}
		const uint64_t proc_ms = (gSnap.gen > 1) ? mach_to_ms(w->proc_delta_mach) : 0ULL;
		const uint64_t main_ms = (gSnap.gen > 1) ? mach_to_ms(w->main_delta_mach) : 0ULL;
		char ul[400];
		snprintf(ul, sizeof(ul), "[fuxi-ui] %s[%d] fp=%lluMB thr=%u run=%u dcpu=%llums slide=0x%x | main st=0x%x pri=%d cpu=%llums trap=%lld msg=0x%llx opt=0x%llx dp=0x%x rp=0x%x peer=%s[%d](xr=%d) hint=%u ev=0x%llx pc=0x%llx lr=0x%llx base=0x%llx t=%us\n",
		    kWatchedProcs[i], w->pid, (unsigned long long)(w->fp_bytes >> 20),
		    w->threads, w->running, (unsigned long long)proc_ms, w->slide,
		    w->main_state, w->main_pri, (unsigned long long)main_ms,
		    (long long)w->main_trap, (unsigned long long)w->main_msg,
		    (unsigned long long)w->main_opt,
		    w->main_dest_port, w->main_rcv_port,
		    peer_buf, w->main_peer_pid, w->main_xr, w->main_hint,
		    (unsigned long long)w->main_wait_ev,
		    (unsigned long long)w->main_pc, (unsigned long long)w->main_lr,
		    (unsigned long long)w->exec_base, sec);
		fuxi_emit(ul);
		if (w->dup_pid != 0) {
			char dpb[128];

			snprintf(dpb, sizeof(dpb),
				"[fuxi-ui] DUP %s[%d] fp=%lluMB thr=%u\n",
				kWatchedProcs[i], w->dup_pid,
				(unsigned long long)(w->dup_fp >> 20), w->dup_thr);
			fuxi_emit(dpb);
		}
		if (w->present && strncmp(kWatchedProcs[i], "SpringBoard", 12) == 0) {
			char ln[80];

			snprintf(ln, sizeof(ln), "[fuxi-sbu-ui] SpringBoard[%d] fp=%lluMB thr=%u run=%u\n",
			    w->pid, (unsigned long long)(w->fp_bytes >> 20), w->threads, w->running);
			fuxi_sbu_log(ln);
		}
		// Probe: the main thread's user call chain (frame records x29 -> {fp, lr}), read here without any lock held, to name what a
		// blocked main thread (Preferences waiting in mach_msg) waits for. Addresses are slid; subtract slide= to symbolize.
		if (w->fx[0]) {
			char fb[96];
			snprintf(fb, sizeof(fb), "[fuxi-ui]   %s[%d] %s\n", kWatchedProcs[i], w->pid, w->fx);
			fuxi_emit(fb);
		}
		if (w->main_fp && w->main_trap == -47) {
			fuxi_print_user_stack(kWatchedProcs[i], w->pid, w->main_fp);
			if (w->main_msg) {
				char mpeer[20] = "-";

				if (w->msg_peer_pid == 0) {
					strlcpy(mpeer, "kernel", sizeof(mpeer));
				} else if (w->msg_peer_pid > 0) {
					proc_name(w->msg_peer_pid, mpeer, sizeof(mpeer));
					if (!mpeer[0]) {
						strlcpy(mpeer, "?", sizeof(mpeer));
					}
				}
				char rb[160];
				snprintf(rb, sizeof(rb), "[fuxi-ui]   %s[%d] rpc rc=%d bits=0x%x size=%u id=0x%x "
				    "dest=0x%x peer=%s[%d] src=0x%x\n",
				    kWatchedProcs[i], w->pid, w->msg_rc, w->msg_bits,
				    w->msg_size, w->msg_id, w->msg_dest, mpeer,
				    w->msg_peer_pid, w->msg_src);
				fuxi_emit(rb);
				// fuxi(a41) retired: prt row dead-since-a11 (kbits/ksz always 0) and
				// subsumed by the rdesc dead-letter row (a24). Computation kept.
				if (w->rdesc_ok) {
										/* fuxi(a32): name the receiver task owning the dead-letter
					 * port's space. rdesc_krtask = ip_receiver (an ipc_port);
					 * cross its ip_kobject ONCE with FUXI_RAW (a25/a26
					 * doctrine: tagged slot raw-read + xpacd mask, never
					 * auth) and match watched task pointers. */
					char krname[48] = "krname=?";
					{
						uint64_t krport = w->rdesc_krtask;
						if (krport != 0 && fuxi_kptr_ok((const void *)(uintptr_t)krport)) {
							ipc_port_t rp = (ipc_port_t)(uintptr_t)krport;
							uint64_t robj = (uint64_t)(uintptr_t)FUXI_RAW(rp->ip_kobject);
							for (unsigned jj = 0; jj < FUXI_WATCHED; jj++) {
								const struct fuxi_watch_row *c = &gSnap.watched[jj];
								if (c->present && robj != 0 && c->wr_task == robj) {
									snprintf(krname, sizeof(krname), "krname=%s[%d]",
									    kWatchedProcs[jj], c->pid);
									break;
								}
							}
						}
					}
char db[1024]; /* fuxi(a41): retired windows, back to 1024 */
					snprintf(db, sizeof(db), "[fuxi-ui]   %s[%d] rdesc name=0x%x streak=%u stype=%u send=0x%llx recv=0x%llx rmc=%u rhead=0x%llx made=%d kmc=%u kid=%lld kbits=0x%x ksz=%u kmade=%d krn=0x%x krtask=0x%llx %s pset=%u kls=0x%llx pprio=%u rport=0x%llx lport=0x%llx bd0=0x%llx bd1=0x%llx svc=0x%llx lname=0x%x svcname=%s\n",
					    kWatchedProcs[i], w->pid, w->rdesc_name,
					    w->rdesc_streak, w->rdesc_stype, w->rdesc_send,
					    w->rdesc_dest, w->rdesc_rmsgcnt, w->rdesc_rhead,
					    w->rdesc_rpid, w->rdesc_kmc,
					    (long long)w->rdesc_kid, (unsigned)w->rdesc_kbits,
					    (unsigned)w->rdesc_ksz, w->rdesc_kmade,
					    w->rdesc_krn, (unsigned long long)w->rdesc_krtask, krname,
					    w->rdesc_pset, (unsigned long long)w->rdesc_kls,
					    w->rdesc_pprio,
					    (unsigned long long)w->rdesc_rport,
					    (unsigned long long)w->rdesc_lport,
					    (unsigned long long)w->rdesc_bd0,
					    (unsigned long long)w->rdesc_bd1,
					    (unsigned long long)w->rdesc_svc,
					    (unsigned)w->rdesc_lname,
					    w->rdesc_sname);
					fuxi_emit(db);
				/* fuxi(a99) K-REPLY-OWNER: a98 closed the stuck-port identity
				 * (SI_SELF: the dead letter presses on sharingd's own unlabelled
				 * private port, wmade=73 svc=). The next axis is the REPLY path:
				 * whose receive right does the parked message's msgh_local_port
				 * hold? reply==send means the sender parked on a self-addressed
				 * reply right (SI_SELF_REPLY); otherwise the owner task crosswalked
				 * below is who owes the reply. Same lock-free doctrine as the
				 * whole rdesc face: FUXI_RAW strip + fuxi_kptr_ok gate +
				 * fuxi_port_owner_name (a94 self-reports its gate code) + the
				 * ctx/ispl self-verify ladder for a service label. One row per
				 * distinct reply port per boot (the dead letter IS the tuple;
				 * renaming it every beat buys nothing), lifetime budget 4. */
				{
					static unsigned gA99Budget = 4;
					static uint64_t gA99Seen[4];
					static unsigned gA99N;
					uint64_t replyv = w->rdesc_lport;
					unsigned a99i, a99dupe = 0;
					if (gA99Budget != 0u && replyv != 0 &&
					    w->rdesc_kmc > 0) {
						for (a99i = 0; a99i < gA99N; a99i++) {
							if (gA99Seen[a99i] == replyv) {
								a99dupe = 1;
							}
						}
						if (a99dupe == 0) {
							ipc_port_t reply =
							    (ipc_port_t)(uintptr_t)replyv;
							gA99Budget--;
							if (gA99N < 4u) {
								gA99Seen[gA99N++] = replyv;
							}
							if (!fuxi_kptr_ok((const void *)
							    (uintptr_t)reply)) {
								snprintf(db, sizeof(db),
								    "[fuxi-ui]   %s[%d] "
								    "U-RMSG port=0x%llx "
								    "reply=0x%llx BAD-KPTR\n",
								    kWatchedProcs[i], w->pid,
								    (unsigned long long)
								    w->rdesc_send,
								    (unsigned long long)replyv);
								fuxi_emit(db);
							} else {
								char rname[64];
								int rerr = 0;
								uint64_t robj = 0, rtask = 0;
								unsigned ntask = 0;
								natural_t srt = 0, sor = 0;
								uint32_t kmcT = 0;
								uint64_t rnd[8];
								int rpid = -1;
								char a99svc[48];
								uint64_t rctx = 0, lctx99 = 0;
								unsigned dom99 = 0, n99;
								int selfp = (replyv ==
								    w->rdesc_send) ? 1 : 0;
								a99svc[0] = '\0';
								rname[0] = '\0';
								for (n99 = 0; n99 < 8u; n99++) {
									rnd[n99] = 0;
								}
								(void) fuxi_port_owner_name(
								    reply, rname,
								    (unsigned)sizeof(rname),
								    &rerr, &robj, &rtask,
								    &ntask, &srt, &sor,
								    &kmcT, rnd);
								for (n99 = 0; n99 <
								    gFuxiTaskListCount; n99++) {
									if (gFuxiTaskList[n99].task
									    == (uint64_t)rtask) {
										rpid = gFuxiTaskList[
										    n99].pid;
										break;
									}
								}
								rctx = (uint64_t)(uintptr_t)
								    reply->ip_context;
								if (rctx != 0 && (rctx & 7u) == 0 &&
								    fuxi_kptr_ok(
								    (const void *)
								    (uintptr_t)rctx)) {
									const struct
									    fuxi_ispl_mirror *lb99 =
									    (const struct
									    fuxi_ispl_mirror *)
									    (uintptr_t)rctx;
									lctx99 = (uint64_t)
									    lb99->
									    ispl_launchd_context;
									if (lctx99 != 0 &&
									    lctx99 == rctx) {
										dom99 = (unsigned)(
										    lb99->ispl_domain &
										    0xffu);
										const char *sn99 =
										    (const char *)
										    (uintptr_t)FUXI_RAW(
										    lb99->
										    ispl_service_name);
										if (fuxi_kptr_ok(sn99)) {
											while (n99 <
											    sizeof(a99svc) - 1) {
												char c = sn99[n99];
												if (c == '\0') {
													break;
												}
												a99svc[n99] =
												    (c >= ' ' &&
												    c < 127) ? c
												    : '?';
												n99++;
											}
											a99svc[n99] = '\0';
										}
									}
								}
								snprintf(db, sizeof(db),
								    "[fuxi-ui]   %s[%d] "
								    "U-RMSG streak=%u "
								    "send=0x%llx kid=%lld "
								    "ksz=%u kmc=%u "
								    "reply=0x%llx %s "
								    "rerr=%d robj=0x%llx "
								    "rtask=0x%llx ntasks=%u "
								    "%s rpid=%d rctx=0x%llx "
								    "dom=%u svc=%s\n",
								    kWatchedProcs[i], w->pid,
								    w->rdesc_streak,
								    (unsigned long long)
								    w->rdesc_send,
								    (long long)w->rdesc_kid,
								    (unsigned)w->rdesc_ksz,
								    (unsigned)w->rdesc_kmc,
								    (unsigned long long)replyv,
								    selfp ? "SI_SELF_REPLY" : "-",
								    rerr,
								    (unsigned long long)robj,
								    (unsigned long long)rtask,
								    ntask,
								    rname[0] != '\0' ? rname : "?",
								    rpid,
								    (unsigned long long)rctx,
								    dom99,
								    a99svc[0] != '\0' ? a99svc : "?");
								fuxi_emit(db);
							}
						}
					}
				}
				}
			}
		}
		if (w->swt_ok) {
			char sb[256];
			snprintf(sb, sizeof(sb), "[fuxi-swt]   %s[%d] name=0x%x ie=0x%x obj=0x%llx otype=%u made=%d ctx=0x%llx kobj=0x%llx rmc=%u\n",
			    kWatchedProcs[i], w->pid, w->swt_name, w->swt_ie,
			    (unsigned long long)w->swt_obj, w->swt_otype, w->swt_made,
			    (unsigned long long)w->swt_ctx,
			    (unsigned long long)w->swt_kobj, w->swt_rmc);
			fuxi_emit(sb);
		}
		if (gSnap.gen > 1 && w->has_hot) {
			const uint64_t hot_ms = mach_to_ms(w->hot_delta_mach);
			if (hot_ms >= 200) {
				char hb[160];
				snprintf(hb, sizeof(hb), "[fuxi-ui]   %s[%d] hot tid=%llu st=0x%x pri=%d cpu=%llums trap=%lld pc=0x%llx lr=0x%llx\n",
				    kWatchedProcs[i], w->pid, (unsigned long long)w->hot_tid,
				    w->hot_state, w->hot_pri, (unsigned long long)hot_ms,
				    (long long)w->hot_trap, (unsigned long long)w->hot_pc,
				    (unsigned long long)w->hot_lr);
				fuxi_emit(hb);
				if (w->hot_fp && (i == 1 || w->hot_trap == 301)) {
					fuxi_print_user_stack(kWatchedProcs[i], w->pid, w->hot_fp);
				}
			}
		}
		if (w->blk_count) {  /* fuxi(158): was the SB-parked-on-bbd special gate */
			for (unsigned bi = 0; bi < w->blk_count; ++bi) {
				char bb[160];
				snprintf(bb, sizeof(bb), "[fuxi-ui]   %s[%d] blk#%u tid=%llu st=0x%x pri=%d trap=%lld pc=0x%llx lr=0x%llx\n",
				    kWatchedProcs[i], w->pid, bi, (unsigned long long)w->blk_tid[bi],
				    w->blk_state[bi], w->blk_pri[bi], (long long)w->blk_trap[bi],
				    (unsigned long long)w->blk_pc[bi], (unsigned long long)w->blk_lr[bi]);
				fuxi_emit(bb);
				if (w->blk_fp[bi]) {
					fuxi_print_user_stack(kWatchedProcs[i], w->pid, w->blk_fp[bi]);
				}
			}
		}
	}

	__atomic_store_n(&gSnapBusy, 0, __ATOMIC_RELEASE);
}

/* ---- SBU mirror (54a): TX the probe's own lines onto the SM8550 debug GENI
 * UART (qup_uart@a9c000), the engine XBL/ABL program at 115200-8-N-1 and route
 * to the Type-C SBU lines. This deliberately avoids the 2a772ea route: no ADT
 * node, no pexpert serial-device key, no pe_serial registration -
 * archive/fuxi-knife-50z proved that pack hangs launchd's open of /dev/console.
 * The register map, the qcom_geni_serial_poll_put_char() TX sequence, the
 * CNTPCT-bounded waits and the 16-strike disarm come verbatim from the proven
 * geni-uart console driver (the 2a772ea patch), reduced to TX-only: the S
 * sequencer is reset but RX is never programmed, so no interrupt or reader can
 * ever depend on this engine. Gate: fuxi-sbu=1.
 */
#define SBU_SE_BASE            0x0a9c000u
#define SBU_MAP_SIZE           0x4000u
#define SBU_FORCE_DEFAULT      0x020u
#define SBU_OUTPUT_CTRL        0x024u
#define SBU_CGC_CTRL           0x028u
#define SBU_STATUS             0x040u
#define SBU_BYTE_GRAN          0x254u
#define SBU_DMA_MODE_EN        0x258u
#define SBU_TX_TRANS_CFG       0x25cu
#define SBU_TX_PACK_CFG0       0x260u
#define SBU_TX_PACK_CFG1       0x264u
#define SBU_TX_WORD_LEN        0x268u
#define SBU_TX_STOP_BIT        0x26cu
#define SBU_TX_TRANS_LEN       0x270u
#define SBU_M_CMD0             0x600u
#define SBU_M_CMD_CTRL         0x604u
#define SBU_M_IRQ_STATUS       0x610u
#define SBU_M_IRQ_EN           0x614u
#define SBU_M_IRQ_CLEAR        0x618u
#define SBU_S_CMD_CTRL         0x634u
#define SBU_S_IRQ_CLEAR        0x648u
#define SBU_TX_FIFO            0x700u
#define SBU_TX_WATERMARK       0x80cu
#define SBU_DMA_TX_IRQ_CLEAR   0xc44u
#define SBU_DMA_TX_IRQ_EN      0xc48u
#define SBU_DMA_RX_IRQ_CLEAR   0xd44u
#define SBU_DMA_RX_IRQ_EN      0xd48u
#define SBU_GSI_EVENT_EN       0xe18u
#define SBU_IRQ_EN             0xe1cu
#define SBU_DMA_IF_EN          0x2004u
#define SBU_M_ACTIVE           (1u << 0)
#define SBU_M_ABORT            (1u << 1)
#define SBU_M_DONE             (1u << 0)
#define SBU_M_ABORT_EV         (1u << 5)
#define SBU_M_TX_WM_EV         (1u << 30)
#define SBU_S_ACTIVE           (1u << 12)
#define SBU_S_ABORT            (1u << 1)
#define SBU_S_DONE_EV          (1u << 0)
#define SBU_S_ABORT_EV         (1u << 5)
#define SBU_START_TX           (0x1u << 27)
#define SBU_FORCE_DEF_BIT      (1u << 0)
#define SBU_DMA_MODE_BIT       (1u << 0)
#define SBU_CTS_IGNORE         (1u << 1)
#define SBU_PAR_EN             (1u << 0)
#define SBU_CGC_DEFAULT        0x7fu
#define SBU_OUTPUT_DEFAULT     0x7fu
#define SBU_PACK_CFG0_VAL      0x0004380eu
#define SBU_PACK_CFG1_VAL      0x000c3e0eu
#define SBU_WM_LEVEL           2u
#define SBU_WM_TIMEOUT_US      2000u
#define SBU_DONE_TIMEOUT_US    20000u
#define SBU_ABORT_TIMEOUT_US   2000u
#define SBU_STRIKE_LIMIT       16u

/*
 * fuxi(64): RX on the S sequencer of the same SE, ported verbatim from the
 * receive_ready/receive_data pair of fuxi-geni-serial-console.patch (the 58-era
 * console driver whose RX wire t15 proved live: PL2303 TX -> SBU -> GENI RX).
 * TX rides M, RX rides S: the two sequencers never contend.
 */
#define SBU_S_CMD0             0x630u
#define SBU_S_IRQ_STATUS       0x640u
#define SBU_RX_FIFO            0x780u
#define SBU_RX_FIFO_STATUS     0x804u
#define SBU_RX_WATERMARK       0x810u
#define SBU_RX_RFR_WMARK       0x814u
#define SBU_RX_PACK_CFG0       0x284u
#define SBU_RX_PACK_CFG1       0x288u
#define SBU_UART_RX_WORD_LEN   0x28cu
#define SBU_UART_RX_STALE_CNT  0x294u
#define SBU_START_READ         (0x1u << 27)
#define SBU_RX_WC_MASK         0x01ffffffu
#define SBU_RX_LAST            (1u << 31)
#define SBU_RX_LAST_VALID_SHFT 28u
#define SBU_BYTES_PER_WORD     4u
#define SBU_RX_WM_LEVEL        8u
#define SBU_RX_RFR_LEVEL       14u
#define SBU_RX_STALE_TICKS     160u
#define SBU_RX_BITS_PER_CHAR   8u

extern vm_offset_t ml_io_map(vm_offset_t phys_addr, vm_size_t size);

static volatile uint32_t *g_sbu;
static int g_sbu_state;    /* 0 not yet checked, 1 TX live, 2 disabled */
static unsigned g_sbu_strikes;

static uint64_t
sbu_counter(void)
{
	uint64_t v;

	__asm__ volatile("isb\n\tmrs %0, cntpct_el0" : "=r"(v));
	return v;
}

static void
sbu_delay_us(unsigned usec)
{
	uint64_t freq;
	uint64_t deadline;

	__asm__ volatile("isb\n\tmrs %0, cntfrq_el0" : "=r"(freq));
	if (freq == 0) {
		return;
	}
	deadline = sbu_counter() + (freq / 1000000u) * usec;
	while (sbu_counter() < deadline) {
		;
	}
}

/* Busy-wait on the architectural counter, never on an MMIO loop count. */
static int
sbu_poll(uint32_t off, uint32_t mask, unsigned timeout_us)
{
	uint64_t freq;
	uint64_t deadline;

	__asm__ volatile("isb\n\tmrs %0, cntfrq_el0" : "=r"(freq));
	if (freq == 0) {
		return 0;
	}
	deadline = sbu_counter() + (freq / 1000000u) * timeout_us;
	for (;;) {
		if ((g_sbu[off / 4] & mask) != 0) {
			return 1;
		}
		if (sbu_counter() >= deadline) {
			return 0;
		}
		sbu_delay_us(2);
	}
}

static void
sbu_abort_m(void)
{
	g_sbu[SBU_M_CMD_CTRL / 4] = SBU_M_ABORT;
	(void)sbu_poll(SBU_M_IRQ_STATUS, SBU_M_ABORT_EV, SBU_ABORT_TIMEOUT_US);
	g_sbu[SBU_M_IRQ_CLEAR / 4] = SBU_M_DONE | SBU_M_ABORT_EV;
}

static void
sbu_abort_s(void)
{
	g_sbu[SBU_S_CMD_CTRL / 4] = SBU_S_ABORT;
	for (int i = 0; i < 64; i++) {
		if ((g_sbu[SBU_S_CMD_CTRL / 4] & SBU_S_ABORT) == 0) {
			break;
		}
		sbu_delay_us(2);
	}
	g_sbu[SBU_S_IRQ_CLEAR / 4] = SBU_S_DONE_EV | SBU_S_ABORT_EV;
	g_sbu[SBU_FORCE_DEFAULT / 4] = SBU_FORCE_DEF_BIT;
}

static uint32_t g_rx_cached_bytes;
static unsigned g_rx_cached_cnt;

/* geni_se_setup_s_cmd(UART_START_READ, 0). Polled RX has no IRQ to re-arm it. */
static void
sbu_rx_arm(void)
{
	/* fuxi(109): Linux qcom_geni_serial_start_rx() (and the 58-era
	 * pe_serial driver t15 proved) abort any active secondary command
	 * BEFORE writing START_READ. A doomed pending command swallows the
	 * burst head: t112/t113 captured only the trailing word (0d 0a) of
	 * every shot regardless of cadence (knife-108). */
	if (g_sbu[SBU_STATUS / 4] & SBU_S_ACTIVE) {
		sbu_abort_s();
	}
	g_sbu[SBU_S_IRQ_CLEAR / 4] = g_sbu[SBU_S_IRQ_STATUS / 4];
	g_sbu[SBU_S_CMD0 / 4] = SBU_START_READ;
}

static unsigned
sbu_receive_ready(void)
{
	if (g_sbu_state != 1) {
		return 0;	/* knife-105: callers drive sbu_lazy_init_locked() now */
	}
	if (g_rx_cached_cnt > 0) {
		return 1;
	}
	if ((g_sbu[SBU_RX_FIFO_STATUS / 4] & SBU_RX_WC_MASK) != 0) {
		return 1;
	}
	if ((g_sbu[SBU_STATUS / 4] & SBU_S_ACTIVE) == 0) {
		sbu_rx_arm();
	}
	return 0;
}

/*
 * qcom_geni_serial_get_char(). Unlike the 58 patch version this does NOT clear
 * the M sequencer's IRQ status: TX putc runs on another thread and its
 * watermark/DONE events must not be swept between register reads. Only S-side
 * events belong to RX.
 */
static uint8_t
sbu_receive_data(void)
{
	if (g_rx_cached_cnt == 0) {
		uint32_t status;
		uint32_t word_cnt;

		g_sbu[SBU_S_IRQ_CLEAR / 4] = g_sbu[SBU_S_IRQ_STATUS / 4];
		status = g_sbu[SBU_RX_FIFO_STATUS / 4];
		word_cnt = status & SBU_RX_WC_MASK;
		if (word_cnt == 0) {
			return 0xff;
		}
		g_rx_cached_bytes = g_sbu[SBU_RX_FIFO / 4];
		g_rx_cached_cnt = SBU_BYTES_PER_WORD;
		if ((word_cnt == 1) && (status & SBU_RX_LAST)) {
			uint32_t valid = (status >> SBU_RX_LAST_VALID_SHFT) & 0x7u;
			/* A zero byte count means a full FIFO word, as in Linux. */
			if ((valid > 0) && (valid <= SBU_BYTES_PER_WORD)) {
				g_rx_cached_cnt = valid;
			}
		}
	}
	if (g_rx_cached_cnt == 0) {
		return 0xff;
	}
	g_rx_cached_cnt--;
	uint8_t c = (uint8_t)(g_rx_cached_bytes & 0xffu);
	g_rx_cached_bytes >>= 8;
	return c;
}

static void
sbu_init(void)
{
	uint32_t cfg;

	/* geni_se_io_init(): a clock-gated engine cannot be polled. */
	g_sbu[SBU_CGC_CTRL / 4] = g_sbu[SBU_CGC_CTRL / 4] | SBU_CGC_DEFAULT;
	g_sbu[SBU_OUTPUT_CTRL / 4] = SBU_OUTPUT_DEFAULT;
	g_sbu[SBU_FORCE_DEFAULT / 4] = SBU_FORCE_DEF_BIT;

	/* FIFO mode: no DMA mode, no vendor DMA interface, no interrupts. */
	g_sbu[SBU_DMA_MODE_EN / 4] = g_sbu[SBU_DMA_MODE_EN / 4] & ~SBU_DMA_MODE_BIT;
	g_sbu[SBU_DMA_IF_EN / 4] = g_sbu[SBU_DMA_IF_EN / 4] & ~3u;
	g_sbu[SBU_M_IRQ_EN / 4] = 0;
	g_sbu[SBU_DMA_TX_IRQ_EN / 4] = 0;
	g_sbu[SBU_DMA_RX_IRQ_EN / 4] = 0;
	g_sbu[SBU_GSI_EVENT_EN / 4] = 0;
	g_sbu[SBU_IRQ_EN / 4] = 0;
	g_sbu[SBU_M_IRQ_CLEAR / 4] = 0xffffffffu;
	g_sbu[SBU_S_IRQ_CLEAR / 4] = 0xffffffffu;
	g_sbu[SBU_DMA_TX_IRQ_CLEAR / 4] = 0xffffffffu;
	g_sbu[SBU_DMA_RX_IRQ_CLEAR / 4] = 0xffffffffu;

	/* Unconditional sequencer reset, as the Linux early console setup does. */
	if (g_sbu[SBU_STATUS / 4] & SBU_M_ACTIVE) {
		sbu_abort_m();
	}
	sbu_abort_s();

	/* 8-N-1, CTS ignored; baud and the serial divider stay as ABL left them. */
	cfg = g_sbu[SBU_TX_TRANS_CFG / 4];
	g_sbu[SBU_TX_TRANS_CFG / 4] = (cfg | SBU_CTS_IGNORE) & ~SBU_PAR_EN;
	g_sbu[SBU_TX_WORD_LEN / 4] = 8;
	g_sbu[SBU_TX_STOP_BIT / 4] = 0;
	g_sbu[SBU_TX_PACK_CFG0 / 4] = SBU_PACK_CFG0_VAL;
	g_sbu[SBU_TX_PACK_CFG1 / 4] = SBU_PACK_CFG1_VAL;
	g_sbu[SBU_BYTE_GRAN / 4] = 0;
	g_sbu[SBU_TX_WATERMARK / 4] = SBU_WM_LEVEL;

	/* fuxi(64): RX packing, watermarks and the stale timeout that closes a
	 * partial FIFO word (RX_LAST), then arm the S-sequencer streaming read. */
	g_sbu[SBU_RX_PACK_CFG0 / 4] = SBU_PACK_CFG0_VAL;
	g_sbu[SBU_RX_PACK_CFG1 / 4] = SBU_PACK_CFG0_VAL;
	g_sbu[SBU_UART_RX_WORD_LEN / 4] = SBU_RX_BITS_PER_CHAR;
	g_sbu[SBU_RX_WATERMARK / 4] = SBU_RX_WM_LEVEL;
	g_sbu[SBU_RX_RFR_WMARK / 4] = SBU_RX_RFR_LEVEL;
	g_sbu[SBU_UART_RX_STALE_CNT / 4] = SBU_RX_STALE_TICKS;
	g_rx_cached_bytes = 0;
	g_rx_cached_cnt = 0;
	/* fuxi(68) A: S engine stays unarmed (RX register surface zero). */
}

/* qcom_geni_serial_setup_tx() + qcom_geni_serial_poll_put_char(), TX subset. */
static void
sbu_putc(uint8_t c)
{
	g_sbu[SBU_TX_WATERMARK / 4] = SBU_WM_LEVEL;
	g_sbu[SBU_TX_TRANS_LEN / 4] = 1;
	g_sbu[SBU_M_CMD0 / 4] = SBU_START_TX;

	if (!sbu_poll(SBU_M_IRQ_STATUS, SBU_M_TX_WM_EV, SBU_WM_TIMEOUT_US)) {
		sbu_abort_m();
		g_sbu_strikes++;
		if (g_sbu_strikes >= SBU_STRIKE_LIMIT) {
			g_sbu_state = 2;
		}
		return;
	}

	g_sbu[SBU_TX_FIFO / 4] = c;
	g_sbu[SBU_M_IRQ_CLEAR / 4] = SBU_M_TX_WM_EV;

	if (!sbu_poll(SBU_M_IRQ_STATUS, SBU_M_DONE, SBU_DONE_TIMEOUT_US)) {
		sbu_abort_m();
		g_sbu_strikes++;
		if (g_sbu_strikes >= SBU_STRIKE_LIMIT) {
			g_sbu_state = 2;
		}
		return;
	}
	g_sbu[SBU_M_IRQ_CLEAR / 4] = SBU_M_DONE;
	g_sbu_strikes = 0;
}

/* fuxi(64): TX serialization between the scan witness and the uart-cmd echo/
 * heartbeat (the repo-proven touch-probe pattern: __atomic_exchange_n + yield).
 * Holds are one line of TX (~1.5 ms at 115200 worst case); diagnostic engine. */
static volatile uint32_t g_sbu_tx_lock;

static void
sbu_tx_lock(void)
{
	while (__atomic_exchange_n(&g_sbu_tx_lock, 1u, __ATOMIC_ACQUIRE)) {
		__asm__ volatile("yield" ::: "memory");
	}
}

static void
sbu_tx_unlock(void)
{
	__atomic_store_n(&g_sbu_tx_lock, 0u, __ATOMIC_RELEASE);
}

/* fuxi(105): shared lazy SE bring-up; callers must hold g_sbu_tx_lock. 0 -> 1
 * (live) or 0 -> 2 (arg absent / map fail), idempotent once decided. */
static void
sbu_lazy_init_locked(void)
{
	if (g_sbu_state != 0) {
		return;
	}
	unsigned en = 0;

	if (!(PE_parse_boot_argn("fuxi-sbu", &en, sizeof(en)) && en == 1)) {
		g_sbu_state = 2;
		return;
	}
	vm_offset_t va = ml_io_map((vm_offset_t)SBU_SE_BASE, SBU_MAP_SIZE);

	if (va == 0) {
		g_sbu_state = 2;
		return;
	}
	g_sbu = (volatile uint32_t *)(uintptr_t)va;
	sbu_init();
	g_sbu_state = 1;
}

void
fuxi_sbu_log(const char *line)
{
	/* fuxi(64): two threads now TX (scan witness + uart-cmd echo/heartbeat);
	 * the M-sequencer transaction sequence must not interleave. An interrupt
	 * lock is acceptable here: worst-case hold is one line (~1.5 ms at
	 * 115200) and this is a diagnostic engine. */
	sbu_tx_lock();
	/* fuxi(105): lazy init extracted into sbu_lazy_init_locked() so the RX
	 * poller can arm the SE without waiting for a first TX line (quiet
	 * desktops never produced one and FXRB starved on state 0, t108). */
	sbu_lazy_init_locked();
	if (g_sbu_state == 1) {
		for (; *line != '\0'; line++) {
			sbu_putc((uint8_t)*line);
		}
	}
	sbu_tx_unlock();
}

/*
 * fuxi(64) uart command channel, port of 58/58b onto the native RX above:
 * host 'printf FXRB > /dev/ttyUSB0' rides PL2303 TX -> SBU -> this SE's RX
 * FIFO; the magic fires on append (58b lesson: newline-independent,
 * chunk-split tolerant) and hands the device back through the stall-exit leg
 * (PMIC SDAM cell + PSCI reset, 55f real fastboot leg). Echoes lifetime-capped.
 * Called ONLY from the dedicated fuxi-uart-cmd glue thread: single consumer,
 * so the RX word cache and line buffer need no lock.
 */
static char g_uart_rx_line[64];
static unsigned g_uart_rx_len;
static unsigned g_uart_rx_echoes;
/* fuxi(106): lifetime count of bytes pulled off the SE FIFO + stats accessor
 * so the uart-cmd thread's QUD heartbeat can prove RX arrival (t108/t109
 * FXRB silence was undiagnosable: bytes-vs-wiring-vs-thread). */
static unsigned g_uart_rx_total;
static unsigned g_uart_hex_left = 40;	/* fuxi(107): cap the hex witness */

unsigned
fuxi_uart_cmd_stats(unsigned *rx_total, unsigned *arm)
{
	*rx_total = g_uart_rx_total;
	/* fuxi(107): S-engine ACTIVE bit so the QUD heartbeat can see arm
	 * expiry between the 200 ms polls (t111 corruption/drop split). */
	*arm = (g_sbu_state == 1 && (g_sbu[SBU_STATUS / 4] & SBU_S_ACTIVE)) ? 1u : 0u;
	return (unsigned)g_sbu_state;
}

void
fuxi_uart_cmd_poll(void)
{
	char chunk[24];
	int n = 0;
	/* fuxi(68) A: RX was cut here on the t26/t28/t29 freeze
	 * suspicion. fuxi(101): RE-ARMED. That suspicion lived on the
	 * key0-stripped poisoned baseline the t30 reversal acquitted -
	 * the poller was cut for a crime it likely never committed.
	 * Owner ruling 2026-12-25: install all legs, mis-delete no more.
	 * Remote recovery coverage now: FXRB uart leg + ctl handle. */


	/* knife-105: arm the SE from the RX side too (double-checked under the
	 * shared TX lock; sbu_receive_ready itself stays lock-free). */
	if (g_sbu_state == 0) {
		sbu_tx_lock();
		sbu_lazy_init_locked();
		sbu_tx_unlock();
	}
	/* knife-108: coverage over cleverness. Whenever nothing is pending in
	 * the cache or the FIFO, (re-)write START_READ under the lock - even if
	 * S_ACTIVE claims to be set: a doomed pending command must not be
	 * trusted to survive to the next burst (t112: every 10 B shot lost its
	 * first 8 bytes; the SE only ever had the trailing word). */
	if (g_sbu_state == 1 && g_rx_cached_cnt == 0 &&
	    (g_sbu[SBU_RX_FIFO_STATUS / 4] & SBU_RX_WC_MASK) == 0) {
		sbu_tx_lock();
		sbu_rx_arm();
		sbu_tx_unlock();
	}
	while (n < (int)sizeof(chunk) && sbu_receive_ready()) {
		chunk[n++] = (char)sbu_receive_data();
	}
	if (n > 0 && g_sbu_state == 1 && g_rx_cached_cnt == 0 &&
	    (g_sbu[SBU_RX_FIFO_STATUS / 4] & SBU_RX_WC_MASK) == 0) {
		sbu_tx_lock();		/* knife-108: same-call re-arm after drain */
		sbu_rx_arm();
		sbu_tx_unlock();
	}
	if (n > 0) {
		g_uart_rx_total += (unsigned)n;	/* fuxi(106) */
	}
	/* fuxi(107): raw hex witness of what the SE FIFO really delivered
	 * (t111: 200 B barrage -> 40 B counted, no match, no printable line). */
	if (n > 0 && g_uart_hex_left > 0) {
		char hx[24 * 3 + 16];
		int off = snprintf(hx, sizeof hx, "[uart-hex]");

		g_uart_hex_left--;
		for (int i = 0; i < n && off < (int)sizeof(hx) - 4; i++) {
			off += snprintf(hx + off, sizeof(hx) - off, " %02x", (unsigned char)chunk[i]);
		}
		hx[off++] = '\n';
		hx[off] = '\0';
		fuxi_emit(hx);
	}

	for (int i = 0; i < n; i++) {
		char c = chunk[i];
		if (c == '\r' || c == '\n') {
			if (g_uart_rx_len && g_uart_rx_echoes < 16) {
				char eb[96];

				g_uart_rx_echoes++;
				snprintf(eb, sizeof eb, "[uart-rx] %.*s\n", (int)g_uart_rx_len, g_uart_rx_line);
				fuxi_emit(eb);
			}
			g_uart_rx_len = 0;
			continue;
		}
		if (c >= 0x20 && c < 0x7f && g_uart_rx_len < sizeof(g_uart_rx_line)) {
			g_uart_rx_line[g_uart_rx_len++] = c;
			if (g_uart_rx_len >= 4 &&
			    memcmp(g_uart_rx_line + g_uart_rx_len - 4, "FXRB", 4) == 0) {
				fuxi_emit("[uart-rx] FXRB: handing device back to fastboot\n");
				fuxi_stall_exit_request("uart-fxrb");
				g_uart_rx_len = 0;
			}
		}
	}
}

/*
 * fuxi(67) panic capture. t26/t28 proved the recurring t~55-65s deaths are
 * kernel-wide panics whose text has no output face on this board (no ADT
 * serial node => no console sink). pexpert forwards every panic's formatted
 * message through PE_arm_debug_panic_hook (writable in DEVELOPMENT kernels).
 * Chain ours in front of it and TX the string over the SBU mirror: raw and
 * LOCK-FREE on purpose - the panicking context may already hold the tx
 * spinlock on another CPU; an interleaved line merely costs readability, a
 * spin there would cost the message. Recursion is flagged off.
 */
static void (*g_prev_panic_hook)(const char *);
static volatile int g_panic_tx_busy;

static void
sbu_tx_nolock(const char *s)
{
	if (g_sbu_state != 1) {
		return;
	}
	for (; *s != '\0'; s++) {
		sbu_putc((uint8_t)*s);
	}
}

static void
fuxi_panic_tx(const char *str)
{
	if (g_panic_tx_busy == 0) {
		g_panic_tx_busy = 1;
		sbu_tx_nolock("\n[fuxi-panic] ");
		sbu_tx_nolock(str);
		sbu_tx_nolock("\n");
		g_panic_tx_busy = 0;
	}
	if (g_prev_panic_hook != NULL) {
		g_prev_panic_hook(str);
	}
}

void
fuxi_panic_hook_install(void)
{
	static int done;

	if (done) {
		return;
	}
	done = 1;
	g_prev_panic_hook = PE_arm_debug_panic_hook;
	PE_arm_debug_panic_hook = fuxi_panic_tx;
	fuxi_emit("[fsc] panic-hook installed\n");
}
