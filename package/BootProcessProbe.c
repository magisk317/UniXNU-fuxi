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
#define FUXI_WATCHED 11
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
	char fx[64];
	int64_t main_trap;
	uint64_t main_opt;
	unsigned main_dest_port;
	unsigned main_rcv_port;
	int main_peer_pid;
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
static unsigned gRdescBudget = 24; /* rows per boot: a lasting park keeps
					* streaking; the first rounds are the whole story */

static inline int
fuxi_kptr_ok(const volatile void *p)
{
	uintptr_t v = (uintptr_t)p;

	/* Kernel data lives in the high canonical half. Refuse null, poison
	 * and any value whose top byte is not the kernel sign. */
	return (v & 0xff00000000000000ull) == 0xff00000000000000ull &&
	    v != 0xffffffffffffffffull;
}

/* fuxi(72b): name a parked send destination, lock-free. t32's blood
 * account honoured line by line: no ipc_port_translate_send, no
 * get_receiver_task, no ip_mq lock, no task lock, no vm_map chase of a
 * frozen owner. ipc_entry_lookup is the kernel's own lock-free table
 * read (generation and type gated, ipc_entry.c); everything after is a
 * bare field chase in the style XNU itself uses: ipc_port.c reads
 * port->ip_receiver->is_task plainly (the XNU_PTRAUTH_SIGNED_PTR
 * annotations compile away without kernel safety checks - proven safe
 * by this very kernel booting), and a send-right's ip_kobject union
 * member IS the destination (receiver) port. Gate: the same non-zero
 * header dest on two consecutive scans = a park, not a flight. */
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
	ipc_port_t send = entry->ie_port;
	if (!fuxi_kptr_ok(send)) {
		return;
	}

	wr->rdesc_ok = 1;
	wr->rdesc_name = name;
	wr->rdesc_streak = gParkStreak[wslot];
	wr->rdesc_send = (uint64_t)(uintptr_t)send;
	wr->rdesc_stype = send->ip_object.io_type;
	gRdescBudget--;

	ipc_port_t recv = (ipc_port_t)(uintptr_t)FUXI_STRIP_DATA(send->ip_kobject);
	if (fuxi_kptr_ok(recv)) {
		wr->rdesc_dest = (uint64_t)(uintptr_t)recv;
		wr->rdesc_rmsgcnt = (unsigned)recv->ip_messages.imq_msgcount;
		wr->rdesc_rhead =
		    (uint64_t)(uintptr_t)recv->ip_messages.imq_messages.head;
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
		if (fresh || watched_index(name) >= 0) {
			fuxi_emit(nb);
		} else {
			g_fsc_roster_suppressed++;
		}
	}

	const uint64_t fp_bytes = (pid > 0) ? get_task_phys_footprint(task) : 0ULL;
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
	if (wr && !wr->present) {
		wr->present = 1;
		wr->pid = pid;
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
		wr->rdesc_ok = 0;
		wr->rdesc_name = 0;
		wr->rdesc_stype = 0;
		wr->rdesc_send = 0;
		wr->rdesc_dest = 0;
		wr->rdesc_rpid = -1;
		wr->rdesc_rmsgcnt = 0;
		wr->rdesc_rhead = 0;
		wr->rdesc_streak = 0;
	} else {
		wr = NULL;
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
		uint64_t pc = 0, lr = 0, fp = 0, opt = 0;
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
				if (wr->blk_count < 4 && (trap == 301 || (pri >= 50 && trap != -47))) {  /* fuxi(158): was widx==1 */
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
		wr->rdesc_ok = 0;
		wr->rdesc_name = 0;
		wr->rdesc_stype = 0;
		wr->rdesc_send = 0;
		wr->rdesc_dest = 0;
		wr->rdesc_rpid = -1;
		wr->rdesc_rmsgcnt = 0;
		wr->rdesc_rhead = 0;
		wr->rdesc_streak = 0;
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
	if (__atomic_exchange_n(&gSnapBusy, 1, __ATOMIC_ACQUIRE)) {
		return;
	}
	memset(&gSnap, 0, sizeof(gSnap));
	gSnap.gen = ++gSnapGen;
	{
		char ib[48];
		snprintf(ib, sizeof(ib), "[fsc] gen=%u iterate\n", gSnap.gen);
		fuxi_emit(ib);
	}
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
				if (w->prt_tried) {
					char pb[256];
					snprintf(pb, sizeof(pb), "[fuxi-ui]   %s[%d] prt dp=0x%x otype=%u ko=0x%llx recv=0x%llx sr=%u sor=%u mc=%u km=0x%llx made=%d xr=%d kid=%lld kbits=0x%x ksz=%u\n",
					    kWatchedProcs[i], w->pid, w->main_dest_port, w->prt_otype,
					    w->prt_ko, w->prt_recv, w->prt_srights, w->prt_sorights,

					                        w->prt_msgcnt, w->prt_kmsg,
					                        w->prt_made, w->main_xr,
					                        w->prt_kid, (unsigned)w->prt_kbits, w->prt_ksz);
					fuxi_emit(pb);
				}
				if (w->rdesc_ok) {
					char db[224];
					snprintf(db, sizeof(db), "[fuxi-ui]   %s[%d] rdesc name=0x%x streak=%u stype=%u send=0x%llx recv=0x%llx rmc=%u rhead=0x%llx made=%d\n",
					    kWatchedProcs[i], w->pid, w->rdesc_name,
					    w->rdesc_streak, w->rdesc_stype, w->rdesc_send,
					    w->rdesc_dest, w->rdesc_rmsgcnt, w->rdesc_rhead,
					    w->rdesc_rpid);
					fuxi_emit(db);
				}
			}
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
