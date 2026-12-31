//go:build ignore

// watchd_sensors.c — minimal CO-RE eBPF sensors for Linux >= 5.8 (x86_64 & arm64).
// Hooks stable syscall tracepoints, optional BPF LSM hooks (for io_uring/TOCTOU defense),
// and cgroup_skb/egress IOC IPv4 map matching, streaming compact records over a BPF ring buffer.
//
// Build:
//   /opt/homebrew/opt/llvm/bin/clang -O2 -g -target bpfel -Wall -Wextra -Wno-unused-variable -c watchd_sensors.c -o watchd_sensors_bpfel.o

typedef unsigned char __u8;
typedef unsigned short __u16;
typedef unsigned int __u32;
typedef unsigned long long __u64;
typedef signed long long __s64;

#define SEC(NAME) __attribute__((section(NAME), used))
#define __uint(name, val) int (*name)[val]
#define __type(name, val) typeof(val) *name

#define BPF_MAP_TYPE_HASH 1
#define BPF_MAP_TYPE_ARRAY 2
#define BPF_MAP_TYPE_RINGBUF 27
#define AF_INET 2
#define AF_PACKET 17

#define BPF_PROG_LOAD 5
#define PTRACE_POKETEXT 4
#define PTRACE_POKEDATA 5
#define PTRACE_ATTACH 16
#define PTRACE_SEIZE 0x4206

#define EVENT_EXEC 1
#define EVENT_CONNECT 2
#define EVENT_MODULE_LOAD 3
#define EVENT_BPF_LOAD 4
#define EVENT_PTRACE 5
#define EVENT_RAW_SOCKET 6
#define EVENT_IOC_EGRESS 7
#define EVENT_LSM_PTRACE 8
#define EVENT_LSM_FILE_OPEN 9
#define EVENT_LSM_SOCKET_CONNECT 10

#define COMM_LEN 16
#define PATH_LEN 128
#define ARGV_SLOT_LEN 64
#define ARGV_MAX_SLOTS 5

// BPF helper function prototypes (stable Linux UAPI numbers)
static void *(*bpf_map_lookup_elem)(void *map, const void *key) = (void *)1;
static __u64 (*bpf_get_current_pid_tgid)(void) = (void *)14;
static __u64 (*bpf_get_current_uid_gid)(void) = (void *)15;
static long (*bpf_get_current_comm)(void *buf, __u32 size) = (void *)16;
static long (*bpf_skb_load_bytes)(const void *skb, __u32 offset, void *to, __u32 len) = (void *)26;
static long (*bpf_probe_read_kernel)(void *dst, __u32 size, const void *unsafe_ptr) = (void *)113;
static long (*bpf_probe_read_user)(void *dst, __u32 size, const void *unsafe_ptr) = (void *)112;
static long (*bpf_probe_read_user_str)(void *dst, __u32 size, const void *unsafe_ptr) = (void *)114;
static void *(*bpf_ringbuf_reserve)(void *ringbuf, __u64 size, __u64 flags) = (void *)131;
static void (*bpf_ringbuf_submit)(void *data, __u64 flags) = (void *)132;
static void (*bpf_ringbuf_discard)(void *data, __u64 flags) = (void *)133;

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 1 << 20); // 1 MiB ring buffer
} events SEC(".maps");

// In-kernel IOC IPv4 indicator map populated by userspace for cgroup_skb/egress matching.
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 16384);
	__type(key, __u32);
	__type(value, __u8);
} ioc_ipv4 SEC(".maps");

// Ring-buffer drop counter (index 0) so userspace can observe overrun pressure.
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u64);
} ringbuf_drops SEC(".maps");

// Per-event-class drop counters indexed by EVENT_* kind (0..15) so userspace can see
// exactly which sensor class lost telemetry under ring-buffer pressure.
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 16);
	__type(key, __u32);
	__type(value, __u64);
} ringbuf_drops_by_type SEC(".maps");

struct exec_event {
	__u32 kind; // EVENT_EXEC (1)
	__u32 pid;
	__u32 uid;
	__u32 argc;
	char comm[COMM_LEN];
	char filename[PATH_LEN];
	char argv[ARGV_MAX_SLOTS][ARGV_SLOT_LEN];
};

struct connect_event {
	__u32 kind; // EVENT_CONNECT (2)
	__u32 pid;
	__u32 uid;
	__u32 dst_ip;   // network byte order IPv4
	__u16 dst_port; // host byte order
	__u16 family;
	char comm[COMM_LEN];
};

// Compact 36-byte event shared by MODULE_LOAD, BPF_LOAD, PTRACE, RAW_SOCKET, IOC_EGRESS, LSM_PTRACE.
struct simple_event {
	__u32 kind;
	__u32 pid;
	__u32 uid;
	__u32 arg0; // cmd / request / family / dst_ip
	__u32 arg1; // target_pid / socket type / flags / proto
	char comm[COMM_LEN];
};

struct sys_enter_execve_ctx {
	__u64 unused;
	__s64 syscall_nr;
	const char *filename;
	const char *const *argv;
	const char *const *envp;
};

struct sys_enter_connect_ctx {
	__u64 unused;
	__s64 syscall_nr;
	__u64 fd;
	const void *uservaddr;
	__u64 addrlen;
};

struct sys_enter_finit_module_ctx {
	__u64 unused;
	__s64 syscall_nr;
	__u64 fd;
	const char *uargs;
	__u64 flags;
};

struct sys_enter_bpf_ctx {
	__u64 unused;
	__s64 syscall_nr;
	__u64 cmd;
	const void *uattr;
	__u64 size;
};

struct sys_enter_ptrace_ctx {
	__u64 unused;
	__s64 syscall_nr;
	__u64 request;
	__u64 pid;
	__u64 addr;
	__u64 data;
};

struct sys_enter_socket_ctx {
	__u64 unused;
	__s64 syscall_nr;
	__u64 family;
	__u64 type;
	__u64 protocol;
};

struct sockaddr_in_min {
	__u16 sin_family;
	__u16 sin_port;
	__u32 sin_addr;
};

struct ipv4_hdr_min {
	__u8 ver_ihl;
	__u8 tos;
	__u16 tot_len;
	__u16 id;
	__u16 frag_off;
	__u8 ttl;
	__u8 protocol;
	__u16 check;
	__u32 saddr;
	__u32 daddr;
};

struct __sk_buff {
	__u32 len;
	__u32 pkt_type;
	__u32 mark;
	__u32 queue_mapping;
	__u32 protocol;
	__u32 vlan_present;
	__u32 vlan_tci;
	__u32 vlan_proto;
	__u32 priority;
	__u32 ingress_ifindex;
	__u32 ifindex;
	__u32 tc_index;
	__u32 cb[5];
	__u32 hash;
	__u32 tc_classid;
	__u32 data;
	__u32 data_end;
	__u32 napi_id;
	__u32 family;
};

static __inline void count_drop(__u32 kind) {
	__u32 k0 = 0;
	__u64 *cnt = bpf_map_lookup_elem(&ringbuf_drops, &k0);
	if (cnt) {
		__sync_fetch_and_add(cnt, 1);
	}
	if (kind < 16) {
		__u32 tk = kind;
		__u64 *tcnt = bpf_map_lookup_elem(&ringbuf_drops_by_type, &tk);
		if (tcnt) {
			__sync_fetch_and_add(tcnt, 1);
		}
	}
}

static __inline int is_monitored_file_open_comm(const char comm[COMM_LEN]) {
	// Scope lsm/file_open in kernel to known offensive/recon tool names so routine
	// filesystem activity (ls, nginx, mysqld, etc.) never floods the shared ring buffer.
	if (comm[0] == 'n' && comm[1] == 'm' && comm[2] == 'a' && comm[3] == 'p' && comm[4] == '\0') return 1;
	if (comm[0] == 'n' && comm[1] == 'c' && (comm[2] == '\0' || (comm[2] == 'a' && comm[3] == 't' && comm[4] == '\0'))) return 1;
	if (comm[0] == 's' && comm[1] == 'q' && comm[2] == 'l' && comm[3] == 'm' && comm[4] == 'a' && comm[5] == 'p' && comm[6] == '\0') return 1;
	if (comm[0] == 's' && comm[1] == 'o' && comm[2] == 'c' && comm[3] == 'a' && comm[4] == 't' && comm[5] == '\0') return 1;
	if (comm[0] == 'm' && comm[1] == 'a' && comm[2] == 's' && comm[3] == 's' && comm[4] == 'c' && comm[5] == 'a' && comm[6] == 'n' && comm[7] == '\0') return 1;
	if (comm[0] == 'f' && comm[1] == 'f' && comm[2] == 'u' && comm[3] == 'f' && comm[4] == '\0') return 1;
	if (comm[0] == 'h' && comm[1] == 'y' && comm[2] == 'd' && comm[3] == 'r' && comm[4] == 'a' && comm[5] == '\0') return 1;
	if (comm[0] == 'c' && comm[1] == 'h' && comm[2] == 'i' && comm[3] == 's' && comm[4] == 'e' && comm[5] == 'l' && comm[6] == '\0') return 1;
	if (comm[0] == 'r' && comm[1] == 'c' && comm[2] == 'l' && comm[3] == 'o' && comm[4] == 'n' && comm[5] == 'e' && comm[6] == '\0') return 1;
	if (comm[0] == 'n' && comm[1] == 'u' && comm[2] == 'c' && comm[3] == 'l' && comm[4] == 'e' && comm[5] == 'i' && comm[6] == '\0') return 1;
	if (comm[0] == 'g' && comm[1] == 'o' && comm[2] == 'b' && comm[3] == 'u' && comm[4] == 's' && comm[5] == 't' && comm[6] == 'e' && comm[7] == 'r' && comm[8] == '\0') return 1;
	return 0;
}

static __inline void emit_simple(__u32 kind, __u32 arg0, __u32 arg1) {
	struct simple_event *ev = bpf_ringbuf_reserve(&events, sizeof(*ev), 0);
	if (!ev) {
		count_drop(kind);
		return;
	}
	__builtin_memset(ev, 0, sizeof(*ev));
	ev->kind = kind;
	ev->pid = (__u32)(bpf_get_current_pid_tgid() >> 32);
	ev->uid = (__u32)(bpf_get_current_uid_gid() & 0xFFFFFFFF);
	ev->arg0 = arg0;
	ev->arg1 = arg1;
	bpf_get_current_comm(ev->comm, sizeof(ev->comm));
	bpf_ringbuf_submit(ev, 0);
}

SEC("tracepoint/syscalls/sys_enter_execve")
int handle_execve(struct sys_enter_execve_ctx *ctx) {
	struct exec_event *ev = bpf_ringbuf_reserve(&events, sizeof(*ev), 0);
	if (!ev) {
		count_drop(EVENT_EXEC);
		return 0;
	}
	__builtin_memset(ev, 0, sizeof(*ev));
	ev->kind = EVENT_EXEC;
	ev->pid = (__u32)(bpf_get_current_pid_tgid() >> 32);
	ev->uid = (__u32)(bpf_get_current_uid_gid() & 0xFFFFFFFF);
	ev->argc = 0;
	bpf_get_current_comm(ev->comm, sizeof(ev->comm));

	if (ctx->filename) {
		if (bpf_probe_read_user_str(ev->filename, sizeof(ev->filename), ctx->filename) <= 0) {
			ev->filename[0] = '\0';
		}
	}

	const char *const *argv = ctx->argv;
	if (argv) {
#pragma unroll
		for (int i = 0; i < ARGV_MAX_SLOTS; i++) {
			const char *argp = 0;
			if (bpf_probe_read_user(&argp, sizeof(argp), &argv[i]) != 0 || !argp) {
				break;
			}
			if (bpf_probe_read_user_str(ev->argv[i], ARGV_SLOT_LEN, argp) <= 0) {
				ev->argv[i][0] = '\0';
				break;
			}
			ev->argc = i + 1;
		}
	}

	bpf_ringbuf_submit(ev, 0);
	return 0;
}

SEC("tracepoint/syscalls/sys_enter_connect")
int handle_connect(struct sys_enter_connect_ctx *ctx) {
	if (!ctx->uservaddr || ctx->addrlen < sizeof(struct sockaddr_in_min)) {
		return 0;
	}
	struct sockaddr_in_min sa = {};
	if (bpf_probe_read_user(&sa, sizeof(sa), ctx->uservaddr) != 0) {
		return 0;
	}
	if (sa.sin_family != AF_INET) {
		return 0;
	}

	struct connect_event *ev = bpf_ringbuf_reserve(&events, sizeof(*ev), 0);
	if (!ev) {
		count_drop(EVENT_CONNECT);
		return 0;
	}
	__builtin_memset(ev, 0, sizeof(*ev));
	ev->kind = EVENT_CONNECT;
	ev->pid = (__u32)(bpf_get_current_pid_tgid() >> 32);
	ev->uid = (__u32)(bpf_get_current_uid_gid() & 0xFFFFFFFF);
	ev->dst_ip = sa.sin_addr;
	ev->dst_port = (__u16)(((sa.sin_port & 0x00ff) << 8) | ((sa.sin_port & 0xff00) >> 8));
	ev->family = sa.sin_family;
	bpf_get_current_comm(ev->comm, sizeof(ev->comm));

	bpf_ringbuf_submit(ev, 0);
	return 0;
}

SEC("tracepoint/syscalls/sys_enter_finit_module")
int handle_finit_module(struct sys_enter_finit_module_ctx *ctx) {
	emit_simple(EVENT_MODULE_LOAD, (__u32)ctx->flags, 0);
	return 0;
}

SEC("tracepoint/syscalls/sys_enter_bpf")
int handle_bpf(struct sys_enter_bpf_ctx *ctx) {
	if (ctx->cmd != BPF_PROG_LOAD) {
		return 0;
	}
	emit_simple(EVENT_BPF_LOAD, (__u32)ctx->cmd, 0);
	return 0;
}

SEC("tracepoint/syscalls/sys_enter_ptrace")
int handle_ptrace(struct sys_enter_ptrace_ctx *ctx) {
	__u64 req = ctx->request;
	if (req != PTRACE_ATTACH && req != PTRACE_SEIZE && req != PTRACE_POKETEXT && req != PTRACE_POKEDATA) {
		return 0;
	}
	emit_simple(EVENT_PTRACE, (__u32)req, (__u32)ctx->pid);
	return 0;
}

SEC("tracepoint/syscalls/sys_enter_socket")
int handle_socket(struct sys_enter_socket_ctx *ctx) {
	if (ctx->family != AF_PACKET) {
		return 0;
	}
	emit_simple(EVENT_RAW_SOCKET, (__u32)ctx->family, (__u32)ctx->type);
	return 0;
}

// cgroup_skb/egress: in-kernel IOC IPv4 map lookup (always returns 1 = allow, passive sensor).
// Note: cgroup_skb runs in softirq context where bpf_get_current_pid_tgid/comm are disallowed.
SEC("cgroup_skb/egress")
int handle_cgroup_egress(struct __sk_buff *skb) {
	if (skb->family != AF_INET) {
		return 1;
	}
	struct ipv4_hdr_min iph = {};
	if (bpf_skb_load_bytes(skb, 0, &iph, sizeof(iph)) != 0) {
		return 1;
	}
	if ((iph.ver_ihl >> 4) != 4) {
		return 1;
	}
	__u32 dst = iph.daddr;
	__u8 *hit = bpf_map_lookup_elem(&ioc_ipv4, &dst);
	if (hit) {
		struct simple_event *ev = bpf_ringbuf_reserve(&events, sizeof(*ev), 0);
		if (!ev) {
			count_drop(EVENT_IOC_EGRESS);
			return 1;
		}
		__builtin_memset(ev, 0, sizeof(*ev));
		ev->kind = EVENT_IOC_EGRESS;
		ev->pid = 0;
		ev->uid = 0;
		ev->arg0 = dst;
		ev->arg1 = (__u32)iph.protocol;
		ev->comm[0] = 'c'; ev->comm[1] = 'g'; ev->comm[2] = 'r'; ev->comm[3] = 'p'; ev->comm[4] = '\0';
		bpf_ringbuf_submit(ev, 0);
	}
	return 1;
}

// BPF LSM hooks (Linux >= 5.7 with lsm=...,bpf) for io_uring / TOCTOU-resistant observation.
// Propagate the preceding LSM hook return value unchanged so passive observation never overrides
// an earlier deny decision in the BPF LSM chain.
//
// LSM argument layouts (each argument occupies one __u64 slot in ctx, followed by int ret):
//   ptrace_access_check(struct task_struct *child, unsigned int mode, int ret) -> ctx[2]
//   file_open(struct file *file, int ret)                                      -> ctx[1]
//   socket_connect(struct socket *sock, struct sockaddr *address, int addrlen, int ret) -> ctx[3]
SEC("lsm/ptrace_access_check")
int handle_lsm_ptrace(const __u64 *ctx) {
	int ret = (int)ctx[2];
	if (ret != 0) {
		return ret;
	}
	__u32 mode = (__u32)ctx[1];
	emit_simple(EVENT_LSM_PTRACE, mode, 0);
	return ret;
}

SEC("lsm/file_open")
int handle_lsm_file_open(const __u64 *ctx) {
	int ret = (int)ctx[1];
	if (ret != 0) {
		return ret;
	}
	char comm[COMM_LEN] = {};
	if (bpf_get_current_comm(comm, sizeof(comm)) != 0) {
		return ret;
	}
	if (!is_monitored_file_open_comm(comm)) {
		return ret;
	}
	emit_simple(EVENT_LSM_FILE_OPEN, 0, 0);
	return ret;
}

SEC("lsm/socket_connect")
int handle_lsm_socket_connect(const __u64 *ctx) {
	int ret = (int)ctx[3];
	if (ret != 0) {
		return ret;
	}
	const void *addr_ptr = (const void *)ctx[1];
	int addrlen = (int)ctx[2];
	if (addr_ptr && addrlen >= (int)sizeof(struct sockaddr_in_min)) {
		struct sockaddr_in_min sa = {};
		if (bpf_probe_read_kernel(&sa, sizeof(sa), addr_ptr) == 0 && sa.sin_family == AF_INET) {
			__u32 dst_port = (__u32)(((sa.sin_port & 0x00ff) << 8) | ((sa.sin_port & 0xff00) >> 8));
			emit_simple(EVENT_LSM_SOCKET_CONNECT, sa.sin_addr, dst_port);
		}
	}
	return ret;
}

char _license[] SEC("license") = "Dual MIT/GPL";
