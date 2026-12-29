//go:build ignore

// watchd_sensors.c — minimal CO-RE eBPF sensors for Linux >= 5.8 (x86_64 & arm64).
// Hooks stable syscall tracepoints and streams compact fixed-size records over a BPF ring buffer.
// High-volume syscalls (bpf, ptrace, socket) are filtered in-kernel so normal traffic creates zero ringbuf load.
//
// Build:
//   clang -O2 -g -target bpfel -Wall -Wextra -Wno-unused-variable -c watchd_sensors.c -o watchd_sensors_bpfel.o

typedef unsigned char __u8;
typedef unsigned short __u16;
typedef unsigned int __u32;
typedef unsigned long long __u64;
typedef signed long long __s64;

#define SEC(NAME) __attribute__((section(NAME), used))
#define __uint(name, val) int (*name)[val]
#define __type(name, val) typeof(val) *name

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

#define COMM_LEN 16
#define PATH_LEN 128
#define ARGV_SLOT_LEN 64
#define ARGV_MAX_SLOTS 5

// BPF helper function prototypes (stable Linux UAPI numbers)
static __u64 (*bpf_get_current_pid_tgid)(void) = (void *)14;
static __u64 (*bpf_get_current_uid_gid)(void) = (void *)15;
static long (*bpf_get_current_comm)(void *buf, __u32 size) = (void *)16;
static long (*bpf_probe_read_user)(void *dst, __u32 size, const void *unsafe_ptr) = (void *)112;
static long (*bpf_probe_read_user_str)(void *dst, __u32 size, const void *unsafe_ptr) = (void *)114;
static void *(*bpf_ringbuf_reserve)(void *ringbuf, __u64 size, __u64 flags) = (void *)131;
static void (*bpf_ringbuf_submit)(void *data, __u64 flags) = (void *)132;
static void (*bpf_ringbuf_discard)(void *data, __u64 flags) = (void *)133;

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 1 << 20); // 1 MiB ring buffer
} events SEC(".maps");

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

// Compact 36-byte event shared by EVENT_MODULE_LOAD, EVENT_BPF_LOAD, EVENT_PTRACE, EVENT_RAW_SOCKET.
struct simple_event {
	__u32 kind;
	__u32 pid;
	__u32 uid;
	__u32 arg0; // cmd / request / family
	__u32 arg1; // target_pid / socket type / flags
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

static __inline void emit_simple(__u32 kind, __u32 arg0, __u32 arg1) {
	struct simple_event *ev = bpf_ringbuf_reserve(&events, sizeof(*ev), 0);
	if (!ev) {
		return;
	}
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
		return 0;
	}
	ev->kind = EVENT_EXEC;
	ev->pid = (__u32)(bpf_get_current_pid_tgid() >> 32);
	ev->uid = (__u32)(bpf_get_current_uid_gid() & 0xFFFFFFFF);
	ev->argc = 0;
	bpf_get_current_comm(ev->comm, sizeof(ev->comm));

	if (ctx->filename) {
		bpf_probe_read_user_str(ev->filename, sizeof(ev->filename), ctx->filename);
	}

	const char *const *argv = ctx->argv;
	if (argv) {
#pragma unroll
		for (int i = 0; i < ARGV_MAX_SLOTS; i++) {
			const char *argp = 0;
			if (bpf_probe_read_user(&argp, sizeof(argp), &argv[i]) != 0 || !argp) {
				break;
			}
			bpf_probe_read_user_str(ev->argv[i], ARGV_SLOT_LEN, argp);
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
		return 0;
	}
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

char _license[] SEC("license") = "Dual MIT/GPL";
