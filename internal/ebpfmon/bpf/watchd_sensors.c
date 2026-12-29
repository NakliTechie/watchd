//go:build ignore

// watchd_sensors.c — minimal CO-RE eBPF sensors for Linux >= 5.8 (x86_64 & arm64).
// Hooks stable syscall tracepoints (sys_enter_execve, sys_enter_connect) and streams
// compact fixed-size records over a BPF ring buffer to the Go userspace bridge.
//
// Build:
//   clang -O2 -g -target bpf -c watchd_sensors.c -o watchd_sensors_bpfel.o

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

#define EVENT_EXEC 1
#define EVENT_CONNECT 2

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

// Shared header + union-free flat structs so Go decodes with zero reflection.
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

// Stable tracepoint format: /sys/kernel/debug/tracing/events/syscalls/sys_enter_execve/format
struct sys_enter_execve_ctx {
	__u64 unused;
	__s64 syscall_nr;
	const char *filename;
	const char *const *argv;
	const char *const *envp;
};

// Stable tracepoint format: /sys/kernel/debug/tracing/events/syscalls/sys_enter_connect/format
struct sys_enter_connect_ctx {
	__u64 unused;
	__s64 syscall_nr;
	__u64 fd;
	const void *uservaddr;
	__u64 addrlen;
};

struct sockaddr_in_min {
	__u16 sin_family;
	__u16 sin_port;
	__u32 sin_addr;
};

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

char _license[] SEC("license") = "Dual MIT/GPL";
