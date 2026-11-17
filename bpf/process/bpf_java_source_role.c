// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
/* Copyright Authors of Tetragon */

#include "vmlinux.h"
#include "api.h"
#include "compiler.h"
#include "bpf_tracing.h"
#include "common.h"
#include "bpf_helpers.h"
#include "java_overlay_role.h"

char _license[] __attribute__((section("license"), used)) = "Dual BSD/GPL";

/* One userspace verifier read on one Tetragon task. Userspace creates this
 * record immediately before pread64 and deletes it immediately after checking
 * completion. This proves the data layer of that pinned artifact read. The
 * class-to-artifact relationship is established separately by the supported
 * JVM loader profile, not by this read alone.
 */
struct java_source_read_key {
	__u32 tgid;
	__u32 tid;
};

struct java_source_read_value {
	__s32 fd;
	__u32 length;
	__u64 offset;
	__u64 nonce;
	__u64 outer_file;
	__u64 backing_inode;
	__u64 backing_bytes;
	__s64 result;
	__u32 backing_dev;
	__u32 role;
	__u32 backing_calls;
	__u32 vfs_calls;
	__u32 active;
	__u32 complete;
	__u32 invalid;
	__u32 reserved;
};

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 1024);
	__type(key, struct java_source_read_key);
	__type(value, struct java_source_read_value);
} java_source_reads SEC(".maps");

static inline __attribute__((always_inline))
struct java_source_read_value *source_read(void)
{
	__u64 pid_tgid = get_current_pid_tgid();
	struct java_source_read_key key = {
		.tgid = pid_tgid >> 32,
		.tid = (__u32)pid_tgid,
	};
	return map_lookup_elem(&java_source_reads, &key);
}

SEC("tracepoint/syscalls/sys_enter_pread64")
int java_source_pread_enter(struct trace_event_raw_sys_enter *ctx)
{
	struct java_source_read_value *read = source_read();
	if (!read)
		return 0;
	if (read->active || read->complete || read->invalid ||
	    read->fd != (__s32)ctx->args[0] ||
	    read->length != (__u32)ctx->args[2] ||
	    read->offset != (__u64)ctx->args[3] ||
	    !read->length || !read->nonce) {
		read->invalid = 1;
		return 0;
	}
	read->active = 1;
	return 0;
}

SEC("fentry/vfs_read")
int BPF_PROG(java_source_vfs_read, struct file *file, char *buf,
	     size_t count, loff_t *pos)
{
	(void)buf;
	struct java_source_read_value *read = source_read();
	if (!read || !read->active || read->invalid)
		return 0;
	loff_t actual = -1;
	if (probe_read_kernel(&actual, sizeof(actual), pos) ||
	    count != read->length || actual < 0 ||
	    (__u64)actual != read->offset || ++read->vfs_calls != 1) {
		read->invalid = 1;
		return 0;
	}
	read->outer_file = (__u64)file;
	return 0;
}

SEC("fexit/backing_file_read_iter")
int BPF_PROG(java_source_backing_read, struct file *data,
	     struct iov_iter *to, struct kiocb *iocb, int flags,
	     struct backing_file_ctx *context, ssize_t result)
{
	(void)to;
	(void)flags;
	(void)context;
	struct java_source_read_value *read = source_read();
	if (!read || !read->active || read->invalid)
		return 0;
	if (!read->outer_file || result <= 0 ||
	    (__u64)BPF_CORE_READ(iocb, ki_filp) != read->outer_file ||
	    (__u64)result > read->length ||
	    read->backing_bytes > read->length - (__u64)result) {
		read->invalid = 1;
		return 0;
	}
	int role = java_backing_role((struct file *)read->outer_file, data);
	__u64 inode = BPF_CORE_READ(data, f_inode, i_ino);
	__u32 dev = BPF_CORE_READ(data, f_inode, i_sb, s_dev);
	if ((role != JAVA_SOURCE_ROLE_LOWER &&
	     role != JAVA_SOURCE_ROLE_UPPER) || !inode || !dev ||
	    (read->backing_calls &&
	     (read->role != (__u32)role || read->backing_inode != inode ||
	      read->backing_dev != dev))) {
		read->invalid = 1;
		return 0;
	}
	read->role = role;
	read->backing_inode = inode;
	read->backing_dev = dev;
	read->backing_bytes += result;
	read->backing_calls++;
	return 0;
}

SEC("tracepoint/syscalls/sys_exit_pread64")
int java_source_pread_exit(struct trace_event_raw_sys_exit *ctx)
{
	struct java_source_read_value *read = source_read();
	if (!read || !read->active)
		return 0;
	read->result = ctx->ret;
	read->active = 0;
	if (read->invalid || read->vfs_calls != 1 ||
	    read->result != read->length || !read->backing_calls ||
	    read->backing_bytes != read->length ||
	    (read->role != JAVA_SOURCE_ROLE_LOWER &&
	     read->role != JAVA_SOURCE_ROLE_UPPER)) {
		read->invalid = 1;
		return 0;
	}
	read->complete = 1;
	return 0;
}
