// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
/* Copyright Authors of Tetragon */

#include "vmlinux.h"
#include "api.h"
#include "compiler.h"
#include "bpf_tracing.h"
#include "common.h"
/* Java marker uprobes share task-keyed selector heaps with the trust LSM. */
#define USE_HASH_HEAP
#include "process.h"
#include "java_class_stage.h"

/* ClassFileLoadHook runs on the defining JVM thread. These records only
 * describe the agent's callback and submitted buffers. A source read and a
 * successful JVM publication must be joined separately before higher trust
 * can be assigned. Missing, evicted, duplicated, or malformed records are
 * never positive evidence.
 */
char _license[] __attribute__((section("license"), used)) = "Dual BSD/GPL";

#define JAVA_CLASS_COMPARE_CHUNK 64

struct java_class_comparison {
	__u64 callback_addr;
	__u64 submitted_addr;
	__u32 length;
	__u32 mismatch;
};

static long java_class_compare_chunk(__u32 index, void *data)
{
	struct java_class_comparison *cmp = data;
	__u32 position = index * JAVA_CLASS_COMPARE_CHUNK;
	if (cmp->mismatch || position >= cmp->length)
		return 1;
	__u32 count = cmp->length - position;
	if (count > JAVA_CLASS_COMPARE_CHUNK)
		count = JAVA_CLASS_COMPARE_CHUNK;
	if (!count || count > JAVA_CLASS_COMPARE_CHUNK ||
	    cmp->callback_addr > ~0ULL - position - (count - 1) ||
	    cmp->submitted_addr > ~0ULL - position - (count - 1)) {
		cmp->mismatch = 1;
		return 1;
	}
	__u8 callback[JAVA_CLASS_COMPARE_CHUNK] = {};
	__u8 submitted[JAVA_CLASS_COMPARE_CHUNK] = {};
	if (probe_read_user(callback, count,
				(void *)(cmp->callback_addr + position)) ||
	    probe_read_user(submitted, count,
				(void *)(cmp->submitted_addr + position))) {
		cmp->mismatch = 1;
		return 1;
	}
#pragma clang loop unroll(full)
	for (__u32 i = 0; i < JAVA_CLASS_COMPARE_CHUNK; i++) {
		if (i < count && callback[i] != submitted[i]) {
			cmp->mismatch = 1;
			return 1;
		}
	}
	return 0;
}

SEC("uprobe/java_class_stage")
int java_class_stage(struct pt_regs *ctx)
{
	__u64 pid_tgid = get_current_pid_tgid();
	__u32 tgid = pid_tgid >> 32;
	struct execve_map_value *exec = execve_map_get_noinit(tgid);
	if (!exec || !exec->key.ktime)
		return 0;

	struct java_class_stage_key key = {
		.tgid = tgid,
		.tid = (__u32)pid_tgid,
		.exec_ktime = exec->key.ktime,
		.loader_id = PT_REGS_PARM2(ctx),
		.generation = PT_REGS_PARM3(ctx),
	};
	__u32 stage = PT_REGS_PARM1(ctx);
	/* The JVM reports a PID-namespace TID, while pid_tgid carries the host
	 * TID. Bind both at the defining callback before ClassPrepare joins them.
	 */
	__u64 kind_and_ns_tid = PT_REGS_PARM4(ctx);
	__u32 load_kind = (__u32)kind_and_ns_tid;
	__u32 ns_tid = (__u32)(kind_and_ns_tid >> 32);
	__u64 bytes = PT_REGS_PARM5(ctx);
	__u32 length = PT_REGS_PARM6(ctx);
	if (!key.generation || !ns_tid || !bytes || !length ||
	    length > JAVA_CLASS_STAGE_MAX_BYTES ||
	    (load_kind != 1 && load_kind != 2))
		return 0;

	if (stage == JAVA_CLASS_STAGE_CALLBACK) {
		struct java_class_identity_key identity_key = {
			.tgid = tgid,
			.exec_ktime = key.exec_ktime,
			.loader_id = key.loader_id,
			.generation = key.generation,
		};
		struct java_class_stage_record value = {
			.callback_addr = bytes,
			.callback_len = length,
			.load_kind = load_kind,
			.stage = JAVA_CLASS_STAGE_CALLBACK,
		};
		struct java_class_stage_record *old =
			map_lookup_elem(&jclass_stage, &key);
		if (old) {
			old->invalid = 1;
			struct java_class_identity_record *identity =
				map_lookup_elem(&jclass_identity, &identity_key);
			if (identity)
				identity->invalid = 1;
			return 0;
		}
		if (map_update_elem(&jclass_stage, &key, &value, BPF_NOEXIST)) {
			/* A concurrent callback for this identity is ambiguous. */
			old = map_lookup_elem(&jclass_stage, &key);
			if (old)
				old->invalid = 1;
			struct java_class_identity_record *identity =
				map_lookup_elem(&jclass_identity, &identity_key);
			if (identity)
				identity->invalid = 1;
			return 0;
		}
		struct java_class_identity_record *identity =
			map_lookup_elem(&jclass_identity, &identity_key);
		if (identity) {
			identity->invalid = 1;
			old = map_lookup_elem(&jclass_stage, &key);
			if (old)
				old->invalid = 1;
			return 0;
		}
		struct java_class_identity_record new_identity = {
			.defining_tid = key.tid,
			.defining_ns_tid = ns_tid,
		};
		if (map_update_elem(&jclass_identity, &identity_key,
				    &new_identity, BPF_NOEXIST)) {
			old = map_lookup_elem(&jclass_stage, &key);
			if (old)
				old->invalid = 1;
			identity = map_lookup_elem(&jclass_identity,
						   &identity_key);
			if (identity)
				identity->invalid = 1;
		}
		return 0;
	}
	if (stage != JAVA_CLASS_STAGE_SUBMITTED)
		return 0;
	struct java_class_stage_record *value =
		map_lookup_elem(&jclass_stage, &key);
	if (!value)
		return 0;
	struct java_class_identity_key identity_key = {
		.tgid = tgid,
		.exec_ktime = key.exec_ktime,
		.loader_id = key.loader_id,
		.generation = key.generation,
	};
	struct java_class_identity_record *identity =
		map_lookup_elem(&jclass_identity, &identity_key);
	if (!identity || identity->invalid ||
	    identity->defining_tid != key.tid ||
	    identity->defining_ns_tid != ns_tid ||
	    value->stage != JAVA_CLASS_STAGE_CALLBACK ||
	    value->load_kind != load_kind) {
		value->invalid = 1;
		return 0;
	}
	/* Instrumenting a selected class legitimately changes its bytes. Keep
	 * its identity for lower-trust method scope, but never treat the
	 * transformation as an unchanged byte chain for positive trust.
	 */
	if (value->callback_len == length) {
		struct java_class_comparison comparison = {
			.callback_addr = value->callback_addr,
			.submitted_addr = bytes,
			.length = length,
		};
		__u32 chunks =
			(length - 1) / JAVA_CLASS_COMPARE_CHUNK + 1;
		long checked = loop(chunks, java_class_compare_chunk,
				&comparison, 0);
		value->callback_submitted_equal =
			checked == chunks && !comparison.mismatch;
	}
	value->submitted_addr = bytes;
	value->submitted_len = length;
	value->stage = JAVA_CLASS_STAGE_SUBMITTED;
	return 0;
}

/* A ClassPrepare callback may run on a different thread from the definition.
 * The agent supplies the original defining TID; the kernel also binds the
 * record to this process execution and the exact loader/generation pair.
 * Publication alone never proves a read-only source or unchanged bytes.
 */
SEC("uprobe/java_class_published")
int java_class_published(struct pt_regs *ctx)
{
	__u64 pid_tgid = get_current_pid_tgid();
	__u32 tgid = pid_tgid >> 32;
	struct execve_map_value *exec = execve_map_get_noinit(tgid);
	if (!exec || !exec->key.ktime)
		return 0;

	struct java_class_stage_key key = {
		.tgid = tgid,
		.exec_ktime = exec->key.ktime,
		.loader_id = PT_REGS_PARM1(ctx),
		.generation = PT_REGS_PARM2(ctx),
	};
	__u32 ns_tid = PT_REGS_PARM3(ctx);
	if (!ns_tid || !key.generation)
		return 0;
	struct java_class_identity_key identity_key = {
		.tgid = tgid,
		.exec_ktime = key.exec_ktime,
		.loader_id = key.loader_id,
		.generation = key.generation,
	};
	struct java_class_identity_record *identity =
		map_lookup_elem(&jclass_identity, &identity_key);
	if (!identity || identity->invalid || identity->published ||
	    !identity->defining_tid || identity->defining_ns_tid != ns_tid)
		return 0;
	key.tid = identity->defining_tid;
	struct java_class_stage_record *value =
		map_lookup_elem(&jclass_stage, &key);
	if (!value || value->invalid ||
	    value->stage != JAVA_CLASS_STAGE_SUBMITTED ||
	    !value->callback_addr || !value->submitted_addr ||
	    !value->callback_len || !value->submitted_len)
		return 0;
	value->stage = JAVA_CLASS_STAGE_PUBLISHED;
	identity->published = 1;
	return 0;
}
