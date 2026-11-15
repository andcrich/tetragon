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
#include "java_method_scope.h"

/* This is an identity carrier for one JVM task, not a trust decision. A
 * source classifier and operation hook must still establish and consume the
 * class's risk synchronously. Any gap poisons the task until its next exec.
 */
struct {
	__uint(type, BPF_MAP_TYPE_TASK_STORAGE);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__type(key, int);
	__type(value, struct java_scope_state);
} java_scopes SEC(".maps");

char _license[] __attribute__((section("license"), used)) = "Dual BSD/GPL";

FUNC_INLINE void invalidate_scope(struct java_scope_state *state)
{
	state->invalid = 1;
	state->depth = 0;
}

SEC("uprobe/java_method_scope")
int java_method_scope(struct pt_regs *ctx)
{
	__u64 pid_tgid = get_current_pid_tgid();
	__u32 tgid = pid_tgid >> 32;
	struct execve_map_value *exec = execve_map_get_noinit(tgid);
	if (!exec || !exec->key.ktime)
		return 0;
	__u64 exec_ktime = exec->key.ktime;
	struct task_struct *task = (void *)get_current_task_btf();
	struct java_scope_state *state = task_storage_get(
		&java_scopes, task, 0, BPF_LOCAL_STORAGE_GET_F_CREATE);
	if (!state)
		return 0;
	if (state->exec_ktime != exec_ktime || state->tgid != tgid) {
		state->exec_ktime = exec_ktime;
		state->tgid = tgid;
		state->depth = 0;
		state->invalid = 0;
	}
	if (state->depth > JAVA_SCOPE_MAX_DEPTH) {
		invalidate_scope(state);
		return 0;
	}
	if (state->invalid)
		return 0;

	__u32 operation = PT_REGS_PARM1(ctx);
	__u64 key = PT_REGS_PARM2(ctx);
	__u32 depth = PT_REGS_PARM3(ctx);
	__u32 flags = PT_REGS_PARM4(ctx);
	__u64 loader_id = PT_REGS_PARM5(ctx);
	__u64 generation = PT_REGS_PARM6(ctx);
	if (operation == JAVA_SCOPE_ERROR) {
		invalidate_scope(state);
		return 0;
	}
	if (!key || !generation || depth > JAVA_SCOPE_MAX_DEPTH || flags > 1) {
		invalidate_scope(state);
		return 0;
	}
	struct java_class_identity_key identity_key = {
		.tgid = tgid,
		.exec_ktime = exec_ktime,
		.loader_id = loader_id,
		.generation = generation,
	};
	struct java_class_identity_record *identity =
		map_lookup_elem(&jclass_identity, &identity_key);
	if (!identity || identity->invalid || !identity->published ||
	    !identity->defining_tid) {
		invalidate_scope(state);
		return 0;
	}
	struct java_class_stage_key stage_key = {
		.tgid = tgid,
		.tid = identity->defining_tid,
		.exec_ktime = exec_ktime,
		.loader_id = loader_id,
		.generation = generation,
	};
	struct java_class_stage_record *stage =
		map_lookup_elem(&jclass_stage, &stage_key);
	if (!stage || stage->invalid ||
	    stage->stage != JAVA_CLASS_STAGE_PUBLISHED) {
		invalidate_scope(state);
		return 0;
	}
	if (operation == JAVA_SCOPE_ENTER) {
		if (!depth) {
			invalidate_scope(state);
			return 0;
		}
		/* Keep the mask in BPF even when C bounds checks imply it. */
		__u32 frame_index = depth - 1;
		asm volatile("" : "+r"(frame_index));
		frame_index &= JAVA_SCOPE_MAX_DEPTH - 1;
		struct java_scope_frame *frame = &state->frames[frame_index];
		if (depth == state->depth + 1) {
			frame->loader_id = loader_id;
			frame->generation = generation;
			frame->defining_tid = identity->defining_tid;
			frame->policy_keys[0] = key;
			frame->keys = 1;
			state->depth = depth;
			return 0;
		}
		if (depth == state->depth && frame->loader_id == loader_id &&
		    frame->generation == generation &&
		    frame->defining_tid == identity->defining_tid &&
		    frame->keys < JAVA_SCOPE_MAX_KEYS) {
			__u32 key_index = frame->keys;
			asm volatile("" : "+r"(key_index));
			key_index &= JAVA_SCOPE_MAX_KEYS - 1;
			frame->policy_keys[key_index] = key;
			frame->keys++;
			return 0;
		}
		invalidate_scope(state);
		return 0;
	}
	if (operation != JAVA_SCOPE_EXIT || state->depth != depth + 1 ||
	    !state->depth) {
		invalidate_scope(state);
		return 0;
	}
	__u32 frame_index = state->depth - 1;
	asm volatile("" : "+r"(frame_index));
	frame_index &= JAVA_SCOPE_MAX_DEPTH - 1;
	struct java_scope_frame *frame = &state->frames[frame_index];
	__u32 last_key_index = frame->keys - 1;
	asm volatile("" : "+r"(last_key_index));
	last_key_index &= JAVA_SCOPE_MAX_KEYS - 1;
	if (frame->loader_id != loader_id || frame->generation != generation ||
	    frame->defining_tid != identity->defining_tid ||
	    !frame->keys || frame->keys > JAVA_SCOPE_MAX_KEYS ||
	    frame->policy_keys[last_key_index] != key) {
		invalidate_scope(state);
		return 0;
	}
	if (--frame->keys == 0)
		state->depth = depth;
	return 0;
}
