// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
/* Copyright Authors of Tetragon */

#ifndef __JAVA_JVMTI_TRUST_H__
#define __JAVA_JVMTI_TRUST_H__

#include "java_method_scope.h"

#define JAVA_JVMTI_TRUST_HIGHER 2

/* Exact process execution ownership is staged before the JVM leaves
 * Agent_OnLoad. No target entry means this policy does not affect the task.
 */
struct java_jvmti_target_key {
	__u32 tgid;
	__u32 reserved;
	__u64 exec_ktime;
};

struct java_jvmti_target_value {
	__u32 armed;
	__u32 reserved;
};

struct java_jvmti_class_key {
	__u32 tgid;
	__u32 reserved;
	__u64 exec_ktime;
	__u64 loader_id;
	__u64 generation;
};

struct java_jvmti_class_value {
	__u32 trust;
	__u32 reserved;
};

/* Captured synchronously at fork, before the child can enter bprm. The
 * child's task start time prevents a recycled PID from inheriting a tag.
 */
struct java_jvmti_child_key {
	__u32 tgid;
	__u32 reserved;
	__u64 start_boottime;
};

struct java_jvmti_child_value {
	__u32 origin_tgid;
	__u32 lower;
	__u64 origin_exec_ktime;
};

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 4096);
	__type(key, struct java_jvmti_target_key);
	__type(value, struct java_jvmti_target_value);
} jtrust_targets SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 8192);
	__type(key, struct java_jvmti_class_key);
	__type(value, struct java_jvmti_class_value);
} jtrust_classes SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 8192);
	__type(key, struct java_jvmti_child_key);
	__type(value, struct java_jvmti_child_value);
} jtrust_children SEC(".maps");

/* Shared with the JVMTI method marker's task-storage map. */
struct {
	__uint(type, BPF_MAP_TYPE_TASK_STORAGE);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__type(key, int);
	__type(value, struct java_scope_state);
} java_scopes SEC(".maps");

/* The ordinary LSM selectors have already matched the operation. Restrict it
 * only for a registered JVM execution with at least one unknown/lower frame.
 * Missing scope or classification is lower, never an allow decision.
 */
FUNC_INLINE int java_jvmti_operation_matches(void)
{
	__u32 tgid = get_current_pid_tgid() >> 32;
	struct execve_map_value *exec = execve_map_get_noinit(tgid);
	if (!exec || !exec->key.ktime)
		return 0;
	struct java_jvmti_target_key owner = {
		.tgid = tgid, .exec_ktime = exec->key.ktime,
	};
	struct java_jvmti_target_value *target =
		map_lookup_elem(&jtrust_targets, &owner);
	if (!target || target->armed != 1)
		return 0;
	struct task_struct *task = (void *)get_current_task_btf();
	struct java_scope_state *state =
		task_storage_get(&java_scopes, task, 0, 0);
	if (!state || state->invalid || state->tgid != tgid ||
	    state->exec_ktime != exec->key.ktime || !state->depth ||
	    state->depth > JAVA_SCOPE_MAX_DEPTH)
		return 1;
	for (int i = 0; i < JAVA_SCOPE_MAX_DEPTH; i++) {
		if (i >= state->depth)
			break;
		struct java_scope_frame *frame = &state->frames[i];
		if (!frame->generation || !frame->keys ||
		    frame->keys > JAVA_SCOPE_MAX_KEYS)
			return 1;
		struct java_jvmti_class_key class = {
			.tgid = tgid, .exec_ktime = exec->key.ktime,
			.loader_id = frame->loader_id,
			.generation = frame->generation,
		};
		struct java_jvmti_class_value *trust =
			map_lookup_elem(&jtrust_classes, &class);
		if (!trust || trust->trust != JAVA_JVMTI_TRUST_HIGHER)
			return 1;
	}
	return 0;
}

FUNC_INLINE int java_jvmti_exec_matches(void)
{
	/* Direct exec from an enrolled JVM is evaluated on its live stack. */
	if (java_jvmti_operation_matches())
		return 1;
	struct task_struct *task = (void *)get_current_task_btf();
	struct java_jvmti_child_key key = {
		.tgid = get_current_pid_tgid() >> 32,
		.start_boottime = BPF_CORE_READ(task, start_boottime),
	};
	struct java_jvmti_child_value *origin =
		map_lookup_elem(&jtrust_children, &key);
	if (origin && origin->origin_tgid && origin->origin_exec_ktime) {
		struct java_jvmti_target_key owner = {
			.tgid = origin->origin_tgid,
			.exec_ktime = origin->origin_exec_ktime,
		};
		struct java_jvmti_target_value *target =
			map_lookup_elem(&jtrust_targets, &owner);
		return target && target->armed == 1 && origin->lower == 1;
	}
	/* A full child map must never turn a JVM child into an allow. If the
	 * immediate parent is still an enrolled JVM, restrict conservatively.
	 * Reparenting before this hook remains outside this bounded profile.
	 */
	struct task_struct *parent = BPF_CORE_READ(task, real_parent);
	if (!parent)
		return 0;
	__u32 parent_tgid = BPF_CORE_READ(parent, tgid);
	if (!parent_tgid || parent_tgid == key.tgid)
		return 0;
	struct execve_map_value *exec = execve_map_get_noinit(parent_tgid);
	if (!exec || !exec->key.ktime)
		return 0;
	struct java_jvmti_target_key parent_owner = {
		.tgid = parent_tgid, .exec_ktime = exec->key.ktime,
	};
	struct java_jvmti_target_value *parent_target =
		map_lookup_elem(&jtrust_targets, &parent_owner);
	return parent_target && parent_target->armed == 1;
}

#endif /* __JAVA_JVMTI_TRUST_H__ */
