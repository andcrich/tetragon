// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
/* Copyright Authors of Tetragon */

#ifndef __JAVA_JVMTI_TRUST_H__
#define __JAVA_JVMTI_TRUST_H__

#include "java_method_scope.h"
#include "java_class_stage.h"
#include "java_jvmti_source.h"

#define JAVA_JVMTI_TRUST_LOWER 1
#define JAVA_JVMTI_TRUST_HIGHER 2
#define JAVA_JVMTI_MISSING_RESTRICT 0
#define JAVA_JVMTI_MISSING_IGNORE 1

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
	__u32 missing_evidence;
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

/* Unknown remains unknown. A policy can apply its lower-trust action to an
 * unknown operation or leave that operation to other policies. Explicitly
 * lower frames always match, even when another frame is unknown.
 */
FUNC_INLINE int java_jvmti_unknown_matches(
	const struct java_jvmti_target_value *target)
{
	/* Invalid map values fail closed. */
	return target->missing_evidence != JAVA_JVMTI_MISSING_IGNORE;
}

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
		return java_jvmti_unknown_matches(target);
	int unknown = 0;
	for (int i = 0; i < JAVA_SCOPE_MAX_DEPTH; i++) {
		if (i >= state->depth)
			break;
		struct java_scope_frame *frame = &state->frames[i];
		if (!frame->generation || !frame->keys ||
		    frame->keys > JAVA_SCOPE_MAX_KEYS) {
			unknown = 1;
			continue;
		}
		struct java_jvmti_class_key class = {
			.tgid = tgid, .exec_ktime = exec->key.ktime,
			.loader_id = frame->loader_id,
			.generation = frame->generation,
		};
		struct java_jvmti_class_value *trust =
			map_lookup_elem(&jtrust_classes, &class);
		if (trust && trust->trust == JAVA_JVMTI_TRUST_LOWER)
			return 1;
		if (!trust || trust->trust != JAVA_JVMTI_TRUST_HIGHER) {
			unknown = 1;
			continue;
		}
		struct java_jvmti_source_key source_key = {
			.tgid = tgid, .exec_ktime = exec->key.ktime,
			.loader_id = frame->loader_id,
			.generation = frame->generation,
		};
		struct java_jvmti_source_value *proof =
			map_lookup_elem(&jclass_srcproof, &source_key);
		struct java_class_identity_key identity_key = {
			.tgid = tgid, .exec_ktime = exec->key.ktime,
			.loader_id = frame->loader_id,
			.generation = frame->generation,
		};
		struct java_class_identity_record *identity =
			map_lookup_elem(&jclass_identity, &identity_key);
		struct java_class_stage_key stage_key = {
			.tgid = tgid, .exec_ktime = exec->key.ktime,
			.loader_id = frame->loader_id,
			.generation = frame->generation,
		};
		if (identity)
			stage_key.tid = identity->defining_tid;
		struct java_class_stage_record *stage =
			map_lookup_elem(&jclass_stage, &stage_key);
		__u32 flags = JAVA_JVMTI_PROOF_READ |
			JAVA_JVMTI_PROOF_CALLBACK |
			JAVA_JVMTI_PROOF_SUBMITTED |
			JAVA_JVMTI_PROOF_PARSER |
			JAVA_JVMTI_PROOF_FACTORY |
			JAVA_JVMTI_PROOF_DICTIONARY;
		if (proof && proof->source_mode == JAVA_JVMTI_SOURCE_DEFLATED)
			flags |= JAVA_JVMTI_PROOF_DECODE;
		if (stage && stage->callback_submitted_equal == 0)
			flags |= JAVA_JVMTI_PROOF_TRANSFORM |
				JAVA_JVMTI_PROOF_AGENT_OUTPUT;
		if (!proof || proof->invalid ||
		    (proof->source_mode != JAVA_JVMTI_SOURCE_STORED &&
		     proof->source_mode != JAVA_JVMTI_SOURCE_DEFLATED) ||
		    proof->backing_role != JAVA_JVMTI_SOURCE_LOWER ||
		    !proof->backing_inode || !proof->backing_dev ||
		    !proof->backing_reads || !proof->source_length ||
		    !proof->final_length ||
		    !proof->attempt || !proof->source_sequence ||
		    !proof->klass || !proof->constant_pool ||
		    proof->proof_flags != flags ||
		    !identity || identity->invalid || !identity->published ||
		    !identity->defining_tid || !stage || stage->invalid ||
		    stage->stage != JAVA_CLASS_STAGE_PUBLISHED ||
		    stage->load_kind != 1 ||
		    stage->callback_submitted_equal > 1 ||
		    stage->callback_len != proof->source_length ||
		    stage->submitted_len != proof->final_length)
			unknown = 1;
	}
	return unknown && java_jvmti_unknown_matches(target);
}

FUNC_INLINE int java_jvmti_exec_matches(void)
{
	/* An enrolled JVM's own exec decision is final even when its policy
	 * chooses Ignore for missing evidence. Do not then borrow a parent tag.
	 */
	__u32 tgid = get_current_pid_tgid() >> 32;
	struct execve_map_value *self_exec = execve_map_get_noinit(tgid);
	if (self_exec && self_exec->key.ktime) {
		struct java_jvmti_target_key self = {
			.tgid = tgid, .exec_ktime = self_exec->key.ktime,
		};
		struct java_jvmti_target_value *target =
			map_lookup_elem(&jtrust_targets, &self);
		if (target && target->armed == 1)
			return java_jvmti_operation_matches();
	}
	struct task_struct *task = (void *)get_current_task_btf();
	struct java_jvmti_child_key key = {
		.tgid = tgid,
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
	/* If the child tag is missing, the parent's execution is known but its
	 * exact fork-time stack is not. Apply this policy's missing-evidence
	 * choice. Reparenting before this hook remains outside this profile.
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
	return parent_target && parent_target->armed == 1 &&
		java_jvmti_unknown_matches(parent_target);
}

#endif /* __JAVA_JVMTI_TRUST_H__ */
