// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
/* Copyright Authors of Tetragon */

#include "vmlinux.h"
#include "api.h"
#include "compiler.h"
#include "bpf_tracing.h"
#include "common.h"
/* Fork tracing shares selector heap maps with the trust LSM core. */
#define USE_HASH_HEAP
#include "process.h"
#include "java_jvmti_trust.h"

char _license[] __attribute__((section("license"), used)) = "Dual BSD/GPL";

/* A Java process launch usually reaches bprm in a child task. Capture the
 * parent's lower-trust decision before the child can run. A higher-trust
 * parent does not create a restriction tag.
 */
SEC("tp_btf/sched_process_fork")
int BPF_PROG(java_trust_fork, struct task_struct *parent,
	     struct task_struct *child)
{
	if (parent != (struct task_struct *)get_current_task_btf())
		return 0;
	__u32 parent_tgid = BPF_CORE_READ(parent, tgid);
	__u32 child_tgid = BPF_CORE_READ(child, tgid);
	if (!parent_tgid || !child_tgid || parent_tgid == child_tgid)
		return 0;
	struct java_jvmti_child_value value = {};
	struct java_jvmti_child_key parent_key = {
		.tgid = parent_tgid,
		.start_boottime = BPF_CORE_READ(parent, start_boottime),
	};
	struct java_jvmti_child_value *inherited =
		map_lookup_elem(&jtrust_children, &parent_key);
	if (inherited) {
		value = *inherited;
	} else {
		struct execve_map_value *exec =
			execve_map_get_noinit(parent_tgid);
		if (!exec || !exec->key.ktime)
			return 0;
		struct java_jvmti_target_key owner = {
			.tgid = parent_tgid, .exec_ktime = exec->key.ktime,
		};
		struct java_jvmti_target_value *target =
			map_lookup_elem(&jtrust_targets, &owner);
		if (!target || target->armed != 1)
			return 0;
		value.origin_tgid = parent_tgid;
		value.origin_exec_ktime = exec->key.ktime;
		value.lower = java_jvmti_operation_matches() ? 1 : 0;
	}
	struct java_jvmti_target_key owner = {
		.tgid = value.origin_tgid,
		.exec_ktime = value.origin_exec_ktime,
	};
	struct java_jvmti_target_value *target =
		map_lookup_elem(&jtrust_targets, &owner);
	if (!target || target->armed != 1)
		return 0;
	struct java_jvmti_child_key child_key = {
		.tgid = child_tgid,
		.start_boottime = BPF_CORE_READ(child, start_boottime),
	};
	map_update_elem(&jtrust_children, &child_key, &value, BPF_NOEXIST);
	return 0;
}

SEC("tp_btf/sched_process_exit")
int BPF_PROG(java_trust_exit, struct task_struct *task)
{
	struct java_jvmti_child_key key = {
		.tgid = BPF_CORE_READ(task, tgid),
		.start_boottime = BPF_CORE_READ(task, start_boottime),
	};
	map_delete_elem(&jtrust_children, &key);
	return 0;
}
