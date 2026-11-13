// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
/* Copyright Authors of Tetragon */

#include "vmlinux.h"
#include "api.h"
#include "compiler.h"
#include "bpf_tracing.h"
#include "common.h"
#include "process.h"
#include "java_class_stage.h"

/* ClassFileLoadHook runs on the defining JVM thread. These records only
 * describe the agent's callback and submitted buffers. A source read and a
 * successful JVM publication must be joined separately before higher trust
 * can be assigned. Missing, evicted, duplicated, or malformed records are
 * never positive evidence.
 */
struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 8192);
	__type(key, struct java_class_stage_key);
	__type(value, struct java_class_stage_record);
} jclass_stage SEC(".maps");

char _license[] __attribute__((section("license"), used)) = "Dual BSD/GPL";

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
	__u32 load_kind = PT_REGS_PARM4(ctx);
	__u64 bytes = PT_REGS_PARM5(ctx);
	__u32 length = PT_REGS_PARM6(ctx);
	if (!key.generation || !bytes || !length ||
	    length > JAVA_CLASS_STAGE_MAX_BYTES ||
	    (load_kind != 1 && load_kind != 2))
		return 0;

	if (stage == JAVA_CLASS_STAGE_CALLBACK) {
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
			return 0;
		}
		map_update_elem(&jclass_stage, &key, &value, BPF_NOEXIST);
		return 0;
	}
	if (stage != JAVA_CLASS_STAGE_SUBMITTED)
		return 0;
	struct java_class_stage_record *value =
		map_lookup_elem(&jclass_stage, &key);
	if (!value)
		return 0;
	if (value->stage != JAVA_CLASS_STAGE_CALLBACK ||
	    value->load_kind != load_kind) {
		value->invalid = 1;
		return 0;
	}
	value->submitted_addr = bytes;
	value->submitted_len = length;
	value->stage = JAVA_CLASS_STAGE_SUBMITTED;
	return 0;
}
