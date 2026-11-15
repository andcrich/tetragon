// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
/* Copyright Authors of Tetragon */

#ifndef __JAVA_CLASS_STAGE_H__
#define __JAVA_CLASS_STAGE_H__

#define JAVA_CLASS_STAGE_CALLBACK 1
#define JAVA_CLASS_STAGE_SUBMITTED 2
#define JAVA_CLASS_STAGE_PUBLISHED 3
#define JAVA_CLASS_STAGE_MAX_BYTES (128 * 1024)

/* One defining thread in one process execution. A generation or a class name
 * without this ownership cannot identify a class definition.
 */
struct java_class_stage_key {
	__u32 tgid;
	__u32 tid;
	__u64 exec_ktime;
	__u64 loader_id;
	__u64 generation;
};

struct java_class_stage_record {
	__u64 callback_addr;
	__u64 submitted_addr;
	__u32 callback_len;
	__u32 submitted_len;
	__u16 load_kind;
	__u8 stage;
	__u8 invalid;
	/* Exact callback/submission bytes only; other agents or the JVM can still
	 * change the final parser bytes. A zero also covers comparison failure.
	 */
	__u8 callback_submitted_equal;
	__u8 reserved[3];
};

/* The class and method marker objects use one policy-scoped map instance. */
struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 8192);
	__type(key, struct java_class_stage_key);
	__type(value, struct java_class_stage_record);
} jclass_stage SEC(".maps");

/* The method marker does not carry the original defining TID. This index is
 * populated only by the callback on that thread and checked again at class
 * publication. A missing or colliding entry cannot identify a trusted class.
 */
struct java_class_identity_key {
	__u32 tgid;
	__u32 reserved;
	__u64 exec_ktime;
	__u64 loader_id;
	__u64 generation;
};

struct java_class_identity_record {
	__u32 defining_tid; /* host TID witnessed at ClassFileLoadHook */
	__u32 defining_ns_tid; /* JVM-visible TID from the same callback */
	__u8 published;
	__u8 invalid;
	__u16 reserved;
};

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 8192);
	__type(key, struct java_class_identity_key);
	__type(value, struct java_class_identity_record);
} jclass_identity SEC(".maps");

#endif
