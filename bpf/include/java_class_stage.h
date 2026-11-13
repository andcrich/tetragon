// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
/* Copyright Authors of Tetragon */

#ifndef __JAVA_CLASS_STAGE_H__
#define __JAVA_CLASS_STAGE_H__

#define JAVA_CLASS_STAGE_CALLBACK 1
#define JAVA_CLASS_STAGE_SUBMITTED 2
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
};

#endif
