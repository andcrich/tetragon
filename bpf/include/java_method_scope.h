// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
/* Copyright Authors of Tetragon */

#ifndef __JAVA_METHOD_SCOPE_H__
#define __JAVA_METHOD_SCOPE_H__

#define JAVA_SCOPE_ENTER 1
#define JAVA_SCOPE_EXIT 2
#define JAVA_SCOPE_ERROR 3
#define JAVA_SCOPE_MAX_DEPTH 64
/* Keep per-task storage bounded; excess matching keys invalidate the scope. */
#define JAVA_SCOPE_MAX_KEYS 4

struct java_scope_frame {
	__u64 loader_id;
	__u64 generation;
	__u64 policy_keys[JAVA_SCOPE_MAX_KEYS];
	__u32 defining_tid;
	__u32 keys;
};

struct java_scope_state {
	__u64 exec_ktime;
	__u32 tgid;
	__u32 depth;
	__u32 invalid;
	__u32 reserved;
	struct java_scope_frame frames[JAVA_SCOPE_MAX_DEPTH];
};

#endif
