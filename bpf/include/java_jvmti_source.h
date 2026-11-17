// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
/* Copyright Authors of Tetragon */

#ifndef __JAVA_JVMTI_SOURCE_H__
#define __JAVA_JVMTI_SOURCE_H__

#define JAVA_JVMTI_SOURCE_STORED 1
#define JAVA_JVMTI_SOURCE_DEFLATED 2
#define JAVA_JVMTI_SOURCE_JIMAGE 3
#define JAVA_JVMTI_SOURCE_LOWER 1

#define JAVA_JVMTI_PROOF_READ       (1U << 0)
#define JAVA_JVMTI_PROOF_DECODE     (1U << 1)
#define JAVA_JVMTI_PROOF_CALLBACK   (1U << 2)
#define JAVA_JVMTI_PROOF_SUBMITTED  (1U << 3)
#define JAVA_JVMTI_PROOF_PARSER     (1U << 4)
#define JAVA_JVMTI_PROOF_FACTORY    (1U << 5)
#define JAVA_JVMTI_PROOF_DICTIONARY (1U << 6)
#define JAVA_JVMTI_PROOF_TRANSFORM  (1U << 7)
#define JAVA_JVMTI_PROOF_AGENT_OUTPUT (1U << 8)

/* Only the native source producer may write this map. Neither Java
 * CodeSource, a later verifier read, nor the JVMTI marker alone supplies a
 * positive record. The key is the agent's exact class generation in one JVM
 * execution; attempt/Klass/constant-pool identities are native witnesses.
 */
struct java_jvmti_source_key {
	__u32 tgid;
	__u32 reserved;
	__u64 exec_ktime;
	__u64 loader_id;
	__u64 generation;
};

struct java_jvmti_source_value {
	__u64 attempt;
	__u64 source_sequence;
	__u64 klass;
	__u64 constant_pool;
	__u64 backing_inode;
	__u32 backing_dev;
	__u32 source_length;
	__u32 final_length;
	__u32 backing_reads;
	__u32 backing_role;
	__u32 proof_flags;
	__u8 source_mode;
	__u8 invalid;
	__u16 reserved;
};

_Static_assert(sizeof(struct java_jvmti_source_key) == 32,
	"Java source proof key ABI");
_Static_assert(sizeof(struct java_jvmti_source_value) == 72,
	"Java source proof value ABI");

struct {
	/* Eviction removes a proof and leaves the class unknown. It cannot
	 * promote a new class because execution and generation are in the key.
	 */
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 8192);
	__type(key, struct java_jvmti_source_key);
	__type(value, struct java_jvmti_source_value);
} jclass_srcproof SEC(".maps");

#endif /* __JAVA_JVMTI_SOURCE_H__ */
