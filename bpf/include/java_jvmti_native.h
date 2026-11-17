// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
/* Copyright Authors of Tetragon */

#ifndef __JAVA_JVMTI_NATIVE_H__
#define __JAVA_JVMTI_NATIVE_H__

#define JAVA_NATIVE_GC_START 1
#define JAVA_NATIVE_GC_FINISH 2
#define JAVA_NATIVE_MAX_BYTES (128 * 1024)
#define JAVA_NATIVE_BYTE_CHUNK 64
#define JAVA_NATIVE_SOURCE_STORED 1
#define JAVA_NATIVE_SOURCE_DEFLATED 2
#define JAVA_NATIVE_SOURCE_JIMAGE 3

/* Staged only for an exact JVM execution while Agent_OnLoad is waiting.
 * Epoch changes at every GC boundary, invalidating source tokens that hold
 * object addresses. A missing/invalid owner cannot produce positive proof.
 */
struct java_native_owner_key {
	__u32 tgid;
	__u32 reserved;
	__u64 exec_ktime;
};

struct java_native_owner_value {
	__u64 epoch;
	__u32 gc_active;
	__u32 invalid;
};

_Static_assert(sizeof(struct java_native_owner_key) == 16,
	"Java native owner key ABI");
_Static_assert(sizeof(struct java_native_owner_value) == 16,
	"Java native owner value ABI");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 256);
	__type(key, struct java_native_owner_key);
	__type(value, struct java_native_owner_value);
} jnative_owners SEC(".maps");

/* Written only after userspace has matched the exact libjvm BuildID and
 * checked these offsets against that binary's debug information. Missing or
 * incomplete layouts cannot produce a positive class-source proof.
 */
#define JAVA_NATIVE_LAYOUT_VERSION 1
struct java_native_layout_value {
	__u32 version;
	__u32 parser_stream;
	__u32 parser_loader;
	__u32 parser_hidden;
	__u32 stream_start;
	__u32 stream_end;
	__u32 klass_cld;
	__u32 klass_constants;
	__u32 cp_holder;
	__u32 cld_loader;
	__u32 oop_handle_object;
	__u32 image_fd;
	__u32 image_index_size;
	__u32 image_file_size;
	__u32 location_attributes;
	__u32 attr_offset;
	__u32 attr_compressed;
	__u32 attr_uncompressed;
};

_Static_assert(sizeof(struct java_native_layout_value) == 72,
	"Java native layout value ABI");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 256);
	__type(key, struct java_native_owner_key);
	__type(value, struct java_native_layout_value);
} jnative_layouts SEC(".maps");

struct java_native_array_key {
	__u32 tgid;
	__u32 reserved;
	__u64 exec_ktime;
	__u64 object;
};

struct java_native_source_token {
	__u64 epoch;
	__u64 sequence;
	__u64 backing_inode;
	__u32 backing_dev;
	__u32 backing_calls;
	__u32 backing_role;
	__u32 length;
	__u32 offset;
	__u32 source_mode;
	__u32 invalid;
	__u8 bytes[JAVA_NATIVE_MAX_BYTES];
};

_Static_assert(sizeof(struct java_native_array_key) == 24,
	"Java native array key ABI");
_Static_assert(sizeof(struct java_native_source_token) ==
	JAVA_NATIVE_MAX_BYTES + 56, "Java native source token ABI");

/* Both maps are bounded. Missing or evicted tokens remain unknown; neither
 * map is a fallback source of positive trust without final parser proof.
 */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__uint(max_entries, 128);
	__type(key, __u64); /* host pid_tgid */
	__type(value, struct java_native_source_token);
} jnative_scratch SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 128);
	__type(key, struct java_native_array_key);
	__type(value, struct java_native_source_token);
} jnative_arrays SEC(".maps");

/* The agent's submitted output is staged separately from the immutable
 * source token. A marker alone never proves an acceptable transformation:
 * the final parser bytes must match this exact generation's output, and the
 * policy consumer must explicitly accept the resulting proof type.
 */
struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 128);
	__type(key, struct java_jvmti_source_key);
	__type(value, struct java_native_source_token);
} jnative_outputs SEC(".maps");

#endif /* __JAVA_JVMTI_NATIVE_H__ */
