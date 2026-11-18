/* SPDX-License-Identifier: Apache-2.0 */
/* Copyright Authors of Tetragon */

/*
 * Wire formats shared between the tetragon jvmti agent and tetragon
 * (mirrored in pkg/javaagent/proto.go, keep in sync).
 *
 * All integers are little-endian. Strings are encoded as u16 length
 * followed by the bytes (no NUL).
 */

#ifndef __TETRAGON_JVMTI_PROTO_H__
#define __TETRAGON_JVMTI_PROTO_H__

#include <stdint.h>

#define TG_PROTO_VERSION 7

/*
 * Control channel
 *
 * SOCK_SEQPACKET unix socket created by tetragon, the agent connects to
 * it. Each message starts with struct tg_msg_hdr followed by the payload.
 */

#define TG_MSG_MAX_SIZE (64 * 1024)

enum {
	/* agent -> tetragon: u32 proto_version, str jvm_version */
	TG_MSG_HELLO = 1,
	/* tetragon -> agent: u64 ring size, ring memfd passed with SCM_RIGHTS */
	TG_MSG_RING = 2,
	/*
	 * tetragon -> agent: u32 policy_id, u32 hook_id, u8 kind, u8 pad,
	 *                    u16 nr_methods, str class,
	 *                    nr_methods * { str name, str descriptor, u8 has_input,
	 *                    [u8 argument, u8 kind, u8 action, u8 on_unknown,
	 *                     u8 groups, groups * {u8 conditions,
	 *                     conditions * {u8 operator, i32 number, i32 modulus,
	 *                                   i32 offset, u8 value_len, value}}] }
	 */
	TG_MSG_HOOK_ADD = 3,
	/* tetragon -> agent: u32 policy_id, apply the added hooks */
	TG_MSG_POLICY_COMMIT = 4,
	/* tetragon -> agent: u32 policy_id, remove the policy hooks */
	TG_MSG_POLICY_REMOVE = 5,
	/* agent -> tetragon: u32 seq, i32 status, u32 classes, str error */
	TG_MSG_ACK = 6,
	/* tetragon -> startup agent: all initial policies have been committed */
	TG_MSG_START_READY = 7,
	/* tetragon -> startup agent: no policy selects this JVM */
	TG_MSG_START_SKIP = 8,
	/* tetragon -> agent: u32 policy, u32 patch, u8 match, u8 versions,
	 * u8 bad, u8 good, str class, versions*u8, bad*sha256,
	 * good*sha256, u32 classfile length, classfile bytes */
	TG_MSG_PATCH_ADD = 9,
};

#define TG_PATCH_KNOWN_BAD 1
#define TG_PATCH_NOT_KNOWN_GOOD 2
#define TG_PATCH_MAX_CLASSFILE (60 * 1024)

/* HELLO header flags: the agent is running before JVM initialization. */
#define TG_HELLO_STARTUP 1
#define TG_HELLO_GC_EVENTS 2

/* hook kinds */
enum {
	TG_HOOK_CLASS = 1, /* exact class name (internal form a/b/C) */
	TG_HOOK_PREFIX = 2, /* class name prefix (internal form a/b/) */
	TG_HOOK_SCOPE_ALL = 3, /* internal all-class scope; no event selector */
};

struct tg_msg_hdr {
	uint16_t type;
	uint16_t flags;
	uint32_t seq;
};

/*
 * Data ring
 *
 * Memfd created by tetragon and passed to the agent. The first page holds
 * struct tg_ring_hdr, the data area follows and has power of 2 size.
 *
 * Producers (java threads) reserve space by CAS on producer_pos, write
 * the record and then commit it by storing (release) the record length
 * into its header. Header with zero length means the record is not
 * committed yet. If the record does not fit before the end of the data
 * area, a padding record is put in front of it.
 *
 * The consumer (tetragon) reads committed records in order, zeroes them
 * and then advances (release) consumer_pos, so the area is always zeroed
 * before producers reuse it.
 *
 * Producers wake up the consumer through the notify futex when
 * consumer_waiting is set.
 */

#define TG_RING_MAGIC 0x4a56544d /* "MTVJ" in little endian */
#define TG_RING_VERSION 4
#define TG_RING_HDR_SIZE 4096

struct tg_ring_hdr {
	uint32_t magic;
	uint32_t version;
	uint64_t data_size;
	uint8_t __pad0[48];
	uint64_t producer_pos; /* offset 64 */
	uint8_t __pad1[56];
	uint64_t consumer_pos; /* offset 128 */
	uint8_t __pad2[56];
	uint64_t dropped; /* offset 192, dropped METHOD_ENTRY records */
	uint64_t dropped_defs; /* offset 200, dropped CLASS_DEF or METHOD_DEF records */
	uint32_t notify; /* offset 208, futex word */
	uint32_t consumer_waiting; /* offset 212 */
	uint64_t dropped_source_claims; /* offset 216, lost CLASS_SOURCE_CLAIM records */
};

/* record header, records are 8 bytes aligned */
struct tg_rec_hdr {
	uint32_t len; /* whole record length including header, 0 = not committed */
	uint32_t type;
};

#define TG_REC_ALIGN 8

#define TG_CLASS_LOAD_INITIAL 1
#define TG_CLASS_LOAD_EXISTING 2

/* ClassFileLoadHook byte snapshots. Neither stage proves file origin or the
 * final bytes accepted by the JVM when other agents can also transform them.
 */
#define TG_CLASS_BYTES_CALLBACK 1
#define TG_CLASS_BYTES_SUBMITTED 2

/* ProtectionDomain CodeSource is a Java supplied claim, never evidence of
 * byte provenance or trust. UNAVAILABLE includes lookup errors, queue
 * overflow, and URLs exceeding TG_CLASS_SOURCE_URL_MAX bytes.
 */
#define TG_CLASS_SOURCE_URL_MAX 4096

#define TG_INPUT_MAX_GROUPS 4
#define TG_INPUT_MAX_CONDITIONS 8
#define TG_INPUT_MAX_VALUE 64
#define TG_INPUT_MAX_LENGTH 65536

enum {
	TG_INPUT_STRING = 1,
	TG_INPUT_BYTE_ARRAY = 2,
};

enum {
	TG_INPUT_LOG_ONLY = 1,
	TG_INPUT_DENY = 2,
	TG_INPUT_TERMINATE_JVM = 3,
};

enum {
	TG_INPUT_UNKNOWN_IGNORE = 1,
	TG_INPUT_UNKNOWN_APPLY = 2,
};

enum {
	TG_INPUT_LENGTH_AT_LEAST = 1,
	TG_INPUT_LENGTH_AT_MOST = 2,
	TG_INPUT_LENGTH_EQUALS = 3,
	TG_INPUT_LENGTH_MODULO = 4,
	TG_INPUT_AT = 5,
	TG_INPUT_EQUALS = 6,
	TG_INPUT_STARTS_WITH = 7,
	TG_INPUT_ENDS_WITH = 8,
	TG_INPUT_CONTAINS = 9,
};
#define TG_CLASS_SOURCE_URL 1
#define TG_CLASS_SOURCE_NULL_DOMAIN 2
/* CodeSource absent, or its location absent: no artifact URL is claimed. */
#define TG_CLASS_SOURCE_NO_CODE_SOURCE 3
#define TG_CLASS_SOURCE_UNAVAILABLE 4

/* Loader identity observed by the JVM callback, never a trust grant. */
#define TG_CLASS_LOADER_UNKNOWN 0
#define TG_CLASS_LOADER_BOOTSTRAP 1
#define TG_CLASS_LOADER_SYSTEM 2
#define TG_CLASS_LOADER_OTHER 3

enum {
	TG_REC_PAD = 1,
	/*
	 * u64 key, u64 loader_id (zero for bootstrap), u64 generation,
	 * u32 policy_id, u32 hook_id, u16 class_len, u16 name_len,
	 * u16 desc_len, u16 load_kind, class (internal form), name, descriptor.
	 * These identities correlate definitions; they do not prove source or trust.
	 * A redefine/retransform callback does not establish the original source.
	 */
	TG_REC_METHOD_DEF = 2,
	/* u64 key, u64 ktime, u32 tid, u32 pad */
	TG_REC_METHOD_ENTRY = 3,
	/* u64 key, u64 ktime, u32 tid, u8 action, u8 reason, u16 reserved */
	TG_REC_INPUT_DECISION = 7,
	/*
	 * u64 loader_id, u64 generation, u32 callback_byte_len,
	 * u16 class_len, u16 load_kind, u8[32] callback_sha256,
	 * u16 classfile_minor, u16 classfile_major,
	 * class name (may be empty for hidden definitions). The digest is zero
	 * when the callback bytes exceed the bounded hashing limit. Neither
	 * identity nor matching bytes alone proves source or publication.
	 */
	TG_REC_CLASS_DEF = 4,
	/* u64 loader_id, u64 generation, u32 defining_tid, u32 reserved.
	 * ClassPrepare confirms a named initial definition reached the JVM;
	 * defining_tid binds the earlier callback to its kernel source record.
	 * This still does not prove the source or final bytes.
	 */
	TG_REC_CLASS_PUBLISHED = 5,
	/*
	 * u64 loader_id, u64 generation, u16 source_kind, u16 url_len,
	 * u8 loader_kind, u8[3] reserved (zero), url_len UTF-8 URL bytes,
	 * 8-byte padding. loader_kind is TG_CLASS_LOADER_*.
	 * source_kind is TG_CLASS_SOURCE_*. URL bytes exist only for URL.
	 * A missing record or a changed dropped_source_claims counter is unknown.
	 */
	TG_REC_CLASS_SOURCE_CLAIM = 6,
};

struct tg_rec_method_def {
	struct tg_rec_hdr hdr;
	uint64_t key;
	uint64_t loader_id;
	uint64_t generation;
	uint32_t policy_id;
	uint32_t hook_id;
	uint16_t class_len;
	uint16_t name_len;
	uint16_t desc_len;
	uint16_t load_kind;
	/* class, name, descriptor bytes follow */
};

struct tg_rec_method_entry {
	struct tg_rec_hdr hdr;
	uint64_t key;
	uint64_t ktime;
	uint32_t tid;
	uint32_t __pad;
};

#endif /* __TETRAGON_JVMTI_PROTO_H__ */
