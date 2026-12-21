// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
/* Copyright Authors of Tetragon */

#include "vmlinux.h"
#include "api.h"
#include "compiler.h"
#include "bpf_tracing.h"
#include "common.h"
#define USE_HASH_HEAP
#include "process.h"
#include "java_jvmti_source.h"
#include "java_jvmti_native.h"
#include "java_class_stage.h"
#include "java_overlay_role.h"

char _license[] __attribute__((section("license"), used)) = "Dual BSD/GPL";

/* Opt-in native provenance diagnostics. The collector rewrites this rodata
 * constant only for an explicitly enabled test. No class bytes, names, or
 * paths are printed, and the per-execution budget bounds trace volume.
 */
volatile const __u32 JAVA_NATIVE_DEBUG = 0;

struct java_native_debug_budget {
	__u32 emitted;
	__u32 dropped;
};

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 256);
	__type(key, struct java_native_owner_key);
	__type(value, struct java_native_debug_budget);
} jnative_debug_budget SEC(".maps");

#define JAVA_NATIVE_DEBUG_LIMIT 8192
#define JAVA_NATIVE_DIAG_INFLATE_ENTER 70
#define JAVA_NATIVE_DIAG_INFLATE_ARGUMENTS 71
#define JAVA_NATIVE_DIAG_INFLATE_NO_SOURCE 72
#define JAVA_NATIVE_DIAG_INFLATE_SOURCE 73
#define JAVA_NATIVE_DIAG_INFLATE_OUTPUT 74
#define JAVA_NATIVE_DIAG_INFLATE_RETURN_MISS 75
#define JAVA_NATIVE_DIAG_COPY_SOURCE 80
#define JAVA_NATIVE_DIAG_COPY_DEST 81

/* Current-task storage needs no cross-CPU atomic. The low 32 bits are a
 * bounded per-task counter and the high 32 bits are the host TID. A recycled
 * TID cannot reuse an object address in the same GC epoch; GC invalidates
 * all array tokens before an object address may be recycled.
 */
struct java_native_thread_sequence {
	__u64 exec_ktime;
	__u32 next;
	__u32 invalid;
};

struct {
	__uint(type, BPF_MAP_TYPE_TASK_STORAGE);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__type(key, int);
	__type(value, struct java_native_thread_sequence);
} jnative_serials SEC(".maps");

struct java_native_read_pending {
	__u64 exec_ktime;
	__u64 epoch;
	__u64 raf_handle;
	__u64 raf_array;
	__u64 read_ptr;
	__u64 outer_file;
	__u64 backing_inode;
	__u64 backing_bytes;
	__u32 raf_offset;
	__u32 raf_length;
	__u32 read_length;
	__u32 read_result;
	__u32 read_calls;
	__u32 vfs_calls;
	__u32 backing_calls;
	__u32 backing_role;
	__u32 backing_dev;
	__u32 set_pending;
	__u32 set_done;
	__u32 depth;
	__u32 invalid;
};

struct {
	__uint(type, BPF_MAP_TYPE_TASK_STORAGE);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__type(key, int);
	__type(value, struct java_native_read_pending);
} jnative_pending SEC(".maps");

/* The first bounded compressed-entry profile accepts one complete inflater
 * call. A multi-call stream, array copy, or changed input remains unknown.
 */
struct java_native_inflate_pending {
	__u64 exec_ktime;
	__u64 epoch;
	__u64 input_array;
	__u64 output_array;
	__u64 input_ptr;
	__u64 output_ptr;
	__u64 source_sequence;
	__u32 input_len;
	__u32 output_len;
	__u32 stage;
	__u32 depth;
	__u32 invalid;
};

struct {
	__uint(type, BPF_MAP_TYPE_TASK_STORAGE);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__type(key, int);
	__type(value, struct java_native_inflate_pending);
} jnative_inflate SEC(".maps");

/* One ClassLoader.defineClass1 invocation on the defining thread. This
 * record links the JNI array copy, JVM entry, and the agent's initial and
 * submitted callbacks. It cannot by itself publish higher class trust.
 */
struct java_native_define_pending {
	__u64 exec_ktime;
	__u64 epoch;
	__u64 array;
	__u64 body;
	__u64 source_sequence;
	__u64 callback_bytes;
	__u64 transform_output;
	__u64 loader_object;
	__u64 loader_id;
	__u64 generation;
	__u32 length;
	__u32 transform_length;
	__u32 transform_applied;
	__u32 stage;
	__u32 depth;
	__u32 invalid;
};

struct {
	__uint(type, BPF_MAP_TYPE_TASK_STORAGE);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__type(key, int);
	__type(value, struct java_native_define_pending);
} jnative_define SEC(".maps");

/* These are native call scopes, not evidence from a later Java class name or
 * CodeSource. Any nested/ambiguous call poisons the enclosing definition.
 */
struct java_native_publication_pending {
	__u64 exec_ktime;
	__u64 epoch;
	__u64 factory_stream;
	__u64 factory_cld;
	__u64 parser;
	__u64 klass;
	__u64 constant_pool;
	__u64 dictionary_klass;
	__u32 factory_depth;
	__u32 parser_depth;
	__u32 dictionary_depth;
	__u32 factory_done;
	__u32 parser_done;
	__u32 dictionary_done;
	__u32 invalid;
};

struct {
	__uint(type, BPF_MAP_TYPE_TASK_STORAGE);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__type(key, int);
	__type(value, struct java_native_publication_pending);
} jnative_publication SEC(".maps");

static const struct java_native_source_token empty_native_token;

FUNC_INLINE struct java_native_owner_value *native_owner(__u32 tgid,
							     __u64 *execution)
{
	struct execve_map_value *exec = execve_map_get_noinit(tgid);
	if (!exec || !exec->key.ktime)
		return 0;
	*execution = exec->key.ktime;
	struct java_native_owner_key key = {
		.tgid = tgid, .exec_ktime = exec->key.ktime,
	};
	struct java_native_owner_value *owner =
		map_lookup_elem(&jnative_owners, &key);
	if (!owner || owner->invalid || owner->gc_active || !owner->epoch)
		return 0;
	return owner;
}

/* The reason code says whether key is a class generation or a constant-pool
 * address. The exact execution token joins these lines to the policy maps.
 */
FUNC_INLINE void native_debug_emit(__u64 execution, __u64 key, __u32 reason)
{
	if (!JAVA_NATIVE_DEBUG || !execution)
		return;
	struct java_native_owner_key owner = {
		.tgid = get_current_pid_tgid() >> 32,
		.exec_ktime = execution,
	};
	struct java_native_debug_budget *budget =
		map_lookup_elem(&jnative_debug_budget, &owner);
	if (!budget)
		return;
	if (*(volatile __u32 *)&budget->emitted >= JAVA_NATIVE_DEBUG_LIMIT) {
		__sync_fetch_and_add(&budget->dropped, 1);
		return;
	}
	/* This BPF target supports XADD without a returned old value. Read the
	 * monotonic count after it; concurrent increments can suppress lines,
	 * but cannot emit more than the configured limit.
	 */
	__sync_fetch_and_add(&budget->emitted, 1);
	if (*(volatile __u32 *)&budget->emitted > JAVA_NATIVE_DEBUG_LIMIT) {
		__sync_fetch_and_add(&budget->dropped, 1);
		return;
	}
	bpf_printk("tg-java exec=%llu key=%llu reason=%u", execution, key,
		   reason);
}

FUNC_INLINE __u64 native_next_sequence(struct java_native_owner_value *owner,
					      __u64 exec_ktime)
{
	struct task_struct *task = (void *)get_current_task_btf();
	struct java_native_thread_sequence *serial =
		task_storage_get(&jnative_serials, task, 0,
				 BPF_LOCAL_STORAGE_GET_F_CREATE);
	if (!serial || owner->invalid)
		return 0;
	if (serial->exec_ktime != exec_ktime) {
		serial->exec_ktime = exec_ktime;
		serial->next = 0;
		serial->invalid = 0;
	}
	if (serial->invalid || serial->next >= 0xffffffffU - 1024) {
		serial->invalid = 1;
		return 0;
	}
	serial->next++;
	return (get_current_pid_tgid() & 0xffffffffULL) << 32 |
		serial->next;
}

FUNC_INLINE struct java_native_read_pending *native_pending(int create)
{
	struct task_struct *task = (void *)get_current_task_btf();
	return task_storage_get(&jnative_pending, task, 0,
		create ? BPF_LOCAL_STORAGE_GET_F_CREATE : 0);
}

FUNC_INLINE __u64 native_handle_value(__u64 handle)
{
	__u64 value = 0;
	if (handle)
		probe_read_user(&value, sizeof(value), (void *)handle);
	return value;
}

struct native_bytes_op {
	struct java_native_source_token *token;
	__u64 address;
	__u32 length;
	__u32 mismatch;
};

static long native_snapshot_chunk(__u32 index, void *data)
{
	struct native_bytes_op *op = data;
	__u32 position = index * JAVA_NATIVE_BYTE_CHUNK;
	if (op->mismatch || position >= op->length)
		return 1;
	__u32 count = op->length - position;
	if (count > JAVA_NATIVE_BYTE_CHUNK)
		count = JAVA_NATIVE_BYTE_CHUNK;
	/* Keep the helper length visibly unsigned and bounded to the verifier. */
	count &= 0x7f;
	if (!count || position >= JAVA_NATIVE_MAX_BYTES ||
	    count > JAVA_NATIVE_MAX_BYTES - position ||
	    op->address > ~0ULL - position - (count - 1)) {
		op->mismatch = 1;
		return 1;
	}
	__u8 chunk[JAVA_NATIVE_BYTE_CHUNK] = {};
	if (probe_read_user(chunk, count, (void *)(op->address + position))) {
		op->mismatch = 1;
		return 1;
	}
	for (__u32 i = 0; i < JAVA_NATIVE_BYTE_CHUNK; i++) {
		if (i < count) {
			/* Keep the map-value index mask in BPF, as in method scope. */
			__u32 byte_index = position + i;
			asm volatile("" : "+r"(byte_index));
			byte_index &= JAVA_NATIVE_MAX_BYTES - 1;
			op->token->bytes[byte_index] = chunk[i];
		}
	}
	return 0;
}

static long native_compare_chunk(__u32 index, void *data)
{
	struct native_bytes_op *op = data;
	__u32 position = index * JAVA_NATIVE_BYTE_CHUNK;
	if (op->mismatch || position >= op->length)
		return 1;
	__u32 count = op->length - position;
	if (count > JAVA_NATIVE_BYTE_CHUNK)
		count = JAVA_NATIVE_BYTE_CHUNK;
	count &= 0x7f;
	if (!count || count > JAVA_NATIVE_BYTE_CHUNK ||
	    position >= JAVA_NATIVE_MAX_BYTES ||
	    count > JAVA_NATIVE_MAX_BYTES - position ||
	    op->address > ~0ULL - position - (count - 1)) {
		op->mismatch = 1;
		return 1;
	}
	__u8 chunk[JAVA_NATIVE_BYTE_CHUNK] = {};
	if (probe_read_user(chunk, count, (void *)(op->address + position))) {
		op->mismatch = 1;
		return 1;
	}
	for (__u32 i = 0; i < JAVA_NATIVE_BYTE_CHUNK; i++) {
		if (i < count) {
			__u32 byte_index = position + i;
			asm volatile("" : "+r"(byte_index));
			byte_index &= JAVA_NATIVE_MAX_BYTES - 1;
			if (chunk[i] != op->token->bytes[byte_index])
				op->mismatch = 1;
		}
	}
	return op->mismatch ? 1 : 0;
}

FUNC_INLINE int native_copy_bytes(struct java_native_source_token *token,
						      __u64 address, __u32 length)
{
	if (!token || !address || !length || length > JAVA_NATIVE_MAX_BYTES)
		return 0;
	struct native_bytes_op op = {
		.token = token, .address = address, .length = length,
	};
	__u32 chunks = (length - 1) / JAVA_NATIVE_BYTE_CHUNK + 1;
	return loop(chunks, native_snapshot_chunk, &op, 0) == chunks &&
		!op.mismatch;
}

FUNC_INLINE int native_match_bytes(struct java_native_source_token *token,
						       __u64 address, __u32 length)
{
	if (!token || !address || !length || token->length != length ||
	    length > JAVA_NATIVE_MAX_BYTES)
		return 0;
	struct native_bytes_op op = {
		.token = token, .address = address, .length = length,
	};
	__u32 chunks = (length - 1) / JAVA_NATIVE_BYTE_CHUNK + 1;
	return loop(chunks, native_compare_chunk, &op, 0) == chunks &&
		!op.mismatch;
}

FUNC_INLINE struct java_native_inflate_pending *native_inflating(int create)
{
	struct task_struct *task = (void *)get_current_task_btf();
	return task_storage_get(&jnative_inflate, task, 0,
		create ? BPF_LOCAL_STORAGE_GET_F_CREATE : 0);
}

FUNC_INLINE struct java_native_define_pending *native_defining(int create)
{
	struct task_struct *task = (void *)get_current_task_btf();
	return task_storage_get(&jnative_define, task, 0,
		create ? BPF_LOCAL_STORAGE_GET_F_CREATE : 0);
}

FUNC_INLINE struct java_native_publication_pending *native_publication(int create)
{
	struct task_struct *task = (void *)get_current_task_btf();
	return task_storage_get(&jnative_publication, task, 0,
		create ? BPF_LOCAL_STORAGE_GET_F_CREATE : 0);
}

FUNC_INLINE struct java_native_layout_value *native_layout(__u32 tgid,
							 __u64 execution)
{
	struct java_native_owner_key key = {
		.tgid = tgid, .exec_ktime = execution,
	};
	struct java_native_layout_value *layout =
		map_lookup_elem(&jnative_layouts, &key);
	if (!layout || layout->version != JAVA_NATIVE_LAYOUT_VERSION ||
	    layout->parser_stream >= 4096 ||
	    layout->parser_loader >= 4096 ||
	    layout->parser_hidden >= 4096 ||
	    layout->stream_start >= 4096 ||
	    layout->stream_end >= 4096 ||
	    layout->klass_cld >= 4096 ||
	    layout->klass_constants >= 4096 ||
	    layout->cp_holder >= 4096 ||
	    layout->cld_loader >= 4096 ||
	    layout->oop_handle_object >= 4096 ||
	    layout->cld_loader + layout->oop_handle_object >= 4096 ||
	    layout->image_fd >= 4096 ||
	    layout->image_index_size >= 4096 ||
	    layout->image_file_size >= 4096 ||
	    layout->location_attributes >= 4096 ||
	    layout->attr_offset >= 16 ||
	    layout->attr_compressed >= 16 ||
	    layout->attr_uncompressed >= 16 ||
	    layout->attr_offset == layout->attr_compressed ||
	    layout->attr_offset == layout->attr_uncompressed ||
	    layout->attr_compressed == layout->attr_uncompressed)
		return 0;
	return layout;
}

FUNC_INLINE int native_user_u64(__u64 base, __u32 offset, __u64 *value)
{
	if (!base || base > ~0ULL - offset)
		return 0;
	return !probe_read_user(value, sizeof(*value), (void *)(base + offset));
}

FUNC_INLINE int native_user_u8(__u64 base, __u32 offset, __u8 *value)
{
	if (!base || base > ~0ULL - offset)
		return 0;
	return !probe_read_user(value, sizeof(*value), (void *)(base + offset));
}

FUNC_INLINE struct java_native_source_token *native_definition_source(
		struct java_native_define_pending *pending)
{
	struct java_native_array_key key = {
		.tgid = get_current_pid_tgid() >> 32,
		.exec_ktime = pending->exec_ktime,
		.object = pending->array,
	};
	struct java_native_source_token *source =
		map_lookup_elem(&jnative_arrays, &key);
	if (!source || source->invalid ||
	    source->epoch != pending->epoch ||
	    source->sequence != pending->source_sequence ||
	    source->length != pending->length ||
	    source->backing_role != JAVA_SOURCE_ROLE_LOWER ||
	    !source->backing_inode || !source->backing_dev ||
	    !source->backing_calls ||
	    (source->source_mode != JAVA_NATIVE_SOURCE_STORED &&
	     source->source_mode != JAVA_NATIVE_SOURCE_DEFLATED))
		return 0;
	return source;
}

FUNC_INLINE void native_poison_definition(struct java_native_define_pending *pending)
{
	pending->invalid = 1;
	if (!pending->loader_id || !pending->generation)
		return;
	struct java_jvmti_source_key key = {
		.tgid = get_current_pid_tgid() >> 32,
		.exec_ktime = pending->exec_ktime,
		.loader_id = pending->loader_id,
		.generation = pending->generation,
	};
	struct java_jvmti_source_value *proof =
		map_lookup_elem(&jclass_srcproof, &key);
	if (proof)
		proof->invalid = 1;
}

FUNC_INLINE struct java_native_publication_pending *native_publication_scope(
	struct java_native_define_pending *pending)
{
	if (!pending || pending->invalid || pending->depth != 1)
		return 0;
	struct java_native_publication_pending *publication =
		native_publication(0);
	__u64 execution = 0;
	struct java_native_owner_value *owner =
		native_owner(get_current_pid_tgid() >> 32, &execution);
	if (!publication || publication->invalid || !owner ||
	    execution != pending->exec_ktime ||
	    publication->exec_ktime != execution ||
	    owner->epoch != pending->epoch ||
	    publication->epoch != owner->epoch) {
		native_poison_definition(pending);
		return 0;
	}
	return publication;
}

/* JNI arguments: env, this, zstream, input array/off/len, output
 * array/off/len. x86-64 passes the last three on the user stack; arm64
 * passes output array/off in x6/x7 and output length at SP. The loader
 * must validate the exact binary and symbol before attaching this probe.
 */
SEC("uprobe/java_native_inflate_enter")
int java_native_inflate_enter(struct pt_regs *ctx)
{
	__u32 tgid = get_current_pid_tgid() >> 32;
	__u64 execution = 0;
	struct java_native_owner_value *owner = native_owner(tgid, &execution);
	if (!owner)
		return 0;
	struct java_native_inflate_pending *pending = native_inflating(1);
	if (!pending)
		return 0;
	if (pending->depth) {
		pending->invalid = 1;
		pending->depth++;
		return 0;
	}
	memset(pending, 0, sizeof(*pending));
	pending->depth = 1;
	pending->exec_ktime = execution;
	pending->epoch = owner->epoch;
	__u64 input_handle = PT_REGS_PARM4(ctx);
	__u64 output_handle = 0, output_off = 0, output_len = 0;
	#ifdef __TARGET_ARCH_arm64
	output_handle = PT_REGS_PARM7(ctx);
	output_off = PT_REGS_PARM8(ctx);
	if (probe_read_user(&output_len, sizeof(output_len),
			    (void *)PT_REGS_SP(ctx))) {
	#else
	__u64 stack = PT_REGS_SP(ctx);
	if (stack > ~0ULL - 24 ||
	    probe_read_user(&output_handle, sizeof(output_handle),
			    (void *)(stack + 8)) ||
	    probe_read_user(&output_off, sizeof(output_off),
			    (void *)(stack + 16)) ||
	    probe_read_user(&output_len, sizeof(output_len),
			    (void *)(stack + 24))) {
	#endif
		pending->invalid = 1;
		return 0;
	}
	pending->input_array = native_handle_value(input_handle);
	pending->output_array = native_handle_value(output_handle);
	pending->input_len = (__u32)PT_REGS_PARM6(ctx);
	pending->output_len = (__u32)output_len;
	native_debug_emit(execution, pending->output_array,
			  JAVA_NATIVE_DIAG_INFLATE_ENTER);
	if (!pending->input_array || !pending->output_array ||
	    pending->input_array == pending->output_array ||
	    (__u32)PT_REGS_PARM5(ctx) != 0 || (__u32)output_off != 0 ||
	    !pending->input_len || !pending->output_len ||
	    pending->input_len > JAVA_NATIVE_MAX_BYTES ||
	    pending->output_len > JAVA_NATIVE_MAX_BYTES) {
		native_debug_emit(execution, pending->output_array,
				  JAVA_NATIVE_DIAG_INFLATE_ARGUMENTS);
		pending->invalid = 1;
		return 0;
	}
	struct java_native_array_key input = {
		.tgid = tgid, .exec_ktime = execution,
		.object = pending->input_array,
	};
	struct java_native_array_key output = {
		.tgid = tgid, .exec_ktime = execution,
		.object = pending->output_array,
	};
	map_delete_elem(&jnative_arrays, &output);
	struct java_native_source_token *source =
		map_lookup_elem(&jnative_arrays, &input);
	if (!source || source->invalid || source->epoch != owner->epoch ||
	    !source->sequence || !source->backing_inode ||
	    !source->backing_dev || !source->backing_calls ||
	    source->backing_role != JAVA_SOURCE_ROLE_LOWER ||
	    source->source_mode != JAVA_NATIVE_SOURCE_STORED ||
	    source->offset != 0 || source->length != pending->input_len) {
		native_debug_emit(execution, pending->output_array,
				  JAVA_NATIVE_DIAG_INFLATE_NO_SOURCE);
		pending->invalid = 1;
		return 0;
	}
	pending->source_sequence = source->sequence;
	pending->stage = 1;
	native_debug_emit(execution, pending->output_array,
			  JAVA_NATIVE_DIAG_INFLATE_SOURCE);
	return 0;
}

SEC("uprobe/java_native_get_critical_enter")
int java_native_get_critical_enter(struct pt_regs *ctx)
{
	struct java_native_inflate_pending *pending = native_inflating(0);
	if (!pending || !pending->depth || pending->invalid)
		return 0;
	__u64 array = native_handle_value(PT_REGS_PARM2(ctx));
	if (pending->stage == 1 && array == pending->input_array)
		pending->stage = 2;
	else if (pending->stage == 3 && array == pending->output_array)
		pending->stage = 4;
	else
		pending->invalid = 1;
	return 0;
}

SEC("uretprobe/java_native_get_critical_return")
int java_native_get_critical_return(struct pt_regs *ctx)
{
	struct java_native_inflate_pending *pending = native_inflating(0);
	if (!pending || !pending->depth || pending->invalid)
		return 0;
	__u64 pointer = PT_REGS_RC(ctx);
	if (!pointer) {
		pending->invalid = 1;
		return 0;
	}
	if (pending->stage == 2) {
		struct java_native_array_key input = {
			.tgid = get_current_pid_tgid() >> 32,
			.exec_ktime = pending->exec_ktime,
			.object = pending->input_array,
		};
		struct java_native_source_token *source =
			map_lookup_elem(&jnative_arrays, &input);
		if (!source || source->invalid ||
		    source->epoch != pending->epoch ||
		    source->sequence != pending->source_sequence ||
		    !native_match_bytes(source, pointer, pending->input_len)) {
			pending->invalid = 1;
			return 0;
		}
		pending->input_ptr = pointer;
		pending->stage = 3;
	} else if (pending->stage == 4) {
		pending->output_ptr = pointer;
		pending->stage = 5;
	} else {
		pending->invalid = 1;
	}
	return 0;
}

SEC("uprobe/java_native_release_critical_enter")
int java_native_release_critical_enter(struct pt_regs *ctx)
{
	struct java_native_inflate_pending *pending = native_inflating(0);
	if (!pending || !pending->depth || pending->invalid)
		return 0;
	__u64 array = native_handle_value(PT_REGS_PARM2(ctx));
	__u64 pointer = PT_REGS_PARM3(ctx);
	if (pending->stage == 5 && array == pending->output_array &&
	    pointer == pending->output_ptr) {
		__u64 tid = get_current_pid_tgid();
		struct java_native_source_token *output =
			map_lookup_elem(&jnative_scratch, &tid);
		if (!output) {
			if (map_update_elem(&jnative_scratch, &tid,
					    &empty_native_token, BPF_NOEXIST)) {
				pending->invalid = 1;
				return 0;
			}
			output = map_lookup_elem(&jnative_scratch, &tid);
		}
		if (!output || !native_copy_bytes(output, pointer,
						     pending->output_len)) {
			pending->invalid = 1;
			return 0;
		}
		pending->stage = 6;
	} else if (pending->stage == 7 &&
		   array == pending->input_array && pointer == pending->input_ptr) {
		struct java_native_array_key input = {
			.tgid = get_current_pid_tgid() >> 32,
			.exec_ktime = pending->exec_ktime,
			.object = pending->input_array,
		};
		struct java_native_source_token *source =
			map_lookup_elem(&jnative_arrays, &input);
		if (!source || source->invalid ||
		    source->epoch != pending->epoch ||
		    source->sequence != pending->source_sequence ||
		    !native_match_bytes(source, pointer, pending->input_len)) {
			pending->invalid = 1;
			return 0;
		}
		pending->stage = 8;
	} else {
		pending->invalid = 1;
	}
	return 0;
}

SEC("uretprobe/java_native_release_critical_return")
int java_native_release_critical_return(struct pt_regs *ctx)
{
	(void)ctx;
	struct java_native_inflate_pending *pending = native_inflating(0);
	if (!pending || !pending->depth || pending->invalid)
		return 0;
	if (pending->stage == 6)
		pending->stage = 7;
	else if (pending->stage == 8)
		pending->stage = 9;
	else
		pending->invalid = 1;
	return 0;
}

SEC("uretprobe/java_native_inflate_return")
int java_native_inflate_return(struct pt_regs *ctx)
{
	struct java_native_inflate_pending *pending = native_inflating(0);
	if (!pending || !pending->depth)
		return 0;
	if (pending->depth != 1) {
		pending->depth--;
		return 0;
	}
	__u64 result = PT_REGS_RC(ctx);
	__u32 input_used = result & ((1ULL << 31) - 1);
	__u32 output_used = (result >> 31) & ((1ULL << 31) - 1);
	__u64 execution = 0;
	__u32 tgid = get_current_pid_tgid() >> 32;
	struct java_native_owner_value *owner = native_owner(tgid, &execution);
	struct java_native_array_key input = {
		.tgid = tgid, .exec_ktime = pending->exec_ktime,
		.object = pending->input_array,
	};
	struct java_native_array_key output = {
		.tgid = tgid, .exec_ktime = pending->exec_ktime,
		.object = pending->output_array,
	};
	struct java_native_source_token *source =
		map_lookup_elem(&jnative_arrays, &input);
	__u64 tid = get_current_pid_tgid();
	struct java_native_source_token *decoded =
		map_lookup_elem(&jnative_scratch, &tid);
	if (!pending->invalid && pending->stage == 9 && owner &&
	    execution == pending->exec_ktime &&
	    owner->epoch == pending->epoch && source && decoded &&
	    source->epoch == pending->epoch && !source->invalid &&
	    source->sequence == pending->source_sequence &&
	    input_used == pending->input_len && output_used &&
	    output_used <= pending->output_len &&
	    (result & (1ULL << 62)) && !(result & (1ULL << 63))) {
		decoded->epoch = owner->epoch;
		__u64 sequence = native_next_sequence(owner, execution);
		if (sequence) {
			decoded->sequence = sequence;
			decoded->backing_inode = source->backing_inode;
			decoded->backing_dev = source->backing_dev;
			decoded->backing_calls = source->backing_calls;
			decoded->backing_role = source->backing_role;
			decoded->length = output_used;
			decoded->offset = 0;
			decoded->source_mode = JAVA_NATIVE_SOURCE_DEFLATED;
			decoded->invalid = 0;
			if (map_update_elem(&jnative_arrays, &output,
					    decoded, BPF_ANY))
				owner->invalid = 1;
			else
				native_debug_emit(execution, pending->output_array,
						  JAVA_NATIVE_DIAG_INFLATE_OUTPUT);
	}
	} else {
		native_debug_emit(pending->exec_ktime,
				  pending->output_array,
				  JAVA_NATIVE_DIAG_INFLATE_RETURN_MISS);
	}
	map_delete_elem(&jnative_scratch, &tid);
	pending->depth = 0;
	pending->stage = 0;
	return 0;
}

/* Diagnostic only: record an actual JVM_ArrayCopy whose source already has
 * a bounded read token. No destination token or class trust is created here.
 * This uprobe is attached only for the opt-in debug run.
 */
SEC("uprobe/java_native_copy_observe")
int java_native_copy_observe(struct pt_regs *ctx)
{
	if (!JAVA_NATIVE_DEBUG)
		return 0;
	__u64 execution = 0;
	struct java_native_owner_value *owner = native_owner(
		get_current_pid_tgid() >> 32, &execution);
	if (!owner)
		return 0;
	__u64 source_array = native_handle_value(PT_REGS_PARM3(ctx));
	__u64 dest_array = native_handle_value(PT_REGS_PARM5(ctx));
	if (!source_array || !dest_array || source_array == dest_array)
		return 0;
	struct java_native_array_key key = {
		.tgid = get_current_pid_tgid() >> 32,
		.exec_ktime = execution,
		.object = source_array,
	};
	struct java_native_source_token *source =
		map_lookup_elem(&jnative_arrays, &key);
	if (!source || source->invalid || source->epoch != owner->epoch)
		return 0;
	native_debug_emit(execution, source_array,
			  JAVA_NATIVE_DIAG_COPY_SOURCE);
	native_debug_emit(execution, dest_array,
			  JAVA_NATIVE_DIAG_COPY_DEST);
	return 0;
}

/* JDK21 ClassLoader.defineClass1 takes the array in argument register 5,
 * offset in register 6, and length as argument 7. The seventh argument is
 * at SP+8 on x86-64 and in x6 on arm64. This hook is installed only for
 * the exact checked libjava BuildID and symbol.
 */
SEC("uprobe/java_native_define_enter")
int java_native_define_enter(struct pt_regs *ctx)
{
	__u32 tgid = get_current_pid_tgid() >> 32;
	__u64 execution = 0;
	struct java_native_owner_value *owner = native_owner(tgid, &execution);
	if (!owner)
		return 0;
	struct java_native_define_pending *pending = native_defining(1);
	if (!pending)
		return 0;
	if (pending->depth) {
		native_poison_definition(pending);
		pending->depth++;
		return 0;
	}
	memset(pending, 0, sizeof(*pending));
	pending->depth = 1;
	pending->exec_ktime = execution;
	pending->epoch = owner->epoch;
	__u64 length = 0;
	#ifdef __TARGET_ARCH_arm64
	length = PT_REGS_PARM7(ctx);
	#else
	__u64 stack = PT_REGS_SP(ctx);
	if (stack > ~0ULL - 8 ||
	    probe_read_user(&length, sizeof(length), (void *)(stack + 8))) {
		native_poison_definition(pending);
		return 0;
	}
	#endif
	pending->array = native_handle_value(PT_REGS_PARM5(ctx));
	pending->length = (__u32)length;
	/* key is the JNI byte-array identity for ordinary JAR definitions. */
	native_debug_emit(execution, pending->array, 60);
	if (!pending->array || (__u32)PT_REGS_PARM6(ctx) != 0 ||
	    !pending->length || pending->length > JAVA_NATIVE_MAX_BYTES) {
		native_poison_definition(pending);
		return 0;
	}
	struct java_native_array_key key = {
		.tgid = tgid, .exec_ktime = execution,
		.object = pending->array,
	};
	struct java_native_source_token *source =
		map_lookup_elem(&jnative_arrays, &key);
	if (!source) {
		native_debug_emit(execution, pending->array, 61);
		native_poison_definition(pending);
		return 0;
	}
	if (source->invalid || source->epoch != owner->epoch ||
	    !source->sequence || source->length != pending->length ||
	    source->offset != 0 ||
	    source->backing_role != JAVA_SOURCE_ROLE_LOWER ||
	    !source->backing_inode || !source->backing_dev ||
	    !source->backing_calls ||
	    (source->source_mode != JAVA_NATIVE_SOURCE_STORED &&
	     source->source_mode != JAVA_NATIVE_SOURCE_DEFLATED)) {
		native_debug_emit(execution, pending->array, 62);
		native_poison_definition(pending);
		return 0;
	}
	pending->source_sequence = source->sequence;
	pending->stage = 1;
	native_debug_emit(execution, pending->array, 63);
	return 0;
}

SEC("uprobe/java_native_get_bytes_enter")
int java_native_get_bytes_enter(struct pt_regs *ctx)
{
	struct java_native_define_pending *pending = native_defining(0);
	if (!pending || !pending->depth || pending->invalid)
		return 0;
	if (pending->stage != 1 ||
	    native_handle_value(PT_REGS_PARM2(ctx)) != pending->array ||
	    (__u32)PT_REGS_PARM3(ctx) != 0 ||
	    (__u32)PT_REGS_PARM4(ctx) != pending->length ||
	    !PT_REGS_PARM5(ctx)) {
		native_poison_definition(pending);
		return 0;
	}
	pending->body = PT_REGS_PARM5(ctx);
	pending->stage = 2;
	return 0;
}

SEC("uretprobe/java_native_get_bytes_return")
int java_native_get_bytes_return(struct pt_regs *ctx)
{
	(void)ctx;
	struct java_native_define_pending *pending = native_defining(0);
	if (!pending || !pending->depth || pending->invalid)
		return 0;
	__u64 execution = 0;
	struct java_native_owner_value *owner =
		native_owner(get_current_pid_tgid() >> 32, &execution);
	struct java_native_source_token *source =
		native_definition_source(pending);
	if (pending->stage != 2 || !source || !owner ||
	    execution != pending->exec_ktime ||
	    owner->epoch != pending->epoch ||
	    !native_match_bytes(source, pending->body, pending->length)) {
		native_poison_definition(pending);
		return 0;
	}
	pending->stage = 3;
	return 0;
}

SEC("uprobe/java_native_jvm_define_enter")
int java_native_jvm_define_enter(struct pt_regs *ctx)
{
	struct java_native_define_pending *pending = native_defining(0);
	if (!pending || !pending->depth || pending->invalid)
		return 0;
	struct java_native_source_token *source =
		native_definition_source(pending);
	if (pending->stage != 3 || !source ||
	    PT_REGS_PARM4(ctx) != pending->body ||
	    (__u32)PT_REGS_PARM5(ctx) != pending->length ||
	    !native_match_bytes(source, pending->body, pending->length)) {
		native_poison_definition(pending);
		return 0;
	}
	__u32 tgid = get_current_pid_tgid() >> 32;
	struct java_native_layout_value *layout =
		native_layout(tgid, pending->exec_ktime);
	struct java_native_publication_pending *publication =
		native_publication(1);
	if (!layout || !publication) {
		native_poison_definition(pending);
		return 0;
	}
	memset(publication, 0, sizeof(*publication));
	publication->exec_ktime = pending->exec_ktime;
	publication->epoch = pending->epoch;
	pending->loader_object = native_handle_value(PT_REGS_PARM3(ctx));
	pending->stage = 4;
	return 0;
}

/* The exact agent marker supplies loader/generation and the bytes actually
 * presented to JVMTI. This writes only partial evidence: parser, factory,
 * dictionary and ClassPrepare must still join before positive trust.
 */
SEC("uprobe/java_native_class_bytes")
int java_native_class_bytes(struct pt_regs *ctx)
{
	struct java_native_define_pending *pending = native_defining(0);
	if (!pending || !pending->depth || pending->invalid)
		return 0;
	__u64 execution = 0;
	struct java_native_owner_value *owner =
		native_owner(get_current_pid_tgid() >> 32, &execution);
	struct java_native_source_token *source =
		native_definition_source(pending);
	__u64 loader = PT_REGS_PARM2(ctx);
	__u64 generation = PT_REGS_PARM3(ctx);
	__u64 kind_and_ns_tid = PT_REGS_PARM4(ctx);
	__u64 bytes = PT_REGS_PARM5(ctx);
	__u32 length = (__u32)PT_REGS_PARM6(ctx);
	__u32 marker = (__u32)PT_REGS_PARM1(ctx);
	if (!owner || !source || execution != pending->exec_ktime ||
	    owner->epoch != pending->epoch || !generation ||
	    !((__u32)(kind_and_ns_tid >> 32)) ||
	    (__u32)kind_and_ns_tid != 1 || !bytes || !length ||
	    length > JAVA_NATIVE_MAX_BYTES) {
		native_poison_definition(pending);
		return 0;
	}
	struct java_jvmti_source_key key = {
		.tgid = get_current_pid_tgid() >> 32,
		.exec_ktime = execution,
		.loader_id = loader,
		.generation = generation,
	};
	if (marker == JAVA_CLASS_STAGE_CALLBACK && pending->stage == 4 &&
	    length == pending->length &&
	    native_match_bytes(source, bytes, length)) {
		pending->loader_id = loader;
		pending->generation = generation;
		pending->callback_bytes = bytes;
		struct java_jvmti_source_value proof = {
			.attempt = pending->body,
			.source_sequence = source->sequence,
			.backing_inode = source->backing_inode,
			.backing_dev = source->backing_dev,
			.source_length = length,
			.backing_reads = source->backing_calls,
			.backing_role = source->backing_role,
			.source_mode = source->source_mode,
			.proof_flags = JAVA_JVMTI_PROOF_READ |
				JAVA_JVMTI_PROOF_CALLBACK,
		};
		if (source->source_mode == JAVA_NATIVE_SOURCE_DEFLATED)
			proof.proof_flags |= JAVA_JVMTI_PROOF_DECODE;
		if (map_update_elem(&jclass_srcproof, &key, &proof,
				    BPF_NOEXIST)) {
			native_poison_definition(pending);
			return 0;
		}
		pending->stage = 5;
		return 0;
	}
	if (marker == JAVA_CLASS_STAGE_SUBMITTED && pending->stage == 5 &&
	    loader == pending->loader_id &&
	    generation == pending->generation) {
		struct java_jvmti_source_value *proof =
			map_lookup_elem(&jclass_srcproof, &key);
		if (!proof || proof->invalid ||
		    proof->attempt != pending->body ||
		    proof->source_sequence != source->sequence) {
			native_poison_definition(pending);
			return 0;
		}
		proof->final_length = length;
		proof->proof_flags |= JAVA_JVMTI_PROOF_SUBMITTED;
		if (!native_match_bytes(source, bytes, length)) {
			struct java_native_source_token *output =
				map_lookup_elem(&jnative_outputs, &key);
			if (!pending->transform_applied ||
			    bytes != pending->transform_output ||
			    length != pending->transform_length ||
			    !output || output->invalid ||
			    output->epoch != pending->epoch ||
			    output->sequence != source->sequence ||
			    output->length != length ||
			    !native_match_bytes(output, bytes, length)) {
				native_poison_definition(pending);
				return 0;
			}
			proof->proof_flags |= JAVA_JVMTI_PROOF_TRANSFORM;
		} else if (pending->transform_applied) {
			native_poison_definition(pending);
			return 0;
		}
		pending->stage = 6;
		return 0;
	}
	native_poison_definition(pending);
	return 0;
}

/* The agent reports a successful own transformation, not merely a changed
 * submitted pointer. Bind both sides to the already proven callback and one
 * class generation. The parser must still consume these exact output bytes.
 */
SEC("uprobe/java_native_transform")
int java_native_transform(struct pt_regs *ctx)
{
	struct java_native_define_pending *pending = native_defining(0);
	if (!pending || !pending->depth || pending->invalid)
		return 0;
	struct java_native_source_token *source =
		native_definition_source(pending);
	__u64 loader = PT_REGS_PARM1(ctx), generation = PT_REGS_PARM2(ctx);
	__u64 input = PT_REGS_PARM3(ctx), output = PT_REGS_PARM5(ctx);
	__u32 input_len = (__u32)PT_REGS_PARM4(ctx);
	__u32 output_len = (__u32)PT_REGS_PARM6(ctx);
	if (!source || pending->stage != 5 || pending->transform_applied ||
	    loader != pending->loader_id || generation != pending->generation ||
	    !input || input != pending->callback_bytes ||
	    input_len != pending->length ||
	    !native_match_bytes(source, input, input_len) ||
	    !output || output == input || !output_len ||
	    output_len > JAVA_NATIVE_MAX_BYTES) {
		native_poison_definition(pending);
		return 0;
	}
	struct java_jvmti_source_key key = {
		.tgid = get_current_pid_tgid() >> 32,
		.exec_ktime = pending->exec_ktime,
		.loader_id = loader,
		.generation = generation,
	};
	if (map_update_elem(&jnative_outputs, &key,
			    &empty_native_token, BPF_NOEXIST)) {
		native_poison_definition(pending);
		return 0;
	}
	struct java_native_source_token *final =
		map_lookup_elem(&jnative_outputs, &key);
	if (!final || !native_copy_bytes(final, output, output_len)) {
		native_poison_definition(pending);
		return 0;
	}
	final->epoch = pending->epoch;
	final->sequence = source->sequence;
	final->length = output_len;
	pending->transform_output = output;
	pending->transform_length = output_len;
	pending->transform_applied = 1;
	return 0;
}

/* KlassFactory enters with the same original ClassFileStream and defining
 * loader as this JNI definition. A changed stream or unrelated nested factory
 * leaves the class unknown.
 */
SEC("uprobe/java_native_factory_enter")
int java_native_factory_enter(struct pt_regs *ctx)
{
	struct java_native_define_pending *pending = native_defining(0);
	struct java_native_publication_pending *publication =
		native_publication_scope(pending);
	if (!publication)
		return 0;
	if (pending->stage != 4 || publication->factory_depth ||
	    publication->factory_done) {
		publication->invalid = 1;
		native_poison_definition(pending);
		return 0;
	}
	publication->factory_depth = 1;
	struct java_native_layout_value *layout = native_layout(
		get_current_pid_tgid() >> 32, pending->exec_ktime);
	__u64 stream = PT_REGS_PARM1(ctx), cld = PT_REGS_PARM3(ctx);
	__u64 start = 0, end = 0, loader_slot = 0, loader = 0;
	if (!layout || !native_user_u64(stream, layout->stream_start, &start) ||
	    !native_user_u64(stream, layout->stream_end, &end) ||
	    !native_user_u64(cld, layout->cld_loader +
		layout->oop_handle_object, &loader_slot) ||
	    (loader_slot && !native_user_u64(loader_slot, 0, &loader)) ||
	    start != pending->body || end <= start ||
	    end - start != pending->length ||
	    loader != pending->loader_object) {
		publication->invalid = 1;
		native_poison_definition(pending);
		return 0;
	}
	publication->factory_stream = stream;
	publication->factory_cld = cld;
	return 0;
}

SEC("uretprobe/java_native_factory_return")
int java_native_factory_return(struct pt_regs *ctx)
{
	struct java_native_define_pending *pending = native_defining(0);
	struct java_native_publication_pending *publication =
		native_publication(0);
	if (!publication || !publication->factory_depth)
		return 0;
	publication->factory_depth = 0;
	if (!pending || pending->invalid || publication->invalid)
		return 0;
	if (pending->stage != 6 || !publication->parser_done ||
	    !publication->klass || PT_REGS_RC(ctx) != publication->klass) {
		publication->invalid = 1;
		native_poison_definition(pending);
		return 0;
	}
	struct java_jvmti_source_key key = {
		.tgid = get_current_pid_tgid() >> 32,
		.exec_ktime = pending->exec_ktime,
		.loader_id = pending->loader_id,
		.generation = pending->generation,
	};
	struct java_jvmti_source_value *proof =
		map_lookup_elem(&jclass_srcproof, &key);
	if (!proof || proof->invalid ||
	    proof->klass != publication->klass ||
	    !(proof->proof_flags & JAVA_JVMTI_PROOF_PARSER)) {
		publication->invalid = 1;
		native_poison_definition(pending);
		return 0;
	}
	proof->proof_flags |= JAVA_JVMTI_PROOF_FACTORY;
	publication->factory_done = 1;
	return 0;
}

SEC("uprobe/java_native_parser_enter")
int java_native_parser_enter(struct pt_regs *ctx)
{
	struct java_native_define_pending *pending = native_defining(0);
	struct java_native_publication_pending *publication =
		native_publication_scope(pending);
	if (!publication)
		return 0;
	if (pending->stage != 6 || publication->factory_depth != 1 ||
	    publication->parser_depth || publication->parser_done ||
	    !PT_REGS_PARM1(ctx)) {
		publication->invalid = 1;
		native_poison_definition(pending);
		return 0;
	}
	publication->parser_depth = 1;
	publication->parser = PT_REGS_PARM1(ctx);
	return 0;
}

SEC("uretprobe/java_native_parser_return")
int java_native_parser_return(struct pt_regs *ctx)
{
	struct java_native_define_pending *pending = native_defining(0);
	struct java_native_publication_pending *publication =
		native_publication(0);
	if (!publication || !publication->parser_depth)
		return 0;
	publication->parser_depth = 0;
	if (!pending || pending->invalid || publication->invalid)
		return 0;
	struct java_native_layout_value *layout = native_layout(
		get_current_pid_tgid() >> 32, pending->exec_ktime);
	struct java_native_source_token *source =
		native_definition_source(pending);
	struct java_jvmti_source_key key = {
		.tgid = get_current_pid_tgid() >> 32,
		.exec_ktime = pending->exec_ktime,
		.loader_id = pending->loader_id,
		.generation = pending->generation,
	};
	struct java_jvmti_source_value *proof =
		map_lookup_elem(&jclass_srcproof, &key);
	struct java_native_source_token *output =
		map_lookup_elem(&jnative_outputs, &key);
	__u64 klass = PT_REGS_RC(ctx), stream = 0, cld = 0;
	__u64 start = 0, end = 0, klass_cld = 0, pool = 0, holder = 0;
	__u8 hidden = 1;
	if (!layout || !source || !proof || proof->invalid ||
	    pending->stage != 6 || publication->factory_depth != 1 ||
	    !klass || !publication->parser ||
	    !(proof->proof_flags & JAVA_JVMTI_PROOF_SUBMITTED) ||
	    !native_user_u64(publication->parser, layout->parser_stream, &stream) ||
	    !native_user_u64(publication->parser, layout->parser_loader, &cld) ||
	    !native_user_u8(publication->parser, layout->parser_hidden,
		&hidden) ||
	    hidden || stream != publication->factory_stream ||
	    cld != publication->factory_cld ||
	    !native_user_u64(stream, layout->stream_start, &start) ||
	    !native_user_u64(stream, layout->stream_end, &end) ||
	    end <= start || end - start != proof->final_length ||
	    ((proof->proof_flags & JAVA_JVMTI_PROOF_TRANSFORM) ?
	     (!output || output->invalid ||
	      output->epoch != pending->epoch ||
	      output->sequence != source->sequence ||
	      output->length != proof->final_length ||
	      !native_match_bytes(output, start, proof->final_length)) :
	     (proof->final_length != source->length ||
	      !native_match_bytes(source, start, proof->final_length))) ||
	    !native_user_u64(klass, layout->klass_cld, &klass_cld) ||
	    klass_cld != cld ||
	    !native_user_u64(klass, layout->klass_constants, &pool) ||
	    !native_user_u64(pool, layout->cp_holder, &holder) ||
	    !pool || holder != klass) {
		publication->invalid = 1;
		native_poison_definition(pending);
		return 0;
	}
	proof->klass = klass;
	proof->constant_pool = pool;
	proof->proof_flags |= JAVA_JVMTI_PROOF_PARSER;
	if (proof->proof_flags & JAVA_JVMTI_PROOF_TRANSFORM)
		proof->proof_flags |= JAVA_JVMTI_PROOF_AGENT_OUTPUT;
	publication->klass = klass;
	publication->constant_pool = pool;
	publication->parser_done = 1;
	return 0;
}

/* The defining-loader dictionary call is distinct from later initiating
 * loader entries for an already existing class. Record the call now, but do
 * not complete positive proof until the enclosing native definition succeeds.
 */
SEC("uprobe/java_native_dictionary_enter")
int java_native_dictionary_enter(struct pt_regs *ctx)
{
	struct java_native_define_pending *pending = native_defining(0);
	struct java_native_publication_pending *publication =
		native_publication_scope(pending);
	if (!publication)
		return 0;
	__u64 klass = PT_REGS_PARM2(ctx);
	__u64 cld = PT_REGS_PARM3(ctx);
	if (pending->stage != 6 || !publication->parser_done ||
	    publication->dictionary_depth || publication->dictionary_done ||
	    !klass || klass != publication->klass ||
	    !cld || cld != publication->factory_cld) {
		publication->invalid = 1;
		native_poison_definition(pending);
		return 0;
	}
	publication->dictionary_depth = 1;
	publication->dictionary_klass = klass;
	return 0;
}

SEC("uretprobe/java_native_dictionary_return")
int java_native_dictionary_return(struct pt_regs *ctx)
{
	(void)ctx;
	struct java_native_define_pending *pending = native_defining(0);
	struct java_native_publication_pending *publication =
		native_publication(0);
	if (!publication || !publication->dictionary_depth)
		return 0;
	publication->dictionary_depth = 0;
	if (!pending || pending->invalid || publication->invalid)
		return 0;
	if (pending->stage != 6 ||
	    publication->dictionary_klass != publication->klass) {
		publication->invalid = 1;
		native_poison_definition(pending);
		return 0;
	}
	publication->dictionary_done = 1;
	return 0;
}

SEC("uretprobe/java_native_jvm_define_return")
int java_native_jvm_define_return(struct pt_regs *ctx)
{
	struct java_native_define_pending *pending = native_defining(0);
	if (!pending || !pending->depth || pending->invalid)
		return 0;
	struct java_native_publication_pending *publication =
		native_publication_scope(pending);
	if (!publication || pending->stage != 6 || !PT_REGS_RC(ctx) ||
	    !publication->parser_done || !publication->factory_done ||
	    !publication->dictionary_done || publication->factory_depth ||
	    publication->parser_depth || publication->dictionary_depth) {
		native_poison_definition(pending);
		return 0;
	}
	struct java_jvmti_source_key key = {
		.tgid = get_current_pid_tgid() >> 32,
		.exec_ktime = pending->exec_ktime,
		.loader_id = pending->loader_id,
		.generation = pending->generation,
	};
	struct java_jvmti_source_value *proof =
		map_lookup_elem(&jclass_srcproof, &key);
	if (!proof || proof->invalid || !publication->klass ||
	    proof->klass != publication->klass ||
	    proof->constant_pool != publication->constant_pool ||
	    !(proof->proof_flags & JAVA_JVMTI_PROOF_PARSER) ||
	    !(proof->proof_flags & JAVA_JVMTI_PROOF_FACTORY)) {
		native_poison_definition(pending);
		return 0;
	}
	pending->stage = 7;
	return 0;
}

SEC("uretprobe/java_native_define_return")
int java_native_define_return(struct pt_regs *ctx)
{
	struct java_native_define_pending *pending = native_defining(0);
	if (!pending || !pending->depth)
		return 0;
	if (pending->depth != 1) {
		pending->depth--;
		return 0;
	}
	if (pending->stage != 7 || !PT_REGS_RC(ctx)) {
		native_poison_definition(pending);
	} else {
		struct java_jvmti_source_key key = {
			.tgid = get_current_pid_tgid() >> 32,
			.exec_ktime = pending->exec_ktime,
			.loader_id = pending->loader_id,
			.generation = pending->generation,
		};
		struct java_jvmti_source_value *proof =
			map_lookup_elem(&jclass_srcproof, &key);
		if (!proof || proof->invalid || !proof->klass ||
		    !proof->constant_pool ||
		    !(proof->proof_flags & JAVA_JVMTI_PROOF_PARSER) ||
		    !(proof->proof_flags & JAVA_JVMTI_PROOF_FACTORY))
			native_poison_definition(pending);
		else
			proof->proof_flags |= JAVA_JVMTI_PROOF_DICTIONARY;
	}
	pending->depth = 0;
	pending->stage = 0;
	return 0;
}

SEC("uprobe/java_native_raf_enter")
int java_native_raf_enter(struct pt_regs *ctx)
{
	__u32 tgid = get_current_pid_tgid() >> 32;
	__u64 execution = 0;
	struct java_native_owner_value *owner = native_owner(tgid, &execution);
	if (!owner)
		return 0;
	struct java_native_read_pending *pending = native_pending(1);
	if (!pending)
		return 0;
	if (pending->depth) {
		pending->invalid = 1;
		pending->depth++;
		return 0;
	}
	memset(pending, 0, sizeof(*pending));
	pending->depth = 1;
	pending->exec_ktime = execution;
	pending->epoch = owner->epoch;
	pending->raf_handle = PT_REGS_PARM3(ctx);
	pending->raf_array = native_handle_value(pending->raf_handle);
	pending->raf_offset = (__u32)PT_REGS_PARM4(ctx);
	pending->raf_length = (__u32)PT_REGS_PARM5(ctx);
	/* key is the JNI array identity for the Java read scope. */
	native_debug_emit(execution, pending->raf_array, 50);
	if (!pending->raf_array || !pending->raf_length ||
	    pending->raf_length > JAVA_NATIVE_MAX_BYTES ||
	    pending->raf_offset != 0)
		pending->invalid = 1;
	if (pending->raf_array) {
		struct java_native_array_key key = {
			.tgid = tgid, .exec_ktime = execution,
			.object = pending->raf_array,
		};
		map_delete_elem(&jnative_arrays, &key);
	}
	return 0;
}

SEC("tracepoint/syscalls/sys_enter_read")
int java_native_read_enter(struct trace_event_raw_sys_enter *ctx)
{
	struct java_native_read_pending *pending = native_pending(0);
	if (!pending || pending->depth != 1 || pending->invalid)
		return 0;
	if (++pending->read_calls != 1 || !ctx->args[1] ||
	    !ctx->args[2] || ctx->args[2] > pending->raf_length) {
		pending->invalid = 1;
		return 0;
	}
	pending->read_ptr = ctx->args[1];
	pending->read_length = ctx->args[2];
	return 0;
}

SEC("fentry/vfs_read")
int BPF_PROG(java_native_vfs_read, struct file *file, char *buf,
	     size_t count, loff_t *pos)
{
	(void)pos;
	struct java_native_read_pending *pending = native_pending(0);
	if (!pending || pending->depth != 1 || pending->invalid ||
	    !pending->read_ptr)
		return 0;
	if (++pending->vfs_calls != 1 || (__u64)buf != pending->read_ptr ||
	    count != pending->read_length) {
		pending->invalid = 1;
		return 0;
	}
	pending->outer_file = (__u64)file;
	return 0;
}

SEC("fexit/backing_file_read_iter")
int BPF_PROG(java_native_backing_read, struct file *data,
	     struct iov_iter *to, struct kiocb *iocb, int flags,
	     struct backing_file_ctx *context, ssize_t result)
{
	(void)to;
	(void)flags;
	(void)context;
	struct java_native_read_pending *pending = native_pending(0);
	if (!pending || pending->depth != 1 || pending->invalid ||
	    !pending->outer_file || result <= 0)
		return 0;
	if ((__u64)BPF_CORE_READ(iocb, ki_filp) != pending->outer_file ||
	    (__u64)result > pending->read_length ||
	    pending->backing_bytes > pending->read_length - (__u64)result) {
		pending->invalid = 1;
		return 0;
	}
	int role = java_backing_role((struct file *)pending->outer_file, data);
	__u64 inode = BPF_CORE_READ(data, f_inode, i_ino);
	__u32 dev = BPF_CORE_READ(data, f_inode, i_sb, s_dev);
	if (role != JAVA_SOURCE_ROLE_LOWER || !inode || !dev ||
	    (pending->backing_calls &&
	     (pending->backing_role != (__u32)role ||
	      pending->backing_inode != inode || pending->backing_dev != dev))) {
		pending->invalid = 1;
		return 0;
	}
	pending->backing_role = role;
	pending->backing_inode = inode;
	pending->backing_dev = dev;
	pending->backing_calls++;
	pending->backing_bytes += result;
	return 0;
}

SEC("tracepoint/syscalls/sys_exit_read")
int java_native_read_exit(struct trace_event_raw_sys_exit *ctx)
{
	struct java_native_read_pending *pending = native_pending(0);
	if (!pending || pending->depth != 1 || pending->invalid ||
	    !pending->read_ptr)
		return 0;
	__s64 result = ctx->ret;
	if (result <= 0 || result > JAVA_NATIVE_MAX_BYTES ||
	    result > pending->read_length || pending->read_calls != 1 ||
	    pending->vfs_calls != 1 || !pending->backing_calls ||
	    pending->backing_bytes != (__u64)result ||
	    pending->backing_role != JAVA_SOURCE_ROLE_LOWER) {
		pending->invalid = 1;
		return 0;
	}
	__u64 tid = get_current_pid_tgid();
	struct java_native_source_token *token =
		map_lookup_elem(&jnative_scratch, &tid);
	if (!token) {
		if (map_update_elem(&jnative_scratch, &tid,
				    &empty_native_token, BPF_NOEXIST)) {
			pending->invalid = 1;
			return 0;
		}
		token = map_lookup_elem(&jnative_scratch, &tid);
	}
	if (!token || !native_copy_bytes(token, pending->read_ptr, result)) {
		pending->invalid = 1;
		return 0;
	}
	__u32 tgid = tid >> 32;
	__u64 execution = 0;
	struct java_native_owner_value *owner = native_owner(tgid, &execution);
	if (!owner || execution != pending->exec_ktime ||
	    owner->epoch != pending->epoch) {
		pending->invalid = 1;
		return 0;
	}
	token->epoch = owner->epoch;
	__u64 sequence = native_next_sequence(owner, execution);
	if (!sequence) {
		pending->invalid = 1;
		return 0;
	}
	token->sequence = sequence;
	token->backing_inode = pending->backing_inode;
	token->backing_dev = pending->backing_dev;
	token->backing_calls = pending->backing_calls;
	token->backing_role = pending->backing_role;
	token->length = result;
	token->offset = pending->raf_offset;
	token->source_mode = JAVA_NATIVE_SOURCE_STORED;
	token->invalid = 0;
	pending->read_result = result;
	return 0;
}

SEC("uprobe/java_native_set_bytes_enter")
int java_native_set_bytes_enter(struct pt_regs *ctx)
{
	struct java_native_read_pending *pending = native_pending(0);
	if (!pending || pending->depth != 1 || pending->invalid ||
	    !pending->read_result || pending->set_pending || pending->set_done)
		return 0;
	__u64 array = native_handle_value(PT_REGS_PARM2(ctx));
	__u64 buffer = PT_REGS_PARM5(ctx);
	__u32 offset = PT_REGS_PARM3(ctx);
	__u32 length = PT_REGS_PARM4(ctx);
	__u64 tid = get_current_pid_tgid();
	struct java_native_source_token *token =
		map_lookup_elem(&jnative_scratch, &tid);
	if (!token || !array || array != pending->raf_array ||
	    buffer != pending->read_ptr || offset != pending->raf_offset ||
	    length != pending->read_result ||
	    !native_match_bytes(token, buffer, length)) {
		pending->invalid = 1;
		return 0;
	}
	pending->set_pending = 1;
	return 0;
}

SEC("uretprobe/java_native_set_bytes_return")
int java_native_set_bytes_return(struct pt_regs *ctx)
{
	(void)ctx;
	struct java_native_read_pending *pending = native_pending(0);
	if (pending && pending->depth == 1 && !pending->invalid &&
	    pending->set_pending) {
		pending->set_pending = 0;
		pending->set_done = 1;
	}
	return 0;
}

SEC("uretprobe/java_native_raf_return")
int java_native_raf_return(struct pt_regs *ctx)
{
	struct java_native_read_pending *pending = native_pending(0);
	if (!pending || !pending->depth)
		return 0;
	if (pending->depth != 1) {
		pending->depth--;
		return 0;
	}
	__u64 tid = get_current_pid_tgid();
	struct java_native_source_token *token =
		map_lookup_elem(&jnative_scratch, &tid);
	__u64 execution = 0;
	struct java_native_owner_value *owner =
		native_owner(tid >> 32, &execution);
	if (!pending->invalid && pending->set_done && token && owner &&
	    pending->exec_ktime == execution && pending->epoch == owner->epoch &&
	    pending->read_result == (__u32)PT_REGS_RC(ctx) &&
	    native_handle_value(pending->raf_handle) == pending->raf_array &&
	    token->epoch == owner->epoch && token->sequence) {
		struct java_native_array_key key = {
			.tgid = tid >> 32, .exec_ktime = execution,
			.object = pending->raf_array,
		};
		if (map_update_elem(&jnative_arrays, &key, token, BPF_ANY))
			owner->invalid = 1;
		else
			native_debug_emit(execution, pending->raf_array, 51);
	} else {
		native_debug_emit(pending->exec_ktime, pending->raf_array, 52);
	}
	pending->depth = 0;
	pending->raf_handle = 0;
	map_delete_elem(&jnative_scratch, &tid);
	return 0;
}

/* The agent calls this marker synchronously from the JVMTI stop-the-world
 * callbacks, without JNI/JVMTI calls. Missing, duplicate, or reordered
 * transitions permanently invalidate this owner's positive source proofs.
 */
SEC("uprobe/java_native_gc")
int java_native_gc(struct pt_regs *ctx)
{
	__u32 tgid = get_current_pid_tgid() >> 32;
	struct execve_map_value *exec = execve_map_get_noinit(tgid);
	if (!exec || !exec->key.ktime)
		return 0;
	struct java_native_owner_key key = {
		.tgid = tgid, .exec_ktime = exec->key.ktime,
	};
	struct java_native_owner_value *owner =
		map_lookup_elem(&jnative_owners, &key);
	if (!owner || owner->invalid || !owner->epoch)
		return 0;
	__u32 stage = PT_REGS_PARM1(ctx);
	if (stage == JAVA_NATIVE_GC_START && !owner->gc_active) {
		owner->gc_active = 1;
	} else if (stage == JAVA_NATIVE_GC_FINISH && owner->gc_active) {
		owner->gc_active = 0;
	} else {
		owner->invalid = 1;
		return 0;
	}
	if (owner->epoch == ~0ULL)
		owner->invalid = 1;
	else
		owner->epoch++;
	return 0;
}

#include "java_jvmti_jimage_acquire.h"
