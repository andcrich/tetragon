// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
/* Copyright Authors of Tetragon */

#ifndef __JAVA_JVMTI_JIMAGE_ACQUIRE_H__
#define __JAVA_JVMTI_JIMAGE_ACQUIRE_H__

/* A bootstrap image read is only a source candidate. The defining-thread
 * callback, final parser bytes, Klass/constant-pool identity and publication
 * must still join before the policy can treat a class as higher trust.
 */
#define JAVA_JIMAGE_DEPTH 8

/* Opt-in trace reason codes. For 1, 30-34 and 40-41, key is a class
 * generation; for 10-11 it is the Klass address; for 12-13, 20-23 it is
 * the constant-pool address. They contain no source bytes or class names.
 */
#define JAVA_IMAGE_DIAG_CANDIDATE          1
#define JAVA_IMAGE_DIAG_DICT_ENTER        10
#define JAVA_IMAGE_DIAG_DICT_LAYOUT       11
#define JAVA_IMAGE_DIAG_DICT_NO_CANDIDATE 12
#define JAVA_IMAGE_DIAG_DICT_MISMATCH     13
#define JAVA_IMAGE_DIAG_DICT_PENDING      20
#define JAVA_IMAGE_DIAG_DICT_NO_STORAGE   21
#define JAVA_IMAGE_DIAG_DICT_RETURN       22
#define JAVA_IMAGE_DIAG_DICT_RETURN_MISS  23
#define JAVA_IMAGE_DIAG_PUBLISH_NO_LOAD   30
#define JAVA_IMAGE_DIAG_PUBLISH_NO_DICT   31
#define JAVA_IMAGE_DIAG_PUBLISH_BAD_PROOF 32
#define JAVA_IMAGE_DIAG_PUBLISH_DONE      33
#define JAVA_IMAGE_DIAG_LOAD_DONE         40
#define JAVA_IMAGE_DIAG_LOAD_MISMATCH     41

struct java_jimage_source_key {
	__u32 tgid;
	__u32 reserved;
	__u64 exec_ktime;
	__u64 attempt;
};

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 128);
	__type(key, struct java_jimage_source_key);
	__type(value, struct java_native_source_token);
} jnative_images SEC(".maps");

struct java_jimage_frame {
	__u64 exec_ktime;
	__u64 epoch;
	__u64 attempt;
	__u64 symbol;
	__u64 cld;
	__u64 image;
	__u64 destination;
	__u64 length;
	__u64 file_offset;
	__u64 stream;
	__u64 outer_file;
	__u64 backing_inode;
	__u64 backing_bytes;
	__u64 loader_id;
	__u64 generation;
	__u64 callback_bytes;
	__u64 transform_output;
	__u64 parser;
	__u64 klass;
	__u64 constant_pool;
	__u32 fd;
	__u32 backing_dev;
	__u32 backing_calls;
	__u32 backing_role;
	__u32 resource_calls;
	__u32 location_calls;
	__u32 pread_calls;
	__u32 vfs_calls;
	__u32 open_active;
	__u32 resource_active;
	__u32 pread_active;
	__u32 read_ok;
	__u32 resource_ok;
	__u32 stream_ok;
	__u32 claimed;
	__u32 invalid;
	__u32 stage;
	__u32 factory_active;
	__u32 parser_active;
	__u32 transform_applied;
	__u32 transform_length;
};

/* Tetragon's BPF memset helper supports at most 128 bytes per call. Keep
 * this exact frame layout bounded so a larger frame cannot compile into a
 * verifier-rejected __bpf_trap path.
 */
_Static_assert(sizeof(struct java_jimage_frame) == 248,
	       "Java image frame layout changed");

FUNC_INLINE void native_image_clear_frame(struct java_jimage_frame *frame)
{
	memset(frame, 0, 128);
	memset((char *)frame + 128, 0, sizeof(*frame) - 128);
}

struct java_jimage_task {
	__u64 exec_ktime;
	__u64 epoch;
	__u32 depth;
	__u32 overflow;
	struct java_jimage_frame frames[JAVA_JIMAGE_DEPTH];
};

struct {
	__uint(type, BPF_MAP_TYPE_TASK_STORAGE);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__type(key, int);
	__type(value, struct java_jimage_task);
} jnative_image_tasks SEC(".maps");

/* A factory result may precede the enclosing load return, while the
 * defining dictionary update may follow it. Both witnesses must join on
 * the actual constant-pool address, execution and class generation.
 */
struct java_jimage_candidate_key {
	__u32 tgid;
	__u32 reserved;
	__u64 exec_ktime;
	__u64 constant_pool;
};

struct java_jimage_candidate_value {
	__u64 klass;
	__u64 cld;
	__u64 loader_id;
	__u64 generation;
	__u64 attempt;
	__u32 load_ok;
	__u32 dictionary_ok;
};

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 8192);
	__type(key, struct java_jimage_candidate_key);
	__type(value, struct java_jimage_candidate_value);
} jnative_image_candidates SEC(".maps");

struct java_jimage_dictionary_pending {
	struct java_jimage_candidate_key key;
	__u64 klass;
	__u64 cld;
	__u32 depth;
	__u32 valid;
};

struct {
	__uint(type, BPF_MAP_TYPE_TASK_STORAGE);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__type(key, int);
	__type(value, struct java_jimage_dictionary_pending);
} jnative_image_dictionary SEC(".maps");

FUNC_INLINE struct java_jimage_task *native_image_task(int create)
{
	struct task_struct *task = (void *)get_current_task_btf();
	struct java_jimage_task *state = task_storage_get(
		&jnative_image_tasks, task, 0,
		create ? BPF_LOCAL_STORAGE_GET_F_CREATE : 0);
	if (!state)
		return 0;
	__u64 execution = 0;
	struct java_native_owner_value *owner = native_owner(
		get_current_pid_tgid() >> 32, &execution);
	if (!owner)
		return 0;
	if (state->exec_ktime != execution || state->epoch != owner->epoch) {
		/* Every newly opened frame is cleared before use. Resetting only
		 * the live depth avoids a >128-byte BPF memset and stale frames
		 * cannot be reached through native_image_top().
		 */
		state->depth = 0;
		state->overflow = 0;
		state->exec_ktime = execution;
		state->epoch = owner->epoch;
	}
	return state;
}

FUNC_INLINE struct java_jimage_frame *native_image_top(void)
{
	struct java_jimage_task *state = native_image_task(0);
	if (!state || state->overflow || !state->depth)
		return 0;
	__u32 index = state->depth - 1;
	/* Keep the verifier's bound on the same register used for indexing.
	 * Without the compiler barrier LLVM bounds-checks a copy of index,
	 * then multiplies the original unbounded value by the frame size.
	 */
	asm volatile("" : "+r"(index));
	if (index >= JAVA_JIMAGE_DEPTH)
		return 0;
	return &state->frames[index];
}

FUNC_INLINE struct java_jimage_source_key native_image_key(
	struct java_jimage_frame *frame)
{
	return (struct java_jimage_source_key){
		.tgid = get_current_pid_tgid() >> 32,
		.exec_ktime = frame->exec_ktime,
		.attempt = frame->attempt,
	};
}

FUNC_INLINE void native_image_poison(struct java_jimage_frame *frame)
{
	if (!frame)
		return;
	frame->invalid = 1;
	if (frame->attempt) {
		struct java_jimage_source_key key = native_image_key(frame);
		map_delete_elem(&jnative_images, &key);
	}
}

/* ClassLoader::load_class is the enclosing native bootstrap load. Nested
 * loads have separate bounded frames, not a name-based or process-wide match.
 */
SEC("uprobe/java_image_load_enter")
int java_image_load_enter(struct pt_regs *ctx)
{
	struct java_jimage_task *state = native_image_task(1);
	if (!state)
		return 0;
	if (state->overflow || state->depth >= JAVA_JIMAGE_DEPTH) {
		state->overflow++;
		return 0;
	}
	__u32 depth = state->depth;
	asm volatile("" : "+r"(depth));
	if (depth >= JAVA_JIMAGE_DEPTH) {
		state->overflow++;
		return 0;
	}
	struct java_jimage_frame *frame = &state->frames[depth];
	state->depth = depth + 1;
	native_image_clear_frame(frame);
	__u64 execution = 0;
	struct java_native_owner_value *owner = native_owner(
		get_current_pid_tgid() >> 32, &execution);
	if (!owner || !PT_REGS_PARM1(ctx)) {
		frame->invalid = 1;
		return 0;
	}
	frame->exec_ktime = execution;
	frame->epoch = owner->epoch;
	frame->attempt = native_next_sequence(owner, execution);
	frame->symbol = PT_REGS_PARM1(ctx);
	if (!frame->attempt)
		frame->invalid = 1;
	return 0;
}

SEC("uprobe/java_image_open_enter")
int java_image_open_enter(struct pt_regs *ctx)
{
	struct java_jimage_frame *frame = native_image_top();
	if (!frame || frame->invalid)
		return 0;
	if (frame->open_active || frame->resource_calls ||
	    frame->stream_ok || !PT_REGS_PARM4(ctx)) {
		native_image_poison(frame);
		return 0;
	}
	frame->cld = PT_REGS_PARM4(ctx);
	frame->open_active = 1;
	return 0;
}

SEC("uprobe/java_image_resource_enter")
int java_image_resource_enter(struct pt_regs *ctx)
{
	struct java_jimage_frame *frame = native_image_top();
	if (!frame || frame->invalid || !frame->open_active)
		return 0;
	frame->resource_calls++;
	if (frame->resource_calls != 1 || frame->resource_active ||
	    !PT_REGS_PARM1(ctx) || !PT_REGS_PARM2(ctx) ||
	    !PT_REGS_PARM3(ctx) || !PT_REGS_PARM4(ctx) ||
	    PT_REGS_PARM4(ctx) > JAVA_NATIVE_MAX_BYTES) {
		native_image_poison(frame);
		return 0;
	}
	frame->image = PT_REGS_PARM1(ctx);
	frame->destination = PT_REGS_PARM3(ctx);
	frame->length = PT_REGS_PARM4(ctx);
	frame->resource_active = 1;
	return 0;
}

SEC("uprobe/java_image_location_enter")
int java_image_location_enter(struct pt_regs *ctx)
{
	struct java_jimage_frame *frame = native_image_top();
	if (!frame || frame->invalid || !frame->resource_active)
		return 0;
	struct java_native_layout_value *layout = native_layout(
		get_current_pid_tgid() >> 32, frame->exec_ktime);
	frame->location_calls++;
	__u64 image = PT_REGS_PARM1(ctx), location = PT_REGS_PARM2(ctx);
	__u64 index = 0, file_size = 0, offset = 0, compressed = 0;
	__u64 length = 0;
	if (!layout || frame->location_calls != 1 ||
	    image != frame->image || !location ||
	    PT_REGS_PARM3(ctx) != frame->destination ||
	    probe_read_user(&frame->fd, sizeof(frame->fd),
		(void *)(image + layout->image_fd)) ||
	    (__s32)frame->fd < 0 ||
	    !native_user_u64(image, layout->image_index_size, &index) ||
	    !native_user_u64(image, layout->image_file_size, &file_size) ||
	    !native_user_u64(location, layout->location_attributes +
		layout->attr_offset * 8, &offset) ||
	    !native_user_u64(location, layout->location_attributes +
		layout->attr_compressed * 8, &compressed) ||
	    !native_user_u64(location, layout->location_attributes +
		layout->attr_uncompressed * 8, &length) ||
	    compressed || length != frame->length ||
	    index > file_size || offset > file_size - index ||
	    length > file_size - index - offset) {
		native_image_poison(frame);
		return 0;
	}
	frame->file_offset = index + offset;
	return 0;
}

SEC("tracepoint/syscalls/sys_enter_pread64")
int java_image_pread_enter(struct trace_event_raw_sys_enter *ctx)
{
	struct java_jimage_frame *frame = native_image_top();
	if (!frame || frame->invalid || !frame->resource_active)
		return 0;
	frame->pread_calls++;
	if (frame->pread_calls != 1 || frame->location_calls != 1 ||
	    (__u32)ctx->args[0] != frame->fd ||
	    ctx->args[1] != frame->destination ||
	    ctx->args[2] != frame->length ||
	    ctx->args[3] != frame->file_offset) {
		native_image_poison(frame);
		return 0;
	}
	frame->pread_active = 1;
	return 0;
}

SEC("fentry/vfs_read")
int BPF_PROG(java_image_vfs_read, struct file *file, char *buf,
	     size_t count, loff_t *pos)
{
	(void)pos;
	struct java_jimage_frame *frame = native_image_top();
	if (!frame || frame->invalid || !frame->pread_active)
		return 0;
	frame->vfs_calls++;
	if (frame->vfs_calls != 1 || (__u64)buf != frame->destination ||
	    count != frame->length) {
		native_image_poison(frame);
		return 0;
	}
	frame->outer_file = (__u64)file;
	return 0;
}

SEC("fexit/backing_file_read_iter")
int BPF_PROG(java_image_backing_read, struct file *data,
	     struct iov_iter *to, struct kiocb *iocb, int flags,
	     struct backing_file_ctx *context, ssize_t result)
{
	(void)to;
	(void)flags;
	(void)context;
	struct java_jimage_frame *frame = native_image_top();
	if (!frame || frame->invalid || !frame->pread_active ||
	    !frame->outer_file || result <= 0)
		return 0;
	if ((__u64)BPF_CORE_READ(iocb, ki_filp) != frame->outer_file ||
	    (__u64)result > frame->length ||
	    frame->backing_bytes > frame->length - (__u64)result) {
		native_image_poison(frame);
		return 0;
	}
	int role = java_backing_role((struct file *)frame->outer_file, data);
	__u64 inode = BPF_CORE_READ(data, f_inode, i_ino);
	__u32 dev = BPF_CORE_READ(data, f_inode, i_sb, s_dev);
	if (role != JAVA_SOURCE_ROLE_LOWER || !inode || !dev ||
	    (frame->backing_calls &&
	     (frame->backing_role != (__u32)role ||
	      frame->backing_inode != inode || frame->backing_dev != dev))) {
		native_image_poison(frame);
		return 0;
	}
	frame->backing_role = role;
	frame->backing_inode = inode;
	frame->backing_dev = dev;
	frame->backing_calls++;
	frame->backing_bytes += result;
	return 0;
}

SEC("tracepoint/syscalls/sys_exit_pread64")
int java_image_pread_exit(struct trace_event_raw_sys_exit *ctx)
{
	struct java_jimage_frame *frame = native_image_top();
	if (!frame || !frame->pread_active)
		return 0;
	frame->pread_active = 0;
	__s64 result = ctx->ret;
	if (frame->invalid || result <= 0 ||
	    (__u64)result != frame->length ||
	    frame->pread_calls != 1 || frame->vfs_calls != 1 ||
	    !frame->backing_calls ||
	    frame->backing_bytes != (__u64)result ||
	    frame->backing_role != JAVA_SOURCE_ROLE_LOWER) {
		native_image_poison(frame);
		return 0;
	}
	struct java_jimage_source_key key = native_image_key(frame);
	if (map_update_elem(&jnative_images, &key,
			    &empty_native_token, BPF_NOEXIST)) {
		native_image_poison(frame);
		return 0;
	}
	struct java_native_source_token *token =
		map_lookup_elem(&jnative_images, &key);
	if (!token || !native_copy_bytes(token, frame->destination,
						frame->length)) {
		native_image_poison(frame);
		return 0;
	}
	token->epoch = frame->epoch;
	token->sequence = frame->attempt;
	token->backing_inode = frame->backing_inode;
	token->backing_dev = frame->backing_dev;
	token->backing_calls = frame->backing_calls;
	token->backing_role = frame->backing_role;
	token->length = frame->length;
	token->offset = 0;
	token->source_mode = JAVA_NATIVE_SOURCE_JIMAGE;
	frame->read_ok = 1;
	return 0;
}

SEC("uretprobe/java_image_resource_return")
int java_image_resource_return(struct pt_regs *ctx)
{
	struct java_jimage_frame *frame = native_image_top();
	if (!frame || !frame->resource_active)
		return 0;
	frame->resource_active = 0;
	struct java_jimage_source_key key = native_image_key(frame);
	struct java_native_source_token *token =
		map_lookup_elem(&jnative_images, &key);
	/* This JDK's JIMAGE_GetResource return is the requested length even on a
	 * failed inner read. The independent backing and byte witnesses matter.
	 */
	if (frame->invalid || !frame->read_ok || frame->pread_active ||
	    frame->resource_calls != 1 || frame->location_calls != 1 ||
	    PT_REGS_RC(ctx) != frame->length || !token || token->invalid ||
	    token->epoch != frame->epoch ||
	    !native_match_bytes(token, frame->destination, frame->length)) {
		native_image_poison(frame);
		return 0;
	}
	frame->resource_ok = 1;
	return 0;
}

SEC("uretprobe/java_image_open_return")
int java_image_open_return(struct pt_regs *ctx)
{
	struct java_jimage_frame *frame = native_image_top();
	if (!frame || !frame->open_active)
		return 0;
	frame->open_active = 0;
	struct java_native_layout_value *layout = native_layout(
		get_current_pid_tgid() >> 32, frame->exec_ktime);
	__u64 stream = PT_REGS_RC(ctx), start = 0, end = 0;
	if (!layout || frame->invalid || !frame->resource_ok || !stream ||
	    !native_user_u64(stream, layout->stream_start, &start) ||
	    !native_user_u64(stream, layout->stream_end, &end) ||
	    start != frame->destination || end <= start ||
	    end - start != frame->length) {
		native_image_poison(frame);
		return 0;
	}
	frame->stream = stream;
	frame->stream_ok = 1;
	return 0;
}

FUNC_INLINE struct java_native_source_token *native_image_source(
	struct java_jimage_frame *frame)
{
	if (!frame || frame->invalid || !frame->stream_ok ||
	    !frame->attempt)
		return 0;
	struct java_jimage_source_key key = native_image_key(frame);
	struct java_native_source_token *source =
		map_lookup_elem(&jnative_images, &key);
	if (!source || source->invalid || source->epoch != frame->epoch ||
	    source->sequence != frame->attempt ||
	    source->length != frame->length ||
	    source->source_mode != JAVA_NATIVE_SOURCE_JIMAGE ||
	    source->backing_role != JAVA_SOURCE_ROLE_LOWER ||
	    !source->backing_inode || !source->backing_dev ||
	    !source->backing_calls)
		return 0;
	return source;
}

FUNC_INLINE struct java_jvmti_source_key native_image_proof_key(
	struct java_jimage_frame *frame)
{
	return (struct java_jvmti_source_key){
		.tgid = get_current_pid_tgid() >> 32,
		.exec_ktime = frame->exec_ktime,
		.loader_id = frame->loader_id,
		.generation = frame->generation,
	};
}

FUNC_INLINE void native_image_poison_proof(struct java_jimage_frame *frame)
{
	if (!frame)
		return;
	if (frame->generation) {
		struct java_jvmti_source_key key =
			native_image_proof_key(frame);
		struct java_jvmti_source_value *proof =
			map_lookup_elem(&jclass_srcproof, &key);
		if (proof)
			proof->invalid = 1;
	}
	if (frame->constant_pool) {
		struct java_jimage_candidate_key key = {
			.tgid = get_current_pid_tgid() >> 32,
			.exec_ktime = frame->exec_ktime,
			.constant_pool = frame->constant_pool,
		};
		map_delete_elem(&jnative_image_candidates, &key);
	}
	native_image_poison(frame);
}

/* The read-only image snapshot is linked to the defining factory's stream,
 * symbol and CLD while the exact native load attempt is live. This does not
 * yet publish a trusted class.
 */
SEC("uprobe/java_image_factory_enter")
int java_image_factory_enter(struct pt_regs *ctx)
{
	struct java_jimage_frame *frame = native_image_top();
	struct java_native_source_token *source = native_image_source(frame);
	if (!source || frame->claimed || frame->factory_active ||
	    PT_REGS_PARM1(ctx) != frame->stream ||
	    PT_REGS_PARM2(ctx) != frame->symbol ||
	    PT_REGS_PARM3(ctx) != frame->cld ||
	    !native_match_bytes(source, frame->destination, frame->length)) {
		/* Other factories can run while an enclosing load is resolving
		 * dependencies. Only a matching stream claims this attempt.
		 */
		return 0;
	}
	frame->claimed = 1;
	frame->factory_active = 1;
	frame->stage = 1;
	return 0;
}

/* This hook observes the agent's synchronous ClassFileLoadHook transition.
 * A CodeSource, class name, or marker without native source bytes cannot
 * create positive proof.
 */
SEC("uprobe/java_image_class_bytes")
int java_image_class_bytes(struct pt_regs *ctx)
{
	struct java_jimage_frame *frame = native_image_top();
	if (!frame || !frame->factory_active || frame->invalid)
		return 0;
	struct java_native_source_token *source = native_image_source(frame);
	__u64 loader = PT_REGS_PARM2(ctx);
	__u64 generation = PT_REGS_PARM3(ctx);
	__u64 kind_and_ns_tid = PT_REGS_PARM4(ctx);
	__u64 bytes = PT_REGS_PARM5(ctx);
	__u32 length = (__u32)PT_REGS_PARM6(ctx);
	__u32 marker = (__u32)PT_REGS_PARM1(ctx);
	if (!source || !generation ||
	    !(__u32)(kind_and_ns_tid >> 32) ||
	    (__u32)kind_and_ns_tid != 1 || !bytes || !length ||
	    length > JAVA_NATIVE_MAX_BYTES) {
		native_image_poison_proof(frame);
		return 0;
	}
	if (marker == JAVA_CLASS_STAGE_CALLBACK && frame->stage == 1 &&
	    length == frame->length &&
	    native_match_bytes(source, bytes, length)) {
		frame->loader_id = loader;
		frame->generation = generation;
		frame->callback_bytes = bytes;
		struct java_jvmti_source_key key =
			native_image_proof_key(frame);
		struct java_jvmti_source_value proof = {
			.attempt = frame->attempt,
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
		if (map_update_elem(&jclass_srcproof, &key, &proof,
				    BPF_NOEXIST)) {
			native_image_poison_proof(frame);
			return 0;
		}
		frame->stage = 2;
		return 0;
	}
	if (marker == JAVA_CLASS_STAGE_SUBMITTED && frame->stage == 2 &&
	    loader == frame->loader_id &&
	    generation == frame->generation) {
		struct java_jvmti_source_key key =
			native_image_proof_key(frame);
		struct java_jvmti_source_value *proof =
			map_lookup_elem(&jclass_srcproof, &key);
		if (!proof || proof->invalid ||
		    proof->attempt != frame->attempt ||
		    proof->source_sequence != source->sequence) {
			native_image_poison_proof(frame);
			return 0;
		}
		proof->final_length = length;
		proof->proof_flags |= JAVA_JVMTI_PROOF_SUBMITTED;
		if (!native_match_bytes(source, bytes, length)) {
			struct java_native_source_token *output =
				map_lookup_elem(&jnative_outputs, &key);
			if (!frame->transform_applied ||
			    bytes != frame->transform_output ||
			    length != frame->transform_length ||
			    !output || output->invalid ||
			    output->epoch != frame->epoch ||
			    output->sequence != source->sequence ||
			    output->length != length ||
			    !native_match_bytes(output, bytes, length)) {
				native_image_poison_proof(frame);
				return 0;
			}
			proof->proof_flags |= JAVA_JVMTI_PROOF_TRANSFORM;
		} else if (frame->transform_applied) {
			native_image_poison_proof(frame);
			return 0;
		}
		frame->stage = 3;
		return 0;
	}
	native_image_poison_proof(frame);
	return 0;
}

SEC("uprobe/java_image_transform")
int java_image_transform(struct pt_regs *ctx)
{
	struct java_jimage_frame *frame = native_image_top();
	struct java_native_source_token *source = native_image_source(frame);
	if (!source || !frame->factory_active || frame->stage != 2 ||
	    frame->transform_applied ||
	    PT_REGS_PARM1(ctx) != frame->loader_id ||
	    PT_REGS_PARM2(ctx) != frame->generation ||
	    PT_REGS_PARM3(ctx) != frame->callback_bytes ||
	    (__u32)PT_REGS_PARM4(ctx) != frame->length ||
	    !native_match_bytes(source, frame->callback_bytes,
						frame->length) ||
	    !PT_REGS_PARM5(ctx) ||
	    PT_REGS_PARM5(ctx) == frame->callback_bytes ||
	    !(__u32)PT_REGS_PARM6(ctx) ||
	    PT_REGS_PARM6(ctx) > JAVA_NATIVE_MAX_BYTES) {
		native_image_poison_proof(frame);
		return 0;
	}
	struct java_jvmti_source_key key = native_image_proof_key(frame);
	if (map_update_elem(&jnative_outputs, &key,
			    &empty_native_token, BPF_NOEXIST)) {
		native_image_poison_proof(frame);
		return 0;
	}
	struct java_native_source_token *output =
		map_lookup_elem(&jnative_outputs, &key);
	__u32 length = (__u32)PT_REGS_PARM6(ctx);
	if (!output || !native_copy_bytes(output, PT_REGS_PARM5(ctx),
						 length)) {
		native_image_poison_proof(frame);
		return 0;
	}
	output->epoch = frame->epoch;
	output->sequence = source->sequence;
	output->length = length;
	frame->transform_output = PT_REGS_PARM5(ctx);
	frame->transform_length = length;
	frame->transform_applied = 1;
	return 0;
}

SEC("uprobe/java_image_parser_enter")
int java_image_parser_enter(struct pt_regs *ctx)
{
	struct java_jimage_frame *frame = native_image_top();
	if (!frame || !frame->factory_active || frame->invalid)
		return 0;
	if (frame->stage != 3 || frame->parser_active ||
	    !PT_REGS_PARM1(ctx)) {
		native_image_poison_proof(frame);
		return 0;
	}
	frame->parser = PT_REGS_PARM1(ctx);
	frame->parser_active = 1;
	return 0;
}

SEC("uretprobe/java_image_parser_return")
int java_image_parser_return(struct pt_regs *ctx)
{
	struct java_jimage_frame *frame = native_image_top();
	if (!frame || !frame->parser_active)
		return 0;
	frame->parser_active = 0;
	struct java_native_layout_value *layout = native_layout(
		get_current_pid_tgid() >> 32, frame->exec_ktime);
	struct java_native_source_token *source = native_image_source(frame);
	struct java_jvmti_source_key key = native_image_proof_key(frame);
	struct java_jvmti_source_value *proof =
		map_lookup_elem(&jclass_srcproof, &key);
	struct java_native_source_token *output =
		map_lookup_elem(&jnative_outputs, &key);
	__u64 klass = PT_REGS_RC(ctx), stream = 0, cld = 0;
	__u64 start = 0, end = 0, klass_cld = 0, pool = 0, holder = 0;
	__u8 hidden = 1;
	if (!layout || !source || !proof || proof->invalid ||
	    frame->invalid || frame->stage != 3 ||
	    !frame->factory_active || !klass ||
	    !(proof->proof_flags & JAVA_JVMTI_PROOF_SUBMITTED) ||
	    !native_user_u64(frame->parser, layout->parser_stream, &stream) ||
	    !native_user_u64(frame->parser, layout->parser_loader, &cld) ||
	    !native_user_u8(frame->parser, layout->parser_hidden, &hidden) ||
	    hidden || stream != frame->stream || cld != frame->cld ||
	    !native_user_u64(stream, layout->stream_start, &start) ||
	    !native_user_u64(stream, layout->stream_end, &end) ||
	    end <= start || end - start != proof->final_length ||
	    ((proof->proof_flags & JAVA_JVMTI_PROOF_TRANSFORM) ?
	     (!output || output->invalid ||
	      output->epoch != frame->epoch ||
	      output->sequence != source->sequence ||
	      output->length != proof->final_length ||
	      !native_match_bytes(output, start, proof->final_length)) :
	     (proof->final_length != source->length ||
	      !native_match_bytes(source, start, proof->final_length))) ||
	    !native_user_u64(klass, layout->klass_cld, &klass_cld) ||
	    klass_cld != cld ||
	    !native_user_u64(klass, layout->klass_constants, &pool) ||
	    !pool || !native_user_u64(pool, layout->cp_holder, &holder) ||
	    holder != klass) {
		native_image_poison_proof(frame);
		return 0;
	}
	proof->klass = klass;
	proof->constant_pool = pool;
	proof->proof_flags |= JAVA_JVMTI_PROOF_PARSER;
	if (proof->proof_flags & JAVA_JVMTI_PROOF_TRANSFORM)
		proof->proof_flags |= JAVA_JVMTI_PROOF_AGENT_OUTPUT;
	frame->klass = klass;
	frame->constant_pool = pool;
	frame->stage = 4;
	return 0;
}

SEC("uretprobe/java_image_factory_return")
int java_image_factory_return(struct pt_regs *ctx)
{
	struct java_jimage_frame *frame = native_image_top();
	if (!frame || !frame->factory_active)
		return 0;
	frame->factory_active = 0;
	if (frame->invalid || frame->stage != 4 || !frame->klass ||
	    PT_REGS_RC(ctx) != frame->klass) {
		native_image_poison_proof(frame);
		return 0;
	}
	struct java_jvmti_source_key proof_key =
		native_image_proof_key(frame);
	struct java_jvmti_source_value *proof =
		map_lookup_elem(&jclass_srcproof, &proof_key);
	if (!proof || proof->invalid ||
	    proof->klass != frame->klass ||
	    proof->constant_pool != frame->constant_pool ||
	    !(proof->proof_flags & JAVA_JVMTI_PROOF_PARSER)) {
		native_image_poison_proof(frame);
		return 0;
	}
	struct java_jimage_candidate_key key = {
		.tgid = get_current_pid_tgid() >> 32,
		.exec_ktime = frame->exec_ktime,
		.constant_pool = frame->constant_pool,
	};
	struct java_jimage_candidate_value candidate = {
		.klass = frame->klass,
		.cld = frame->cld,
		.loader_id = frame->loader_id,
		.generation = frame->generation,
		.attempt = frame->attempt,
	};
	if (map_update_elem(&jnative_image_candidates, &key, &candidate,
			    BPF_NOEXIST)) {
		native_image_poison_proof(frame);
		return 0;
	}
	proof->proof_flags |= JAVA_JVMTI_PROOF_FACTORY;
	frame->stage = 5;
	native_debug_emit(frame->exec_ktime, frame->generation,
			  JAVA_IMAGE_DIAG_CANDIDATE);
	return 0;
}

FUNC_INLINE void native_image_publish_if_complete(
	struct java_jimage_candidate_key *key,
	struct java_jimage_candidate_value *candidate)
{
	if (!candidate)
		return;
	if (!candidate->load_ok) {
		native_debug_emit(key->exec_ktime, candidate->generation,
				  JAVA_IMAGE_DIAG_PUBLISH_NO_LOAD);
		return;
	}
	if (!candidate->dictionary_ok) {
		native_debug_emit(key->exec_ktime, candidate->generation,
				  JAVA_IMAGE_DIAG_PUBLISH_NO_DICT);
		return;
	}
	struct java_jvmti_source_key proof_key = {
		.tgid = key->tgid,
		.exec_ktime = key->exec_ktime,
		.loader_id = candidate->loader_id,
		.generation = candidate->generation,
	};
	struct java_jvmti_source_value *proof =
		map_lookup_elem(&jclass_srcproof, &proof_key);
	__u32 required = JAVA_JVMTI_PROOF_READ |
		JAVA_JVMTI_PROOF_CALLBACK |
		JAVA_JVMTI_PROOF_SUBMITTED |
		JAVA_JVMTI_PROOF_PARSER |
		JAVA_JVMTI_PROOF_FACTORY;
	if (proof && !proof->invalid &&
	    proof->source_mode == JAVA_NATIVE_SOURCE_JIMAGE &&
	    proof->attempt == candidate->attempt &&
	    proof->klass == candidate->klass &&
	    proof->constant_pool == key->constant_pool &&
	    (proof->proof_flags & required) == required) {
		proof->proof_flags |= JAVA_JVMTI_PROOF_DICTIONARY;
		native_debug_emit(key->exec_ktime, candidate->generation,
				  JAVA_IMAGE_DIAG_PUBLISH_DONE);
	} else {
		native_debug_emit(key->exec_ktime, candidate->generation,
				  JAVA_IMAGE_DIAG_PUBLISH_BAD_PROOF);
	}
	map_delete_elem(&jnative_image_candidates, key);
}

SEC("uprobe/java_image_dictionary_enter")
int java_image_dictionary_enter(struct pt_regs *ctx)
{
	__u64 execution = 0;
	struct java_native_owner_value *owner = native_owner(
		get_current_pid_tgid() >> 32, &execution);
	if (!owner)
		return 0;
	struct java_native_layout_value *layout = native_layout(
		get_current_pid_tgid() >> 32, execution);
	/* Dictionary::add_klass is a member call: this, JavaThread*,
	 * Symbol*, InstanceKlass*. The actual CLD is read from that Klass
	 * using the exact BuildID-gated layout, then joined to the candidate.
	 */
	__u64 klass = PT_REGS_PARM4(ctx), cld = 0;
	__u64 pool = 0;
	native_debug_emit(execution, klass, JAVA_IMAGE_DIAG_DICT_ENTER);
	if (!layout || !klass ||
	    !native_user_u64(klass, layout->klass_cld, &cld) || !cld ||
	    !native_user_u64(klass, layout->klass_constants, &pool) ||
	    !pool) {
		native_debug_emit(execution, klass, JAVA_IMAGE_DIAG_DICT_LAYOUT);
		return 0;
	}
	struct java_jimage_candidate_key key = {
		.tgid = get_current_pid_tgid() >> 32,
		.exec_ktime = execution,
		.constant_pool = pool,
	};
	struct java_jimage_candidate_value *candidate =
		map_lookup_elem(&jnative_image_candidates, &key);
	if (!candidate) {
		native_debug_emit(execution, pool,
				  JAVA_IMAGE_DIAG_DICT_NO_CANDIDATE);
		return 0;
	}
	if (candidate->klass != klass || candidate->cld != cld) {
		native_debug_emit(execution, pool,
				  JAVA_IMAGE_DIAG_DICT_MISMATCH);
		return 0;
	}
	struct task_struct *task = (void *)get_current_task_btf();
	struct java_jimage_dictionary_pending *pending = task_storage_get(
		&jnative_image_dictionary, task, 0,
		BPF_LOCAL_STORAGE_GET_F_CREATE);
	if (!pending) {
		native_debug_emit(execution, pool,
				  JAVA_IMAGE_DIAG_DICT_NO_STORAGE);
		return 0;
	}
	if (pending->depth) {
		pending->valid = 0;
		pending->depth++;
		return 0;
	}
	memset(pending, 0, sizeof(*pending));
	pending->key = key;
	pending->klass = klass;
	pending->cld = cld;
	pending->depth = 1;
	pending->valid = 1;
	native_debug_emit(execution, pool, JAVA_IMAGE_DIAG_DICT_PENDING);
	return 0;
}

SEC("uretprobe/java_image_dictionary_return")
int java_image_dictionary_return(struct pt_regs *ctx)
{
	(void)ctx;
	struct task_struct *task = (void *)get_current_task_btf();
	struct java_jimage_dictionary_pending *pending = task_storage_get(
		&jnative_image_dictionary, task, 0, 0);
	if (!pending || !pending->depth)
		return 0;
	if (pending->depth != 1) {
		pending->depth--;
		return 0;
	}
	pending->depth = 0;
	if (!pending->valid)
		return 0;
	struct java_jimage_candidate_value *candidate =
		map_lookup_elem(&jnative_image_candidates, &pending->key);
	if (candidate && candidate->klass == pending->klass &&
	    candidate->cld == pending->cld) {
		candidate->dictionary_ok = 1;
		native_debug_emit(pending->key.exec_ktime,
				  pending->key.constant_pool,
				  JAVA_IMAGE_DIAG_DICT_RETURN);
		native_image_publish_if_complete(&pending->key, candidate);
	} else {
		native_debug_emit(pending->key.exec_ktime,
				  pending->key.constant_pool,
				  JAVA_IMAGE_DIAG_DICT_RETURN_MISS);
	}
	pending->valid = 0;
	return 0;
}

/* The later class-definition hooks consume a stream only while this exact
 * load attempt and immutable backing snapshot are still live. A failed or
 * unrecognized load releases the candidate without positive class proof.
 */
SEC("uretprobe/java_image_load_return")
int java_image_load_return(struct pt_regs *ctx)
{
	struct java_jimage_task *state = native_image_task(0);
	if (!state)
		return 0;
	if (state->overflow) {
		state->overflow--;
		return 0;
	}
	if (!state->depth || state->depth > JAVA_JIMAGE_DEPTH)
		return 0;
	__u32 index = state->depth - 1;
	asm volatile("" : "+r"(index));
	if (index >= JAVA_JIMAGE_DEPTH)
		return 0;
	struct java_jimage_frame *frame = &state->frames[index];
	state->depth = index;
	if (!frame->invalid && frame->stage == 5 &&
	    frame->klass && PT_REGS_RC(ctx) == frame->klass &&
	    frame->constant_pool) {
		struct java_jimage_candidate_key candidate_key = {
			.tgid = get_current_pid_tgid() >> 32,
			.exec_ktime = frame->exec_ktime,
			.constant_pool = frame->constant_pool,
		};
		struct java_jimage_candidate_value *candidate =
			map_lookup_elem(&jnative_image_candidates,
					&candidate_key);
		if (candidate && candidate->klass == frame->klass &&
		    candidate->cld == frame->cld &&
		    candidate->generation == frame->generation &&
		    candidate->loader_id == frame->loader_id &&
		    candidate->attempt == frame->attempt) {
			candidate->load_ok = 1;
			native_debug_emit(frame->exec_ktime, frame->generation,
					  JAVA_IMAGE_DIAG_LOAD_DONE);
			native_image_publish_if_complete(&candidate_key,
							 candidate);
		} else {
			native_debug_emit(frame->exec_ktime, frame->generation,
					  JAVA_IMAGE_DIAG_LOAD_MISMATCH);
			native_image_poison_proof(frame);
		}
	} else if (frame->generation) {
		native_image_poison_proof(frame);
	}
	if (frame->attempt) {
		struct java_jimage_source_key key = native_image_key(frame);
		map_delete_elem(&jnative_images, &key);
	}
	native_image_clear_frame(frame);
	return 0;
}

#endif /* __JAVA_JVMTI_JIMAGE_ACQUIRE_H__ */
