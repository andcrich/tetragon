/* SPDX-License-Identifier: Apache-2.0 */
/* Copyright Authors of Tetragon */

#define _GNU_SOURCE
#include <jni.h>
#include <jvmti.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/syscall.h>
#include <fcntl.h>
#include <linux/futex.h>
#include <time.h>
#include <unistd.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include <errno.h>
#include <signal.h>

#include "proto.h"
#include "sha256.h"
#include "tetragonhook.h"

#define MAX_HOOKS 1024
#define MAX_METHODS 65536
#define MAX_CLASS_NAME 4096
#define MAX_PENDING_CLASSES 65536
#define MAX_SOURCE_CLAIMS 256
#define MAX_SCOPE_FRAMES 64
/* Must match the BPF frame key bound; overflow reports a scope error. */
#define MAX_SCOPE_KEYS 4
#define MAX_PATCHES 32
#define MAX_INSTALLED_PATCHES 65536

enum scope_transition {
	TG_SCOPE_ENTER = 1,
	TG_SCOPE_EXIT = 2,
	TG_SCOPE_ERROR = 3,
};

typedef struct scope_frame {
	jmethodID method;
	jint frame_count;
	uint16_t nr_keys;
	uint64_t loader_id, generation;
	uint64_t keys[MAX_SCOPE_KEYS];
} scope_frame;

typedef struct input_condition {
	uint8_t op, value_len;
	int32_t number, modulus, offset;
	uint8_t value[TG_INPUT_MAX_VALUE];
} input_condition;

typedef struct input_group {
	uint8_t count;
	input_condition conditions[TG_INPUT_MAX_CONDITIONS];
} input_group;

typedef struct input_rule {
	uint8_t argument, kind, action, on_unknown, groups;
	input_group any_of[TG_INPUT_MAX_GROUPS];
} input_rule;

typedef struct hook {
	uint32_t policy_id, hook_id;
	uint8_t kind;
	char *class_name;
	uint16_t nr_methods;

	struct {
		char *name;
		char *descriptor;
		input_rule *input;
	} *methods;

	int committed;
	struct hook *next;
} hook;

typedef struct patch_rule {
	uint32_t policy_id, patch_id;
	uint8_t match, versions[16], nr_versions, nr_bad, nr_good;
	uint8_t bad[32][32], good[32][32];
	char *class_name;
	unsigned char *bytes;
	uint32_t len;
	int committed;
	struct patch_rule *next;
} patch_rule;

/* A weak class reference preserves the exact loaded class identity without
 * preventing its collection. Installed replacement bytes survive rule unload.
 */
typedef struct installed_patch {
	jweak klass;
	uint64_t generation; /* pending initial definition, until ClassPrepare */
	uint32_t policy_id;
	unsigned char *bytes;
	uint32_t len;
	struct installed_patch *next;
} installed_patch;

typedef struct method_match {
	uint64_t key;
	uint64_t loader_id, generation;
	uint32_t policy_id, hook_id;
	uint16_t load_kind;
	char *class_name, *name, *descriptor;
	int defined;
	int scope_only;
	uint16_t input_slot;
	input_rule *input;
	struct method_match *next;
} method_match;

typedef struct pending_class {
	uint64_t loader_id, generation;
	uint32_t defining_tid;
	char *name;
	struct pending_class *next;
} pending_class;

typedef struct source_claim {
	uint64_t loader_id, generation, epoch;
	uint8_t loader_kind;
	jobject domain; /* JNI global reference, released by the source worker */
	jobject loader; /* retained until system-loader identity is available */
} source_claim;

static JavaVM *g_vm;
static jvmtiEnv *g_jvmti;
static int g_sock = -1;
static int g_ring_fd = -1;
static void *g_ring_map = MAP_FAILED;
static size_t g_ring_len;
static struct tg_ring_hdr *g_ring;
static char g_control_path[sizeof(((struct sockaddr_un *)0)->sun_path)];
static pthread_mutex_t g_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_mutex_t g_ring_lock = PTHREAD_MUTEX_INITIALIZER;
static hook *g_hooks;
static patch_rule *g_patches;
static installed_patch *g_installed;
static size_t g_installed_count;
static uint8_t g_java_feature;
static method_match *g_methods;
static pending_class *g_pending_classes;
static size_t g_pending_class_count;
static pthread_mutex_t g_pending_class_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_mutex_t g_source_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t g_source_ready = PTHREAD_COND_INITIALIZER;
static source_claim g_source_queue[MAX_SOURCE_CLAIMS];
static size_t g_source_head, g_source_count;
static int g_source_worker_started;
static int g_source_worker_failed;
static uint64_t g_source_epoch = 1; /* guarded by g_lock */
static jobject g_system_loader; /* JNI global ref, guarded by g_lock */
static uint64_t g_next_key = 1;
static size_t g_method_count;
static uint64_t g_next_loader_id = 1;
static uint64_t g_next_generation = 1;
static _Thread_local scope_frame g_scope_frames[MAX_SCOPE_FRAMES];
static _Thread_local uint32_t g_scope_depth;
static int g_startup_initializing;
static int g_trace_transforms;
static int g_gc_events_available;
static int g_frame_pop_available;
static int g_input_locals_available;

/* GC events run while the JVM is stopped. This marker makes no JNI or JVMTI
 * calls; the kernel source collector invalidates object-address tokens.
 */
__attribute__((noinline, used, visibility("default")))
void tg_java_gc_transition(uint32_t stage)
{
	__asm__ __volatile__("" : : "r"(stage) : "memory");
}

static void JNICALL garbage_collection_start(jvmtiEnv *jvmti)
{
	(void)jvmti;
	tg_java_gc_transition(1);
}

static void JNICALL garbage_collection_finish(jvmtiEnv *jvmti)
{
	(void)jvmti;
	tg_java_gc_transition(2);
}

/* The kernel probe observes this call synchronously on the current JVM task.
 * Loader and generation identify the method's class callback without waiting
 * for ring consumption. This marker alone never proves source or trust.
 */
__attribute__((noinline, used, visibility("default")))
void tg_java_scope_transition(uint32_t operation, uint64_t key,
			      uint32_t depth, uint32_t flags,
			      uint64_t loader_id, uint64_t generation)
{
	__asm__ __volatile__("" : : "r"(operation), "r"(key), "r"(depth),
			     "r"(flags), "r"(loader_id), "r"(generation) : "memory");
}

/* A future kernel source join can observe both callback and submitted bytes
 * on the defining thread, keyed by the agent's loader/definition identity.
 * These snapshots do not themselves establish origin, final parser bytes, or
 * a higher-trust classification.
 */
__attribute__((noinline, used, visibility("default")))
void tg_java_class_bytes_transition(uint32_t stage, uint64_t loader_id,
				    uint64_t generation,
				    uint64_t kind_and_ns_tid,
				    const unsigned char *bytes,
				    uint32_t len)
{
	__asm__ __volatile__("" : : "r"(stage), "r"(loader_id),
		     "r"(generation), "r"(kind_and_ns_tid), "r"(bytes),
			     "r"(len) : "memory");
}

/* This marker is reached only after this agent has successfully applied its
 * own bytecode transform. The kernel still checks the original source and
 * final JVM parser bytes before it can accept the transformed definition.
 */
__attribute__((noinline, used, visibility("default")))
void tg_java_transform_transition(uint64_t loader_id, uint64_t generation,
				  const unsigned char *input,
				  uint32_t input_len,
				  const unsigned char *output,
				  uint32_t output_len)
{
	__asm__ __volatile__("" : : "r"(loader_id), "r"(generation),
			     "r"(input), "r"(input_len), "r"(output),
			     "r"(output_len) : "memory");
}

/* ClassPrepare is a separate witness. Its uprobe may mark a matching
 * callback/submission record, but source and parser proofs remain required.
 */
__attribute__((noinline, used, visibility("default")))
void tg_java_class_publication_transition(uint64_t loader_id,
					  uint64_t generation,
					  uint32_t defining_tid)
{
	__asm__ __volatile__("" : : "r"(loader_id), "r"(generation),
			     "r"(defining_tid) : "memory");
}

static uint64_t rd64(const unsigned char *p);

static uint16_t rd16(const unsigned char *p)
{
	return (uint16_t)p[0] | ((uint16_t)p[1] << 8);
}

static uint32_t rd32(const unsigned char *p)
{
	return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) |
	       ((uint32_t)p[3] << 24);
}

static void wr16(unsigned char *p, uint16_t v)
{
	p[0] = (unsigned char)v;
	p[1] = (unsigned char)(v >> 8);
}

static void wr32(unsigned char *p, uint32_t v)
{
	p[0] = (unsigned char)v;
	p[1] = (unsigned char)(v >> 8);
	p[2] = (unsigned char)(v >> 16);
	p[3] = (unsigned char)(v >> 24);
}

static void wr64(unsigned char *p, uint64_t v)
{
	for (int i = 0; i < 8; i++)
		p[i] = (unsigned char)(v >> (i * 8));
}

static int send_packet(uint16_t type, uint32_t seq, const void *payload,
		       size_t len)
{
	unsigned char *buf = calloc(1, sizeof(struct tg_msg_hdr) + len);
	if (!buf)
		return -1;
	wr16(buf, type);
	wr16(buf + 2, 0);
	wr32(buf + 4, seq);
	if (len)
		memcpy(buf + 8, payload, len);
	ssize_t n = send(g_sock, buf, 8 + len, MSG_NOSIGNAL);
	free(buf);
	return n == (ssize_t)(8 + len) ? 0 : -1;
}

static int receive_packet(unsigned char *buf, size_t cap, size_t *len,
			  int *passed_fd)
{
	struct iovec iov = {.iov_base = buf, .iov_len = cap};
	unsigned char control[CMSG_SPACE(sizeof(int))];
	struct msghdr msg = {.msg_iov = &iov,
			     .msg_iovlen = 1,
			     .msg_control = control,
			     .msg_controllen = sizeof(control)};
	ssize_t n;
	do {
		msg.msg_flags = 0;
		msg.msg_controllen = sizeof(control);
		n = recvmsg(g_sock, &msg, 0);
	} while (n < 0 && errno == EINTR);
	if (n < 0)
		return -1;
	if (n == 0) {
		errno = ECONNRESET;
		return -1;
	}
	if (n < 8 || (msg.msg_flags & (MSG_TRUNC | MSG_CTRUNC))) {
		errno = EPROTO;
		return -1;
	}
	*len = (size_t)n;
	*passed_fd = -1;
	for (struct cmsghdr *c = CMSG_FIRSTHDR(&msg); c;
	     c = CMSG_NXTHDR(&msg, c))
		if (c->cmsg_level == SOL_SOCKET && c->cmsg_type == SCM_RIGHTS &&
		    c->cmsg_len >= CMSG_LEN(sizeof(int))) {
			memcpy(passed_fd, CMSG_DATA(c), sizeof(int));
			break;
		}
	return 0;
}

static void ring_notify(void)
{
	if (atomic_load_explicit((_Atomic uint32_t *)&g_ring->consumer_waiting,
				 memory_order_relaxed)) {
		atomic_fetch_add_explicit((_Atomic uint32_t *)&g_ring->notify,
					  1, memory_order_release);
		syscall(SYS_futex, &g_ring->notify, FUTEX_WAKE, 1, NULL, NULL,
			0);
	}
}

static int ring_write(uint32_t type, const void *payload, uint32_t payload_len)
{
	pthread_mutex_lock(&g_ring_lock);
	if (!g_ring) {
		pthread_mutex_unlock(&g_ring_lock);
		return -1;
	}
	uint64_t data_size = g_ring->data_size;
	uint32_t length = (uint32_t)((sizeof(struct tg_rec_hdr) + payload_len +
				      TG_REC_ALIGN - 1) &
				     ~(TG_REC_ALIGN - 1));
	if (length > data_size) {
		pthread_mutex_unlock(&g_ring_lock);
		return -1;
	}
	uint64_t prod = atomic_load_explicit(
	    (_Atomic uint64_t *)&g_ring->producer_pos, memory_order_relaxed);
	uint64_t cons = atomic_load_explicit(
	    (_Atomic uint64_t *)&g_ring->consumer_pos, memory_order_acquire);
	uint64_t off = prod & (data_size - 1), tail = data_size - off,
		 need = length + (tail < length ? tail : 0);
	if (prod - cons + need > data_size) {
		if (type == TG_REC_METHOD_ENTRY)
			atomic_fetch_add(&g_ring->dropped, 1);
		else if (type == TG_REC_METHOD_DEF || type == TG_REC_CLASS_DEF)
			atomic_fetch_add(&g_ring->dropped_defs, 1);
		pthread_mutex_unlock(&g_ring_lock);
		return -1;
	}
	unsigned char *area = (unsigned char *)g_ring_map + TG_RING_HDR_SIZE;
	if (tail < length) {
		struct tg_rec_hdr *pad = (struct tg_rec_hdr *)(area + off);
		pad->len = 0;
		pad->type = TG_REC_PAD;
		memset((unsigned char *)pad + sizeof(*pad), 0,
		       tail - sizeof(*pad));
		atomic_store_explicit((_Atomic uint32_t *)&pad->len,
				      (uint32_t)tail, memory_order_release);
		prod += tail;
		off = 0;
	}
	struct tg_rec_hdr *hdr = (struct tg_rec_hdr *)(area + off);
	hdr->len = 0;
	hdr->type = type;
	if (payload_len)
		memcpy((unsigned char *)hdr + sizeof(*hdr), payload,
		       payload_len);
	memset((unsigned char *)hdr + sizeof(*hdr) + payload_len, 0,
	       length - sizeof(*hdr) - payload_len);
	atomic_store_explicit((_Atomic uint32_t *)&hdr->len, length,
			      memory_order_release);
	atomic_store_explicit((_Atomic uint64_t *)&g_ring->producer_pos,
			      prod + length, memory_order_release);
	ring_notify();
	pthread_mutex_unlock(&g_ring_lock);
	return 0;
}

static int emit_def(method_match *m)
{
	size_t cl = strlen(m->class_name), nl = strlen(m->name),
	       dl = strlen(m->descriptor);
	if (cl > 65535 || nl > 65535 || dl > 65535)
		return -1;
	unsigned char *p = calloc(1, 40 + cl + nl + dl);
	if (!p)
		return -1;
	wr64(p, m->key);
	wr64(p + 8, m->loader_id);
	wr64(p + 16, m->generation);
	wr32(p + 24, m->policy_id);
	wr32(p + 28, m->hook_id);
	wr16(p + 32, (uint16_t)cl);
	wr16(p + 34, (uint16_t)nl);
	wr16(p + 36, (uint16_t)dl);
	wr16(p + 38, m->load_kind);
	memcpy(p + 40, m->class_name, cl);
	memcpy(p + 40 + cl, m->name, nl);
	memcpy(p + 40 + cl + nl, m->descriptor, dl);
	int rc =
	    ring_write(TG_REC_METHOD_DEF, p, (uint32_t)(40 + cl + nl + dl));
	free(p);
	return rc;
}

static void emit_class_def(uint64_t loader_id, uint64_t generation,
			   uint16_t load_kind, const char *name,
			   const unsigned char *bytes, uint32_t byte_len)
{
	size_t cl = name ? strlen(name) : 0;
	if (cl > MAX_CLASS_NAME || cl > UINT16_MAX) {
		atomic_fetch_add(&g_ring->dropped_defs, 1);
		return;
	}
	unsigned char p[60 + MAX_CLASS_NAME] = {0};
	wr64(p, loader_id);
	wr64(p + 8, generation);
	wr32(p + 16, byte_len);
	wr16(p + 20, (uint16_t)cl);
	wr16(p + 22, load_kind);
	/* A digest is only a byte identity witness. It cannot prove that the JVM
	 * read those bytes from any particular file or mount.
	 */
	if (bytes && byte_len <= 128 * 1024)
		tg_sha256(bytes, byte_len, p + 24);
	if (bytes && byte_len >= 8 && bytes[0] == 0xca &&
	    bytes[1] == 0xfe && bytes[2] == 0xba && bytes[3] == 0xbe) {
		wr16(p + 56, ((uint16_t)bytes[4] << 8) | bytes[5]);
		wr16(p + 58, ((uint16_t)bytes[6] << 8) | bytes[7]);
	}
	if (cl)
		memcpy(p + 60, name, cl);
	(void)ring_write(TG_REC_CLASS_DEF, p, (uint32_t)(60 + cl));
}

/* Caller holds g_lock, including when called by the source worker. A full
 * ring cannot carry a per-class unknown record; the loss counter makes that
 * condition visible to the consumer and must never be treated as trust.
 */
static void emit_source_claim(uint64_t loader_id, uint64_t generation,
			      uint8_t loader_kind, uint16_t kind,
			      const unsigned char *url,
			      uint16_t url_len)
{
	unsigned char p[24 + TG_CLASS_SOURCE_URL_MAX] = {0};
	if (kind == TG_CLASS_SOURCE_URL) {
		if (!url || !url_len || url_len > TG_CLASS_SOURCE_URL_MAX) {
			kind = TG_CLASS_SOURCE_UNAVAILABLE;
			url_len = 0;
		}
	} else
		url_len = 0;
	wr64(p, loader_id);
	wr64(p + 8, generation);
	wr16(p + 16, kind);
	wr16(p + 18, url_len);
	p[20] = loader_kind;
	if (url_len)
		memcpy(p + 24, url, url_len);
	if (ring_write(TG_REC_CLASS_SOURCE_CLAIM, p, 24 + url_len) != 0 &&
	    g_ring)
		atomic_fetch_add(&g_ring->dropped_source_claims, 1);
}

/* Convert Java UTF-16 to strict UTF-8; JNI's modified UTF-8 is not suitable
 * for the ring because it can encode NUL and surrogate halves differently.
 */
static int copy_source_url(JNIEnv *jni, jstring value, unsigned char *out,
			   uint16_t *out_len)
{
	jsize chars = (*jni)->GetStringLength(jni, value);
	if ((*jni)->ExceptionCheck(jni) || chars <= 0 ||
	    chars > TG_CLASS_SOURCE_URL_MAX)
		return -1;
	const jchar *in = (*jni)->GetStringChars(jni, value, NULL);
	if (!in || (*jni)->ExceptionCheck(jni)) {
		if (in)
			(*jni)->ReleaseStringChars(jni, value, in);
		return -1;
	}
	size_t n = 0;
	int valid = 1;
	for (jsize i = 0; i < chars; i++) {
		uint32_t cp = in[i];
		if (cp >= 0xd800 && cp <= 0xdbff) {
			if (++i == chars || in[i] < 0xdc00 || in[i] > 0xdfff) {
				valid = 0;
				break;
			}
			cp = 0x10000 + ((cp - 0xd800) << 10) +
			     (in[i] - 0xdc00);
		} else if (cp >= 0xdc00 && cp <= 0xdfff) {
			valid = 0;
			break;
		}
		size_t width = cp < 0x80 ? 1 : cp < 0x800 ? 2 :
			       cp < 0x10000 ? 3 : 4;
		if (n + width > TG_CLASS_SOURCE_URL_MAX) {
			valid = 0;
			break;
		}
		if (width == 1)
			out[n++] = (unsigned char)cp;
		else {
			unsigned char prefix = width == 2 ? 0xc0 :
					       width == 3 ? 0xe0 : 0xf0;
			for (size_t shift = width - 1; shift > 0; shift--)
				out[n++] = shift == width - 1
						? (unsigned char)(prefix |
								  (cp >> (shift * 6)))
						: (unsigned char)(0x80 |
								  (cp >> (shift * 6) &
								   0x3f));
			out[n++] = (unsigned char)(0x80 | (cp & 0x3f));
		}
	}
	(*jni)->ReleaseStringChars(jni, value, in);
	if (!valid)
		return -1;
	*out_len = (uint16_t)n;
	return 0;
}

/* Only called by a daemon after VMInit, outside the class hook and locks.
 * Java supplied CodeSource/URL methods may execute arbitrary Java code.
 */
static uint16_t resolve_source_claim(JNIEnv *jni, jobject domain,
				     unsigned char *url, uint16_t *url_len)
{
	jclass domain_class = (*jni)->GetObjectClass(jni, domain);
	if (!domain_class || (*jni)->ExceptionCheck(jni))
		return TG_CLASS_SOURCE_UNAVAILABLE;
	jmethodID get_source = (*jni)->GetMethodID(
	    jni, domain_class, "getCodeSource", "()Ljava/security/CodeSource;");
	if (!get_source || (*jni)->ExceptionCheck(jni))
		return TG_CLASS_SOURCE_UNAVAILABLE;
	jobject source = (*jni)->CallObjectMethod(jni, domain, get_source);
	if ((*jni)->ExceptionCheck(jni))
		return TG_CLASS_SOURCE_UNAVAILABLE;
	if (!source)
		return TG_CLASS_SOURCE_NO_CODE_SOURCE;
	jclass source_class = (*jni)->GetObjectClass(jni, source);
	if (!source_class || (*jni)->ExceptionCheck(jni))
		return TG_CLASS_SOURCE_UNAVAILABLE;
	jmethodID get_location = (*jni)->GetMethodID(
	    jni, source_class, "getLocation", "()Ljava/net/URL;");
	if (!get_location || (*jni)->ExceptionCheck(jni))
		return TG_CLASS_SOURCE_UNAVAILABLE;
	jobject location = (*jni)->CallObjectMethod(jni, source,
						   get_location);
	if ((*jni)->ExceptionCheck(jni))
		return TG_CLASS_SOURCE_UNAVAILABLE;
	/* ClassLoader.defineClass can use a default ProtectionDomain whose
	 * CodeSource exists but has no location. This is a missing source claim,
	 * not proof that the loader did not read class bytes from an artifact.
	 */
	if (!location)
		return TG_CLASS_SOURCE_NO_CODE_SOURCE;
	jclass url_class = (*jni)->GetObjectClass(jni, location);
	if (!url_class || (*jni)->ExceptionCheck(jni))
		return TG_CLASS_SOURCE_UNAVAILABLE;
	jmethodID to_external = (*jni)->GetMethodID(
	    jni, url_class, "toExternalForm", "()Ljava/lang/String;");
	if (!to_external || (*jni)->ExceptionCheck(jni))
		return TG_CLASS_SOURCE_UNAVAILABLE;
	jstring value = (jstring)(*jni)->CallObjectMethod(jni, location,
							    to_external);
	if (!value || (*jni)->ExceptionCheck(jni) ||
	    copy_source_url(jni, value, url, url_len) != 0)
		return TG_CLASS_SOURCE_UNAVAILABLE;
	return TG_CLASS_SOURCE_URL;
}

static void source_worker_fail(JNIEnv *jni)
{
	/* An attach failure leaves at most MAX_SOURCE_CLAIMS global references
	 * pinned because JNI is unavailable. With JNI, release them normally.
	 */
	source_claim lost[MAX_SOURCE_CLAIMS];
	size_t count = 0;
	pthread_mutex_lock(&g_source_lock);
	g_source_worker_failed = 1;
	g_source_worker_started = 0;
	while (g_source_count) {
		lost[count++] = g_source_queue[g_source_head];
		g_source_head = (g_source_head + 1) % MAX_SOURCE_CLAIMS;
		g_source_count--;
	}
	pthread_mutex_unlock(&g_source_lock);
	if (jni)
		for (size_t i = 0; i < count; i++)
		{
			(*jni)->DeleteGlobalRef(jni, lost[i].domain);
			if (lost[i].loader)
				(*jni)->DeleteGlobalRef(jni, lost[i].loader);
		}
	pthread_mutex_lock(&g_lock);
	for (size_t i = 0; i < count; i++)
		if (lost[i].epoch == g_source_epoch && g_ring)
			emit_source_claim(lost[i].loader_id,
						  lost[i].generation,
						  lost[i].loader_kind,
						  TG_CLASS_SOURCE_UNAVAILABLE,
						  NULL, 0);
	pthread_mutex_unlock(&g_lock);
}

/* Cache the exact system loader object after VMInit. A custom system loader
 * remains a system loader by identity, but this says nothing about bytes.
 */
static void cache_system_loader(JNIEnv *jni)
{
	if ((*jni)->PushLocalFrame(jni, 8) != JNI_OK)
		goto clear;
	jclass klass = (*jni)->FindClass(jni, "java/lang/ClassLoader");
	if (!klass || (*jni)->ExceptionCheck(jni))
		goto pop;
	jmethodID get_system = (*jni)->GetStaticMethodID(
	    jni, klass, "getSystemClassLoader", "()Ljava/lang/ClassLoader;");
	if (!get_system || (*jni)->ExceptionCheck(jni))
		goto pop;
	jobject loader = (*jni)->CallStaticObjectMethod(jni, klass, get_system);
	if (!loader || (*jni)->ExceptionCheck(jni))
		goto pop;
	/* A user-supplied java.system.class.loader is also returned by this
	 * method. Only the JDK 21 built-in AppClassLoader is eligible for the
	 * bounded startup-artifact profile. All other loaders stay unknown.
	 */
	jclass actual_class = (*jni)->GetObjectClass(jni, loader);
	if (!actual_class || (*jni)->ExceptionCheck(jni))
		goto pop;
	char *signature = NULL;
	if ((*g_jvmti)->GetClassSignature(g_jvmti, actual_class,
					     &signature, NULL) != JVMTI_ERROR_NONE)
		goto pop;
	int builtin = signature && strcmp(signature,
		"Ljdk/internal/loader/ClassLoaders$AppClassLoader;") == 0;
	(*g_jvmti)->Deallocate(g_jvmti, (unsigned char *)signature);
	if (!builtin)
		goto pop;
	jobject global = (*jni)->NewGlobalRef(jni, loader);
	if (!global || (*jni)->ExceptionCheck(jni)) {
		if (global)
			(*jni)->DeleteGlobalRef(jni, global);
		goto pop;
	}
	pthread_mutex_lock(&g_lock);
	if (!g_system_loader) {
		g_system_loader = global;
		global = NULL;
	}
	pthread_mutex_unlock(&g_lock);
	if (global)
		(*jni)->DeleteGlobalRef(jni, global);
pop:
	(*jni)->PopLocalFrame(jni, NULL);
clear:
	if ((*jni)->ExceptionCheck(jni))
		(*jni)->ExceptionClear(jni);
}

static void *source_worker(void *unused)
{
	(void)unused;
	JNIEnv *jni = NULL;
	JavaVMAttachArgs args = {.version = JNI_VERSION_1_6,
				 .name = "tetragon-jvmti-source",
				 .group = NULL};
	if ((*g_vm)->AttachCurrentThreadAsDaemon(g_vm, (void **)&jni, &args) !=
	    JNI_OK) {
		source_worker_fail(NULL);
		return NULL;
	}
	/* VMInit can launch this thread before its callback returns. Wait for the
	 * live phase before any Java method call or queued domain inspection.
	 */
	for (;;) {
		jvmtiPhase phase;
		jvmtiError err = (*g_jvmti)->GetPhase(g_jvmti, &phase);
		if (err == JVMTI_ERROR_NONE && phase == JVMTI_PHASE_LIVE)
			break;
		if (err != JVMTI_ERROR_NONE || phase == JVMTI_PHASE_DEAD) {
			source_worker_fail(jni);
			(*g_vm)->DetachCurrentThread(g_vm);
			return NULL;
		}
		struct timespec pause = {.tv_nsec = 1000000};
		nanosleep(&pause, NULL);
	}
	cache_system_loader(jni);
	for (;;) {
		pthread_mutex_lock(&g_source_lock);
		while (!g_source_count)
			pthread_cond_wait(&g_source_ready, &g_source_lock);
		source_claim claim = g_source_queue[g_source_head];
		g_source_head = (g_source_head + 1) % MAX_SOURCE_CLAIMS;
		g_source_count--;
		pthread_mutex_unlock(&g_source_lock);

		unsigned char url[TG_CLASS_SOURCE_URL_MAX];
		uint16_t url_len = 0, kind = TG_CLASS_SOURCE_UNAVAILABLE;
		uint8_t loader_kind = TG_CLASS_LOADER_BOOTSTRAP;
		if (claim.loader)
			loader_kind = g_system_loader
				? ((*jni)->IsSameObject(jni, claim.loader,
							  g_system_loader)
					? TG_CLASS_LOADER_SYSTEM
					: TG_CLASS_LOADER_OTHER)
				: TG_CLASS_LOADER_UNKNOWN;
		if ((*jni)->PushLocalFrame(jni, 16) == JNI_OK) {
			kind = resolve_source_claim(jni, claim.domain, url,
						    &url_len);
			if ((*jni)->ExceptionCheck(jni))
				(*jni)->ExceptionClear(jni);
			(*jni)->PopLocalFrame(jni, NULL);
		} else if ((*jni)->ExceptionCheck(jni))
			(*jni)->ExceptionClear(jni);
		(*jni)->DeleteGlobalRef(jni, claim.domain);
		if (claim.loader)
			(*jni)->DeleteGlobalRef(jni, claim.loader);
		pthread_mutex_lock(&g_lock);
		if (claim.epoch == g_source_epoch && g_ring)
			emit_source_claim(claim.loader_id, claim.generation,
					  loader_kind, kind, url, url_len);
		pthread_mutex_unlock(&g_lock);
	}
	return NULL;
}

static int start_source_worker(void)
{
	pthread_mutex_lock(&g_source_lock);
	if (g_source_worker_started) {
		pthread_mutex_unlock(&g_source_lock);
		return 0;
	}
	g_source_worker_failed = 0;
	g_source_worker_started = 1;
	pthread_t thread;
	int err = pthread_create(&thread, NULL, source_worker, NULL);
	if (err)
		g_source_worker_started = 0;
	pthread_mutex_unlock(&g_source_lock);
	if (err)
		return -1;
	pthread_detach(thread);
	return 0;
}

/* No Java methods run in ClassFileLoadHook. NewGlobalRef is valid in the
 * start/live phases (the agent does not request primordial hook events).
 */
static void queue_source_claim(JNIEnv *jni, uint64_t loader_id,
			       uint64_t generation, jobject loader,
			       jobject domain)
{
	if (!g_ring)
		return;
	uint8_t loader_kind = TG_CLASS_LOADER_UNKNOWN;
	if (!loader)
		loader_kind = TG_CLASS_LOADER_BOOTSTRAP;
	if (!domain) {
		emit_source_claim(loader_id, generation,
				  loader_kind, TG_CLASS_SOURCE_NULL_DOMAIN,
				  NULL, 0);
		return;
	}
	if (!jni) {
		emit_source_claim(loader_id, generation,
				  loader_kind, TG_CLASS_SOURCE_UNAVAILABLE,
				  NULL, 0);
		return;
	}
	pthread_mutex_lock(&g_source_lock);
	if (g_source_worker_failed || g_source_count == MAX_SOURCE_CLAIMS) {
		pthread_mutex_unlock(&g_source_lock);
		emit_source_claim(loader_id, generation,
				  loader_kind, TG_CLASS_SOURCE_UNAVAILABLE,
				  NULL, 0);
		return;
	}
	jobject global = (*jni)->NewGlobalRef(jni, domain);
	jobject loader_global = NULL;
	if (global && loader && !(*jni)->ExceptionCheck(jni))
		loader_global = (*jni)->NewGlobalRef(jni, loader);
	if (!global || (loader && !loader_global) ||
	    (*jni)->ExceptionCheck(jni)) {
		if (global)
			(*jni)->DeleteGlobalRef(jni, global);
		if (loader_global)
			(*jni)->DeleteGlobalRef(jni, loader_global);
		if ((*jni)->ExceptionCheck(jni))
			(*jni)->ExceptionClear(jni);
		pthread_mutex_unlock(&g_source_lock);
		emit_source_claim(loader_id, generation,
				  loader_kind, TG_CLASS_SOURCE_UNAVAILABLE,
				  NULL, 0);
		return;
	}
	size_t tail = (g_source_head + g_source_count) % MAX_SOURCE_CLAIMS;
	g_source_queue[tail] = (source_claim){.loader_id = loader_id,
					       .generation = generation,
					       .epoch = g_source_epoch,
					       .loader_kind = loader_kind,
					       .domain = global,
					       .loader = loader_global};
	g_source_count++;
	pthread_cond_signal(&g_source_ready);
	pthread_mutex_unlock(&g_source_lock);
}

/* A failed or concurrent definition can leave the same loader/name pending.
 * ClassPrepare is accepted only when exactly one initial callback matches.
 * Ambiguous candidates are all discarded, never promoted by name alone.
 */
static void remember_pending_class(uint64_t loader_id, uint64_t generation,
				   const char *name, uint32_t defining_tid)
{
	if (!name || !defining_tid || strlen(name) > MAX_CLASS_NAME)
		return;
	pending_class *entry = calloc(1, sizeof(*entry));
	if (entry)
		entry->name = strdup(name);
	if (!entry || !entry->name) {
		free(entry);
		atomic_fetch_add(&g_ring->dropped_defs, 1);
		return;
	}
	entry->loader_id = loader_id;
	entry->generation = generation;
	entry->defining_tid = defining_tid;
	pthread_mutex_lock(&g_pending_class_lock);
	if (g_pending_class_count == MAX_PENDING_CLASSES) {
		pthread_mutex_unlock(&g_pending_class_lock);
		free(entry->name);
		free(entry);
		atomic_fetch_add(&g_ring->dropped_defs, 1);
		return;
	}
	entry->next = g_pending_classes;
	g_pending_classes = entry;
	g_pending_class_count++;
	pthread_mutex_unlock(&g_pending_class_lock);
}

static uint64_t take_unique_pending_class(uint64_t loader_id, const char *name,
					  uint32_t *defining_tid)
{
	uint64_t generation = 0;
	unsigned int matches = 0;
	*defining_tid = 0;
	pthread_mutex_lock(&g_pending_class_lock);
	pending_class **next = &g_pending_classes;
	while (*next) {
		pending_class *entry = *next;
		if (entry->loader_id != loader_id || strcmp(entry->name, name)) {
			next = &entry->next;
			continue;
		}
		*next = entry->next;
		generation = entry->generation;
		*defining_tid = entry->defining_tid;
		matches++;
		g_pending_class_count--;
		free(entry->name);
		free(entry);
	}
	pthread_mutex_unlock(&g_pending_class_lock);
	if (matches != 1)
		*defining_tid = 0;
	return matches == 1 ? generation : 0;
}

static int eq(const char *a, const char *b)
{
	return a && b && strcmp(a, b) == 0;
}

static int method_allowed(hook *h, const char *name, const char *desc)
{
	if (h->nr_methods == 0)
		return 1;
	for (uint16_t i = 0; i < h->nr_methods; i++)
		if (eq(h->methods[i].name, name) &&
		    (!h->methods[i].descriptor[0] ||
		     eq(h->methods[i].descriptor, desc)))
			return 1;
	return 0;
}

static input_rule *method_input(hook *h, const char *name,
				const char *desc)
{
	for (uint16_t i = 0; i < h->nr_methods; i++)
		if (h->methods[i].input && eq(h->methods[i].name, name) &&
		    eq(h->methods[i].descriptor, desc))
			return h->methods[i].input;
	return NULL;
}

/* JVM local slots include the receiver for instance methods. The policy
 * descriptor is checked again against the class's actual method descriptor.
 */
static int input_argument_slot(const char *desc, uint8_t argument,
			       uint8_t kind, int is_static)
{
	if (!desc || desc[0] != '(' || argument > 15)
		return -1;
	int slot = is_static ? 0 : 1, index = 0;
	for (size_t i = 1; desc[i] && desc[i] != ')';) {
		size_t start = i;
		while (desc[i] == '[')
			i++;
		if (!desc[i])
			return -1;
		int wide = 0;
		if (desc[i] == 'L') {
			const char *end = strchr(desc + i, ';');
			if (!end || end == desc + i + 1)
				return -1;
			i = (size_t)(end - desc) + 1;
		} else {
			if (!strchr("BCDFIJSZ", desc[i]))
				return -1;
			wide = start == i && (desc[i] == 'J' || desc[i] == 'D');
			i++;
		}
		if (index++ == argument) {
			const char *expect = kind == TG_INPUT_STRING
						 ? "Ljava/lang/String;" : "[B";
			return strlen(expect) == i - start &&
			       strncmp(desc + start, expect, i - start) == 0
				   ? slot : -1;
		}
		slot += wide ? 2 : 1;
	}
	return -1;
}

static int class_allowed(hook *h, const char *name)
{
	if (h->kind == TG_HOOK_SCOPE_ALL)
		return 1;
	if (h->kind == TG_HOOK_CLASS)
		return eq(h->class_name, name);
	size_t n = strlen(h->class_name);
	return strncmp(h->class_name, name, n) == 0;
}

static method_match *find_method(const char *class_name, const char *name,
				 const char *desc, uint64_t loader_id,
				 uint64_t generation, uint32_t policy_id,
				 uint32_t hook_id)
{
	for (method_match *m = g_methods; m; m = m->next)
		if (m->loader_id == loader_id &&
		    m->generation == generation &&
		    m->policy_id == policy_id && m->hook_id == hook_id &&
		    eq(m->class_name, class_name) && eq(m->name, name) &&
		    eq(m->descriptor, desc))
			return m;
	return NULL;
}

static method_match *add_method(const char *class_name, const char *name,
				const char *desc, uint64_t loader_id,
				uint64_t generation, uint16_t load_kind,
				uint32_t policy_id,
				uint32_t hook_id, int scope_only,
				const input_rule *input, int is_static)
{
	method_match *found =
	    find_method(class_name, name, desc, loader_id, generation,
			policy_id, hook_id);
	if (found)
		return found;
	if (g_method_count >= MAX_METHODS || g_next_key == 0)
		return NULL;
	method_match *m = calloc(1, sizeof(*m));
	if (!m)
		return NULL;
	m->key = g_next_key++;
	m->loader_id = loader_id;
	m->generation = generation;
	m->load_kind = load_kind;
	m->policy_id = policy_id;
	m->hook_id = hook_id;
	m->scope_only = scope_only;
	if (input) {
		int slot = input_argument_slot(desc, input->argument,
					       input->kind, is_static);
		if (slot < 0) {
			free(m);
			return NULL;
		}
		m->input = malloc(sizeof(*m->input));
		if (!m->input) {
			free(m);
			return NULL;
		}
		*m->input = *input;
		m->input_slot = (uint16_t)slot;
	}
	m->class_name = strdup(class_name);
	m->name = strdup(name);
	m->descriptor = strdup(desc);
	if (!m->class_name || !m->name || !m->descriptor) {
		free(m->input);
		free(m->class_name);
		free(m->name);
		free(m->descriptor);
		free(m);
		return NULL;
	}
	m->next = g_methods;
	g_methods = m;
	g_method_count++;
	return m;
}

static char *get_string(const unsigned char *p, size_t len, size_t *off)
{
	if (*off + 2 > len)
		return NULL;
	uint16_t n = rd16(p + *off);
	*off += 2;
	if (n > len - *off)
		return NULL;
	char *s = calloc(1, (size_t)n + 1);
	if (!s)
		return NULL;
	memcpy(s, p + *off, n);
	*off += n;
	return s;
}

static void free_hook(hook *h)
{
	if (!h)
		return;
	free(h->class_name);
	for (uint16_t i = 0; i < h->nr_methods; i++) {
		free(h->methods[i].name);
		free(h->methods[i].descriptor);
		free(h->methods[i].input);
	}
	free(h->methods);
	free(h);
}

static int valid_input_condition(const input_condition *c)
{
	if (c->op < TG_INPUT_LENGTH_AT_LEAST ||
	    c->op > TG_INPUT_CONTAINS || c->value_len > TG_INPUT_MAX_VALUE)
		return 0;
	switch (c->op) {
	case TG_INPUT_LENGTH_AT_LEAST:
	case TG_INPUT_LENGTH_AT_MOST:
	case TG_INPUT_LENGTH_EQUALS:
		return c->number >= 0 && c->number <= TG_INPUT_MAX_LENGTH &&
		       c->modulus == 0 && c->offset == 0 &&
		       c->value_len == 0;
	case TG_INPUT_LENGTH_MODULO:
		return c->modulus > 0 && c->modulus <= TG_INPUT_MAX_LENGTH &&
		       c->number >= 0 && c->number < c->modulus &&
		       c->offset == 0 && c->value_len == 0;
	case TG_INPUT_AT:
		return c->number == 0 && c->modulus == 0 &&
		       c->offset > -TG_INPUT_MAX_LENGTH &&
		       c->offset < TG_INPUT_MAX_LENGTH && c->value_len == 1;
	default:
		return c->number == 0 && c->modulus == 0 &&
		       c->offset == 0 && c->value_len > 0;
	}
}

static input_rule *parse_input_rule(const unsigned char *p, size_t len,
				    size_t *off)
{
	if (len - *off < 5)
		return NULL;
	input_rule *r = calloc(1, sizeof(*r));
	if (!r)
		return NULL;
	r->argument = p[(*off)++];
	r->kind = p[(*off)++];
	r->action = p[(*off)++];
	r->on_unknown = p[(*off)++];
	r->groups = p[(*off)++];
	if (r->argument > 15 ||
	    (r->kind != TG_INPUT_STRING && r->kind != TG_INPUT_BYTE_ARRAY) ||
	    r->action < TG_INPUT_LOG_ONLY ||
	    r->action > TG_INPUT_TERMINATE_JVM ||
	    (r->on_unknown != TG_INPUT_UNKNOWN_IGNORE &&
	     r->on_unknown != TG_INPUT_UNKNOWN_APPLY) ||
	    r->groups == 0 || r->groups > TG_INPUT_MAX_GROUPS)
		goto bad;
	for (uint8_t g = 0; g < r->groups; g++) {
		if (*off == len)
			goto bad;
		input_group *group = &r->any_of[g];
		group->count = p[(*off)++];
		if (group->count == 0 ||
		    group->count > TG_INPUT_MAX_CONDITIONS)
			goto bad;
		for (uint8_t i = 0; i < group->count; i++) {
			if (len - *off < 14)
				goto bad;
			input_condition *c = &group->conditions[i];
			c->op = p[(*off)++];
			c->number = (int32_t)rd32(p + *off);
			*off += 4;
			c->modulus = (int32_t)rd32(p + *off);
			*off += 4;
			c->offset = (int32_t)rd32(p + *off);
			*off += 4;
			c->value_len = p[(*off)++];
			if (c->value_len > TG_INPUT_MAX_VALUE ||
			    c->value_len > len - *off)
				goto bad;
			memcpy(c->value, p + *off, c->value_len);
			*off += c->value_len;
			if (!valid_input_condition(c))
				goto bad;
			if (r->kind == TG_INPUT_STRING)
				for (uint8_t b = 0; b < c->value_len; b++)
					if (c->value[b] > 0x7f)
						goto bad;
		}
	}
	return r;
bad:
	free(r);
	return NULL;
}

static hook *parse_hook(const unsigned char *p, size_t len)
{
	if (len < 14)
		return NULL;
	hook *h = calloc(1, sizeof(*h));
	if (!h)
		return NULL;
	h->policy_id = rd32(p);
	h->hook_id = rd32(p + 4);
	h->kind = p[8];
	h->nr_methods = rd16(p + 10);
	size_t off = 12;
	if (h->kind != TG_HOOK_CLASS && h->kind != TG_HOOK_PREFIX &&
	    h->kind != TG_HOOK_SCOPE_ALL)
		goto fail;
	h->class_name = get_string(p, len, &off);
	if (!h->class_name)
		goto fail;
	if (h->kind == TG_HOOK_SCOPE_ALL &&
	    (h->class_name[0] || h->nr_methods))
		goto fail;
	if (h->nr_methods) {
		h->methods = calloc(h->nr_methods, sizeof(*h->methods));
		if (!h->methods)
			goto fail;
	}
	for (uint16_t i = 0; i < h->nr_methods; i++) {
		h->methods[i].name = get_string(p, len, &off);
		h->methods[i].descriptor = get_string(p, len, &off);
		if (!h->methods[i].name || !h->methods[i].descriptor)
			goto fail;
		if (off == len || p[off] > 1)
			goto fail;
		if (p[off++] == 1) {
			if (!h->methods[i].descriptor[0] ||
			    !g_input_locals_available)
				goto fail;
			h->methods[i].input = parse_input_rule(p, len, &off);
			if (!h->methods[i].input)
				goto fail;
		}
	}
	if (off != len)
		goto fail;
	return h;
fail:
	free_hook(h);
	return NULL;
}

static void free_patch(patch_rule *r)
{
	if (!r)
		return;
	free(r->class_name);
	free(r->bytes);
	free(r);
}

static patch_rule *parse_patch(const unsigned char *p, size_t len)
{
	if (len < 18)
		return NULL;
	patch_rule *r = calloc(1, sizeof(*r));
	if (!r)
		return NULL;
	r->policy_id = rd32(p);
	r->patch_id = rd32(p + 4);
	r->match = p[8];
	r->nr_versions = p[9];
	r->nr_bad = p[10];
	r->nr_good = p[11];
	size_t off = 12;
	r->class_name = get_string(p, len, &off);
	if (!r->class_name || !r->class_name[0] ||
	    strlen(r->class_name) != rd16(p + 12) ||
	    strlen(r->class_name) > MAX_CLASS_NAME ||
	    (r->match != TG_PATCH_KNOWN_BAD &&
	     r->match != TG_PATCH_NOT_KNOWN_GOOD) ||
	    r->nr_versions == 0 || r->nr_versions > 16 ||
	    r->nr_bad > 32 || r->nr_good == 0 || r->nr_good > 32 ||
	    (r->match == TG_PATCH_KNOWN_BAD && r->nr_bad == 0) ||
	    (r->match == TG_PATCH_NOT_KNOWN_GOOD && r->nr_bad != 0) ||
	    len - off < (size_t)r->nr_versions +
		(size_t)(r->nr_bad + r->nr_good) * 32 + 4)
		goto fail;
	for (uint8_t i = 0; i < r->nr_versions; i++)
		r->versions[i] = p[off++];
	for (uint8_t i = 0; i < r->nr_bad; i++) {
		memcpy(r->bad[i], p + off, 32);
		off += 32;
	}
	for (uint8_t i = 0; i < r->nr_good; i++) {
		memcpy(r->good[i], p + off, 32);
		off += 32;
	}
	r->len = rd32(p + off);
	off += 4;
	if (r->len < 10 || r->len > TG_PATCH_MAX_CLASSFILE ||
	    r->len != len - off || rd32(p + off) != 0xbebafeca)
		goto fail;
	/* Class files store the magic in big endian. */
	if (p[off] != 0xca || p[off + 1] != 0xfe ||
	    p[off + 2] != 0xba || p[off + 3] != 0xbe)
		goto fail;
	uint16_t major = ((uint16_t)p[off + 6] << 8) | p[off + 7];
	if (major < 45)
		goto fail;
	for (uint8_t i = 0; i < r->nr_versions; i++)
		if (!r->versions[i] ||
		    major > (uint16_t)(44 + r->versions[i]))
			goto fail;
	r->bytes = malloc(r->len);
	if (!r->bytes)
		goto fail;
	memcpy(r->bytes, p + off, r->len);
	uint8_t digest[32];
	tg_sha256(r->bytes, r->len, digest);
	int good = 0;
	for (uint8_t i = 0; i < r->nr_good; i++)
		good |= memcmp(digest, r->good[i], 32) == 0;
	if (!good)
		goto fail;
	return r;
fail:
	free_patch(r);
	return NULL;
}

static int patch_matches(patch_rule *r, const char *name,
			 const unsigned char *bytes, size_t len)
{
	if (!r->committed || !name || !eq(r->class_name, name))
		return 0;
	int version = 0;
	for (uint8_t i = 0; i < r->nr_versions; i++)
		version |= r->versions[i] == g_java_feature;
	if (!version)
		return 0;
	uint8_t digest[32];
	tg_sha256(bytes, len, digest);
	if (r->match == TG_PATCH_KNOWN_BAD) {
		for (uint8_t i = 0; i < r->nr_bad; i++)
			if (memcmp(digest, r->bad[i], 32) == 0)
				return 1;
		return 0;
	}
	for (uint8_t i = 0; i < r->nr_good; i++)
		if (memcmp(digest, r->good[i], 32) == 0)
			return 0;
	return 1;
}

typedef struct {
	unsigned char *p;
	size_t n, cap;
} buffer;

typedef struct {
	uint8_t tag;
	const unsigned char *bytes;
	uint16_t len;
} cp_entry;

typedef struct call_plan {
	method_match *match;
	uint16_t long_index;
	struct call_plan *next;
} call_plan;

typedef struct {
	uint16_t name_index, desc_index;
	call_plan *calls;
	size_t count;
} method_plan;

static uint16_t be16(const unsigned char *p)
{
	return ((uint16_t)p[0] << 8) | p[1];
}

static uint32_t be32(const unsigned char *p)
{
	return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
	       ((uint32_t)p[2] << 8) | p[3];
}

static void put_be16(unsigned char *p, uint16_t v)
{
	p[0] = (unsigned char)(v >> 8);
	p[1] = (unsigned char)v;
}

static void put_be32(unsigned char *p, uint32_t v)
{
	p[0] = (unsigned char)(v >> 24);
	p[1] = (unsigned char)(v >> 16);
	p[2] = (unsigned char)(v >> 8);
	p[3] = (unsigned char)v;
}

static int append(buffer *b, const void *p, size_t n)
{
	if (n > SIZE_MAX - b->n)
		return -1;
	if (b->n + n > b->cap) {
		size_t cap = b->cap ? b->cap : 256;
		while (cap < b->n + n) {
			if (cap > SIZE_MAX / 2)
				return -1;
			cap *= 2;
		}
		unsigned char *q = realloc(b->p, cap);
		if (!q)
			return -1;
		b->p = q;
		b->cap = cap;
	}
	memcpy(b->p + b->n, p, n);
	b->n += n;
	return 0;
}

static int append_u2(buffer *b, uint16_t v)
{
	unsigned char p[2];
	put_be16(p, v);
	return append(b, p, 2);
}

static int append_u4(buffer *b, uint32_t v)
{
	unsigned char p[4];
	put_be32(p, v);
	return append(b, p, 4);
}

static int bounds(size_t off, size_t n, size_t total)
{
	return off <= total && n <= total - off;
}

static char *cp_string(cp_entry *cp, uint16_t idx)
{
	if (!cp[idx].tag || cp[idx].tag != 1)
		return NULL;
	char *s = calloc(1, (size_t)cp[idx].len + 1);
	if (!s)
		return NULL;
	memcpy(s, cp[idx].bytes, cp[idx].len);
	return s;
}

static int skip_member(const unsigned char *d, size_t len, size_t *off)
{
	if (!bounds(*off, 8, len))
		return -1;
	uint16_t attrs = be16(d + *off + 6);
	*off += 8;
	for (uint16_t i = 0; i < attrs; i++) {
		if (!bounds(*off, 6, len))
			return -1;
		uint32_t n = be32(d + *off + 2);
		*off += 6;
		if (!bounds(*off, n, len))
			return -1;
		*off += n;
	}
	return 0;
}

static int safe_bytecode(const unsigned char *code, uint32_t len)
{
	uint32_t pc = 0;
	while (pc < len) {
		uint8_t op = code[pc];
		uint32_t n = 1;
		if (op == 0xaa || op == 0xab) {
			uint32_t pad = (4 - ((pc + 1) & 3)) & 3;
			uint32_t base = pc + 1 + pad;
			if (!bounds(base, op == 0xaa ? 12 : 8, len))
				return 0;
			if (op == 0xaa) {
				int32_t low = (int32_t)be32(code + base + 4),
					high = (int32_t)be32(code + base + 8);
				if (high < low)
					return 0;
				uint64_t entries =
				    (uint64_t)((int64_t)high - low + 1);
				uint64_t size = 1 + pad + 12 + entries * 4;
				if (size > UINT32_MAX)
					return 0;
				n = (uint32_t)size;
			} else {
				int32_t pairs = (int32_t)be32(code + base + 4);
				if (pairs < 0)
					return 0;
				uint64_t size =
				    1 + pad + 8 + (uint64_t)pairs * 8;
				if (size > UINT32_MAX)
					return 0;
				n = (uint32_t)size;
			}
		}
		/* Only new, anewarray, checkcast and instanceof in the 0xbb-0xc1
		 * range carry a two-byte operand. arraylength and athrow do not.
		 */
		if (op == 0x10 || op == 0x12 || op == 0x15 || op == 0x16 ||
		    op == 0x17 || op == 0x18 || op == 0x19 || op == 0x36 ||
		    op == 0x37 || op == 0x38 || op == 0x39 || op == 0x3a ||
		    op == 0xa9 || op == 0xbc)
			n = 2;
		else if (op == 0x11 || op == 0x13 || op == 0x14 ||
			 (op >= 0x99 && op <= 0xa8) || op == 0x84 ||
			 (op >= 0xb2 && op <= 0xb8) ||
			 op == 0xbb || op == 0xbd || op == 0xc0 ||
			 op == 0xc1 || op == 0xc6 || op == 0xc7)
			n = 3;
		else if (op == 0xb9 || op == 0xba)
			n = 5;
		else if (op == 0xc5)
			n = 4;
		else if (op == 0xc8 || op == 0xc9)
			n = 5;
		else if (op == 0xc4) {
			if (pc + 1 >= len)
				return 0;
			n = code[pc + 1] == 0x84 ? 6 : 4;
		}
		if (!bounds(pc, n, len))
			return 0;
		pc += n;
	}
	return 1;
}

static int copy_verification_type(const unsigned char *src, size_t len,
				  size_t *off, uint32_t prefix, buffer *out)
{
	if (!bounds(*off, 1, len))
		return -1;
	uint8_t tag = src[(*off)++];
	append(out, &tag, 1);
	if (tag == 7) {
		if (!bounds(*off, 2, len))
			return -1;
		append(out, src + *off, 2);
		*off += 2;
	} else if (tag == 8) {
		if (!bounds(*off, 2, len))
			return -1;
		uint16_t pc = be16(src + *off);
		if (pc + prefix > 65535)
			return -1;
		append_u2(out, (uint16_t)(pc + prefix));
		*off += 2;
	} else if (tag > 8)
		return -1;
	return 0;
}

static int copy_element_value(const unsigned char *src, size_t len, size_t *off,
			      buffer *out);

static int copy_annotation(const unsigned char *src, size_t len, size_t *off,
			   buffer *out)
{
	if (!bounds(*off, 4, len))
		return -1;
	append(out, src + *off, 4);
	uint16_t pairs = be16(src + *off + 2);
	*off += 4;
	for (uint16_t i = 0; i < pairs; i++) {
		if (!bounds(*off, 2, len))
			return -1;
		append(out, src + *off, 2);
		*off += 2;
		if (copy_element_value(src, len, off, out))
			return -1;
	}
	return 0;
}

static int copy_element_value(const unsigned char *src, size_t len, size_t *off,
			      buffer *out)
{
	if (!bounds(*off, 1, len))
		return -1;
	uint8_t tag = src[*off];
	append(out, src + *off, 1);
	(*off)++;
	if (strchr("BCDFIJSZs", tag)) {
		if (!bounds(*off, 2, len))
			return -1;
		append(out, src + *off, 2);
		*off += 2;
		return 0;
	}
	if (tag == 'e') {
		if (!bounds(*off, 4, len))
			return -1;
		append(out, src + *off, 4);
		*off += 4;
		return 0;
	}
	if (tag == 'c') {
		if (!bounds(*off, 2, len))
			return -1;
		append(out, src + *off, 2);
		*off += 2;
		return 0;
	}
	if (tag == '@')
		return copy_annotation(src, len, off, out);
	if (tag == '[') {
		if (!bounds(*off, 2, len))
			return -1;
		uint16_t n = be16(src + *off);
		append(out, src + *off, 2);
		*off += 2;
		for (uint16_t i = 0; i < n; i++)
			if (copy_element_value(src, len, off, out))
				return -1;
		return 0;
	}
	return -1;
}

static int transform_type_annotations(const unsigned char *src, uint32_t len,
				      uint32_t prefix, buffer *out)
{
	if (len < 2)
		return -1;
	uint16_t count = be16(src);
	size_t off = 2;
	append_u2(out, count);
	for (uint16_t i = 0; i < count; i++) {
		if (!bounds(off, 1, len))
			return -1;
		uint8_t target = src[off++];
		append(out, &target, 1);
		if (target == 0x40 || target == 0x41) {
			if (!bounds(off, 2, len))
				return -1;
			uint16_t n = be16(src + off);
			append_u2(out, n);
			off += 2;
			for (uint16_t j = 0; j < n; j++) {
				if (!bounds(off, 6, len))
					return -1;
				uint16_t pc = be16(src + off);
				if (pc + prefix > 65535)
					return -1;
				append_u2(out, (uint16_t)(pc + prefix));
				append(out, src + off + 2, 4);
				off += 6;
			}
		} else if (target == 0x42) {
			if (!bounds(off, 2, len))
				return -1;
			append(out, src + off, 2);
			off += 2;
		} else if (target >= 0x43 && target <= 0x46) {
			if (!bounds(off, 2, len))
				return -1;
			uint16_t pc = be16(src + off);
			if (pc + prefix > 65535)
				return -1;
			append_u2(out, (uint16_t)(pc + prefix));
			off += 2;
		} else if (target >= 0x47 && target <= 0x4b) {
			if (!bounds(off, 3, len))
				return -1;
			uint16_t pc = be16(src + off);
			if (pc + prefix > 65535)
				return -1;
			append_u2(out, (uint16_t)(pc + prefix));
			append(out, src + off + 2, 1);
			off += 3;
		} else
			return -1;
		if (!bounds(off, 1, len))
			return -1;
		uint8_t path_len = src[off];
		size_t path_bytes = 1 + (size_t)path_len * 2;
		if (!bounds(off, path_bytes, len))
			return -1;
		append(out, src + off, path_bytes);
		off += path_bytes;
		if (copy_annotation(src, len, &off, out))
			return -1;
	}
	return off == len ? 0 : -1;
}

static int transform_stackmap(const unsigned char *src, uint32_t len,
			      uint32_t prefix, buffer *out)
{
	if (len < 2)
		return -1;
	uint16_t count = be16(src);
	size_t off = 2;
	append_u2(out, count);
	for (uint16_t i = 0; i < count; i++) {
		if (!bounds(off, 1, len))
			return -1;
		uint8_t ft = src[off++];
		uint16_t delta = 0, new_delta;
		if (ft <= 63) {
			delta = ft;
			new_delta = (uint16_t)(delta + (i == 0 ? prefix : 0));
			if ((uint32_t)delta + (i == 0 ? prefix : 0) > 65535)
				return -1;
			if (new_delta <= 63) {
				uint8_t n = (uint8_t)new_delta;
				append(out, &n, 1);
			} else {
				uint8_t n = 251;
				append(out, &n, 1);
				append_u2(out, new_delta);
			}
			continue;
		}
		if (ft <= 127 || ft == 247) {
			int compact = ft <= 127;
			delta = compact ? (uint16_t)(ft - 64)
					: (bounds(off, 2, len) ? be16(src + off)
							       : 0);
			if (!compact) {
				if (!bounds(off, 2, len))
					return -1;
				off += 2;
			}
			uint32_t d = (uint32_t)delta + (i == 0 ? prefix : 0);
			if (d > 65535)
				return -1;
			if (compact && d <= 63) {
				uint8_t n = (uint8_t)(64 + d);
				append(out, &n, 1);
			} else {
				uint8_t n = 247;
				append(out, &n, 1);
				append_u2(out, (uint16_t)d);
			}
			if (copy_verification_type(src, len, &off, prefix, out))
				return -1;
			continue;
		}
		if (ft >= 248 && ft <= 251) {
			if (!bounds(off, 2, len))
				return -1;
			delta = be16(src + off);
			off += 2;
			uint32_t d = (uint32_t)delta + (i == 0 ? prefix : 0);
			if (d > 65535)
				return -1;
			append(out, &ft, 1);
			append_u2(out, (uint16_t)d);
			continue;
		}
		if (ft >= 252 && ft <= 254) {
			if (!bounds(off, 2, len))
				return -1;
			delta = be16(src + off);
			off += 2;
			uint32_t d = (uint32_t)delta + (i == 0 ? prefix : 0);
			if (d > 65535)
				return -1;
			append(out, &ft, 1);
			append_u2(out, (uint16_t)d);
			for (uint8_t n = 0; n < (uint8_t)(ft - 251); n++)
				if (copy_verification_type(src, len, &off,
							   prefix, out))
					return -1;
			continue;
		}
		if (ft == 255) {
			if (!bounds(off, 2, len))
				return -1;
			delta = be16(src + off);
			off += 2;
			uint32_t d = (uint32_t)delta + (i == 0 ? prefix : 0);
			if (d > 65535)
				return -1;
			append(out, &ft, 1);
			append_u2(out, (uint16_t)d);
			if (!bounds(off, 2, len))
				return -1;
			uint16_t locals = be16(src + off);
			off += 2;
			append_u2(out, locals);
			for (uint16_t n = 0; n < locals; n++)
				if (copy_verification_type(src, len, &off,
							   prefix, out))
					return -1;
			if (!bounds(off, 2, len))
				return -1;
			uint16_t stack = be16(src + off);
			off += 2;
			append_u2(out, stack);
			for (uint16_t n = 0; n < stack; n++)
				if (copy_verification_type(src, len, &off,
							   prefix, out))
					return -1;
			continue;
		}
		return -1;
	}
	return off == len ? 0 : -1;
}

static int transform_code(const unsigned char *src, uint32_t src_len,
			  const unsigned char *prefix, uint32_t prefix_len,
			  cp_entry *cp, buffer *out)
{
	if (src_len < 12)
		return 0;
	uint16_t max_stack = be16(src), max_locals = be16(src + 2);
	uint32_t code_len = be32(src + 4);
	size_t off = 8;
	if (!bounds(off, code_len + 2, src_len) ||
	    code_len + prefix_len > 65535)
		return 0;
	const unsigned char *code = src + off;
	if (!safe_bytecode(code, code_len))
		return 0;
	off += code_len;
	uint16_t exceptions = be16(src + off);
	off += 2;
	if (!bounds(off, (size_t)exceptions * 8 + 2, src_len))
		return 0;
	const unsigned char *exception_table = src + off;
	off += (size_t)exceptions * 8;
	uint16_t attrs = be16(src + off);
	off += 2;
	buffer nested = {0};
	for (uint16_t i = 0; i < attrs; i++) {
		if (!bounds(off, 6, src_len))
			goto fail;
		uint16_t name_idx = be16(src + off);
		uint32_t n = be32(src + off + 2);
		off += 6;
		if (!bounds(off, n, src_len))
			goto fail;
		char *name = cp_string(cp, name_idx);
		if (!name)
			goto fail;
		if (strcmp(name, "LineNumberTable") == 0) {
			if (n < 2) {
				free(name);
				goto fail;
			}
			uint16_t count = be16(src + off);
			if (n != 2 + (uint32_t)count * 4) {
				free(name);
				goto fail;
			}
			buffer a = {0};
			append_u2(&a, count);
			for (uint16_t x = 0; x < count; x++) {
				uint16_t pc = be16(src + off + 2 + x * 4);
				if (pc + prefix_len > 65535) {
					free(a.p);
					free(name);
					goto fail;
				}
				append_u2(&a, (uint16_t)(pc + prefix_len));
				append(&a, src + off + 4 + x * 4, 2);
			}
			append_u2(&nested, name_idx);
			append_u4(&nested, (uint32_t)a.n);
			append(&nested, a.p, a.n);
			free(a.p);
		} else if (strcmp(name, "LocalVariableTable") == 0 ||
			   strcmp(name, "LocalVariableTypeTable") == 0) {
			if (n < 2) {
				free(name);
				goto fail;
			}
			uint16_t count = be16(src + off);
			if (n != 2 + (uint32_t)count * 10) {
				free(name);
				goto fail;
			}
			buffer a = {0};
			append_u2(&a, count);
			for (uint16_t x = 0; x < count; x++) {
				uint16_t pc = be16(src + off + 2 + x * 10);
				uint16_t live_len = be16(src + off + 4 + x * 10);
				if (pc + prefix_len > 65535) {
					free(a.p);
					free(name);
					goto fail;
				}
				if (pc == 0) {
					/* Parameters are already live in the injected entry
					 * prefix. Keep their debug scope there so JVMTI can
					 * read a selected input from the caller frame.
					 */
					if ((uint32_t)live_len + prefix_len > 65535) {
						free(a.p);
						free(name);
						goto fail;
					}
					append_u2(&a, 0);
					append_u2(&a,
						(uint16_t)(live_len + prefix_len));
					append(&a, src + off + 6 + x * 10, 6);
				} else {
					append_u2(&a,
						(uint16_t)(pc + prefix_len));
					append(&a, src + off + 4 + x * 10, 8);
				}
			}
			append_u2(&nested, name_idx);
			append_u4(&nested, (uint32_t)a.n);
			append(&nested, a.p, a.n);
			free(a.p);
		} else if (strcmp(name, "StackMapTable") == 0) {
			buffer a = {0};
			if (transform_stackmap(src + off, n, prefix_len, &a) !=
			    0) {
				free(a.p);
				free(name);
				goto fail;
			}
			append_u2(&nested, name_idx);
			append_u4(&nested, (uint32_t)a.n);
			append(&nested, a.p, a.n);
			free(a.p);
		} else if (strcmp(name, "RuntimeVisibleTypeAnnotations") == 0 ||
			   strcmp(name, "RuntimeInvisibleTypeAnnotations") ==
			       0) {
			buffer a = {0};
			if (transform_type_annotations(src + off, n, prefix_len,
						       &a) != 0) {
				free(a.p);
				free(name);
				goto fail;
			}
			append_u2(&nested, name_idx);
			append_u4(&nested, (uint32_t)a.n);
			append(&nested, a.p, a.n);
			free(a.p);
		} else if (strcmp(name, "CharacterRangeTable") == 0) {
			if (n < 2) {
				free(name);
				goto fail;
			}
			uint16_t count = be16(src + off);
			if (n != 2 + (uint32_t)count * 14) {
				free(name);
				goto fail;
			}
			buffer a = {0};
			append_u2(&a, count);
			for (uint16_t x = 0; x < count; x++) {
				const unsigned char *e = src + off + 2 + x * 14;
				uint16_t start = be16(e), end = be16(e + 2);
				if (start + prefix_len > 65535 ||
				    end + prefix_len > 65535) {
					free(a.p);
					free(name);
					goto fail;
				}
				append_u2(&a, (uint16_t)(start + prefix_len));
				append_u2(&a, (uint16_t)(end + prefix_len));
				append(&a, e + 4, 10);
			}
			append_u2(&nested, name_idx);
			append_u4(&nested, (uint32_t)a.n);
			append(&nested, a.p, a.n);
			free(a.p);
		} else {
			free(name);
			goto fail;
		}
		free(name);
		off += n;
	}
	if (off != src_len)
		goto fail;
	append_u2(out, max_stack < 2 ? 2 : max_stack);
	append_u2(out, max_locals);
	append_u4(out, code_len + prefix_len);
	append(out, prefix, prefix_len);
	append(out, code, code_len);
	append_u2(out, exceptions);
	for (uint16_t i = 0; i < exceptions; i++) {
		const unsigned char *e = exception_table + i * 8;
		uint16_t start = be16(e), end = be16(e + 2),
			 handler = be16(e + 4);
		if (start + prefix_len > 65535 || end + prefix_len > 65535 ||
		    handler + prefix_len > 65535)
			goto fail;
		append_u2(out, (uint16_t)(start + prefix_len));
		append_u2(out, (uint16_t)(end + prefix_len));
		append_u2(out, (uint16_t)(handler + prefix_len));
		append(out, e + 6, 2);
	}
	append_u2(out, attrs);
	append(out, nested.p, nested.n);
	free(nested.p);
	return 1;
fail:
	free(nested.p);
	return 0;
}

/* The transformer deliberately declines Code attributes whose verifier or
 * bytecode offsets it cannot safely rewrite; the original class is preserved.
 */
static int transform_class(const char *class_name, uint64_t loader_id,
			   uint64_t generation, uint16_t load_kind,
			   const unsigned char *data,
			   size_t len, unsigned char **out, size_t *out_len)
{
	if (len < 10 || be32(data) != 0xcafebabe)
		return 0;
	uint16_t cp_count = be16(data + 8);
	cp_entry *cp = calloc(65536, sizeof(*cp));
	if (!cp)
		return -1;
	size_t off = 10;
	for (uint16_t i = 1; i < cp_count; i++) {
		if (!bounds(off, 1, len))
			goto bad;
		uint8_t tag = data[off++];
		cp[i].tag = tag;
		size_t n = 0;
		switch (tag) {
		case 1:
			if (!bounds(off, 2, len))
				goto bad;
			cp[i].len = be16(data + off);
			off += 2;
			if (!bounds(off, cp[i].len, len))
				goto bad;
			cp[i].bytes = data + off;
			off += cp[i].len;
			continue;
		case 3:
		case 4:
			n = 4;
			break;
		case 5:
		case 6:
			n = 8;
			break;
		case 7:
		case 8:
		case 16:
		case 19:
		case 20:
			n = 2;
			break;
		case 9:
		case 10:
		case 11:
		case 12:
		case 17:
		case 18:
			n = 4;
			break;
		case 15:
			n = 3;
			break;
		default:
			goto bad;
		}
		if (!bounds(off, n, len))
			goto bad;
		off += n;
		if (tag == 5 || tag == 6)
			i++;
	}
	size_t cp_end = off;
	if (!bounds(off, 8, len))
		goto bad;
	off += 6;
	uint16_t interfaces = be16(data + off);
	off += 2;
	if (!bounds(off, (size_t)interfaces * 2 + 2, len))
		goto bad;
	off += (size_t)interfaces * 2;
	uint16_t fields = be16(data + off);
	off += 2;
	for (uint16_t i = 0; i < fields; i++)
		if (skip_member(data, len, &off))
			goto bad;
	if (!bounds(off, 2, len))
		goto bad;
	size_t method_count_off = off;
	uint16_t method_count = be16(data + off);
	off += 2;
	method_plan *plans = calloc(method_count, sizeof(*plans));
	if (!plans)
		goto bad;
	method_match *old_head = g_methods;
	for (uint16_t i = 0; i < method_count; i++) {
		if (!bounds(off, 8, len))
			goto plan_bad;
		uint16_t access = be16(data + off),
			 name_idx = be16(data + off + 2),
			 desc_idx = be16(data + off + 4),
			 attrs = be16(data + off + 6);
		plans[i].name_index = name_idx;
		plans[i].desc_index = desc_idx;
		char *mn = cp_string(cp, name_idx),
		     *md = cp_string(cp, desc_idx);
		if (!mn || !md) {
			free(mn);
			free(md);
			goto plan_bad;
		}
		if (strcmp(mn, "<clinit>") != 0 &&
		    !(access & (0x0100 | 0x0400)))
			for (hook *h = g_hooks; h; h = h->next)
				if (h->committed &&
				    ((strncmp(class_name, "java/", 5) &&
				      strncmp(class_name, "jdk/", 4) &&
				      strncmp(class_name, "sun/", 4)) ||
				     (h->kind == TG_HOOK_CLASS &&
				      method_input(h, mn, md))) &&
				    class_allowed(h, class_name) &&
				    method_allowed(h, mn, md)) {
					method_match *m = add_method(
					    class_name, mn, md, loader_id,
					    generation, load_kind, h->policy_id,
					    h->hook_id,
					    h->kind == TG_HOOK_SCOPE_ALL,
					    method_input(h, mn, md),
					    (access & 0x0008) != 0);
					if (!m) {
						free(mn);
						free(md);
						goto plan_bad;
					}
					call_plan *c = calloc(1, sizeof(*c));
					if (!c) {
						free(mn);
						free(md);
						goto plan_bad;
					}
					c->match = m;
					c->next = plans[i].calls;
					plans[i].calls = c;
					plans[i].count++;
				}
		free(mn);
		free(md);
		off += 8;
		for (uint16_t a = 0; a < attrs; a++) {
			if (!bounds(off, 6, len))
				goto plan_bad;
			uint32_t n = be32(data + off + 2);
			off += 6;
			if (!bounds(off, n, len))
				goto plan_bad;
			off += n;
		}
	}
	size_t methods_end = off;
	if (!bounds(off, 2, len))
		goto plan_bad;
	size_t calls = 0;
	for (uint16_t i = 0; i < method_count; i++)
		calls += plans[i].count;
	if (calls == 0) {
		free(plans);
		free(cp);
		return 0;
	}
	uint32_t new_cp_count = (uint32_t)cp_count + 6 + (uint32_t)calls * 2;
	if (new_cp_count > 65535)
		goto plan_bad;
	uint16_t class_utf = cp_count, class_idx = cp_count + 1,
		 enter_utf = cp_count + 2, desc_utf = cp_count + 3,
		 nt_idx = cp_count + 4, method_idx = cp_count + 5;
	uint32_t next_cp = (uint32_t)cp_count + 6;
	buffer cp_extra = {0};
	append(&cp_extra, "\1", 1);
	append_u2(&cp_extra, 24);
	append(&cp_extra, "io/tetragon/TetragonHook", 24);
	append(&cp_extra, "\7", 1);
	append_u2(&cp_extra, class_utf);
	append(&cp_extra, "\1", 1);
	append_u2(&cp_extra, 5);
	append(&cp_extra, "enter", 5);
	append(&cp_extra, "\1", 1);
	append_u2(&cp_extra, 4);
	append(&cp_extra, "(J)V", 4);
	append(&cp_extra, "\14", 1);
	append_u2(&cp_extra, enter_utf);
	append_u2(&cp_extra, desc_utf);
	append(&cp_extra, "\12", 1);
	append_u2(&cp_extra, class_idx);
	append_u2(&cp_extra, nt_idx);
	for (uint16_t i = 0; i < method_count; i++)
		for (call_plan *c = plans[i].calls; c; c = c->next) {
			c->long_index = (uint16_t)next_cp;
			unsigned char entry[9] = {5};
			uint64_t v = c->match->key;
			for (int b = 0; b < 8; b++)
				entry[8 - b] = (unsigned char)(v >> (8 * b));
			append(&cp_extra, entry, sizeof(entry));
			next_cp += 2;
		}
	buffer result = {0};
	append(&result, data, 10);
	put_be16(result.p + 8, (uint16_t)new_cp_count);
	append(&result, data + 10, cp_end - 10);
	append(&result, cp_extra.p, cp_extra.n);
	free(cp_extra.p);
	append(&result, data + cp_end, method_count_off + 2 - cp_end);
	off = method_count_off + 2;
	for (uint16_t i = 0; i < method_count; i++) {
		if (!bounds(off, 8, len))
			goto output_bad;
		size_t method_start = off;
		uint16_t attrs = be16(data + off + 6);
		off += 8;
		append(&result, data + method_start, 8);
		buffer prefix = {0};
		for (call_plan *c = plans[i].calls; c; c = c->next) {
			unsigned char seq[6] = {0x14, 0, 0, 0xb8, 0, 0};
			put_be16(seq + 1, c->long_index);
			put_be16(seq + 4, method_idx);
			append(&prefix, seq, sizeof(seq));
		}
		while (prefix.n % 4) {
			unsigned char nop = 0;
			append(&prefix, &nop, 1);
		}
		for (uint16_t a = 0; a < attrs; a++) {
			if (!bounds(off, 6, len))
				goto output_bad;
			uint16_t ni = be16(data + off);
			uint32_t n = be32(data + off + 2);
			size_t hdr = off;
			off += 6;
			if (!bounds(off, n, len))
				goto output_bad;
			char *attr_name = cp_string(cp, ni);
			if (!attr_name)
				goto output_bad;
			if (prefix.n && strcmp(attr_name, "Code") == 0) {
				buffer code = {0};
				int ok = transform_code(data + off, n, prefix.p,
							(uint32_t)prefix.n, cp,
							&code);
				if (!ok || code.n > UINT32_MAX) {
					free(attr_name);
					free(code.p);
					goto output_bad;
				}
				append(&result, data + hdr, 2);
				append_u4(&result, (uint32_t)code.n);
				append(&result, code.p, code.n);
				free(code.p);
			} else
				append(&result, data + hdr, 6 + n);
			free(attr_name);
			off += n;
		}
		free(prefix.p);
	}
	if (off != methods_end || !bounds(off, 2, len))
		goto output_bad;
	append(&result, data + off, len - off);
	for (uint16_t i = 0; i < method_count; i++)
		for (call_plan *c = plans[i].calls; c; c = c->next)
			if (!c->match->defined)
				c->match->defined = c->match->scope_only ||
						    emit_def(c->match) == 0;
	for (uint16_t i = 0; i < method_count; i++) {
		call_plan *c = plans[i].calls;
		while (c) {
			call_plan *n = c->next;
			free(c);
			c = n;
		}
	}
	free(plans);
	free(cp);
	*out = result.p;
	*out_len = result.n;
	return 1;
output_bad:
	free(result.p);
plan_bad:
	while (g_methods != old_head) {
		method_match *m = g_methods;
		g_methods = m->next;
		g_method_count--;
		free(m->class_name);
		free(m->name);
		free(m->descriptor);
		free(m->input);
		free(m);
	}
	if (plans) {
		for (uint16_t i = 0; i < method_count; i++) {
			call_plan *c = plans[i].calls;
			while (c) {
				call_plan *n = c->next;
				free(c);
				c = n;
			}
		}
		free(plans);
	}
bad:
	free(cp);
	return 0;
}

static void JNICALL scope_frame_pop(jvmtiEnv *jvmti, JNIEnv *jni,
				   jthread thread, jmethodID method,
				   jboolean by_exception)
{
	(void)jvmti;
	(void)jni;
	(void)thread;
	if (!g_scope_depth ||
	    g_scope_frames[g_scope_depth - 1].method != method) {
		tg_java_scope_transition(TG_SCOPE_ERROR, 0, g_scope_depth, 0,
					 0, 0);
		g_scope_depth = 0;
		return;
	}
	scope_frame *frame = &g_scope_frames[--g_scope_depth];
	for (uint16_t i = frame->nr_keys; i > 0; i--)
		tg_java_scope_transition(TG_SCOPE_EXIT, frame->keys[i - 1],
					 g_scope_depth,
					 by_exception != JNI_FALSE,
					 frame->loader_id, frame->generation);
}

static void scope_enter(uint64_t key, uint64_t loader_id,
			uint64_t generation)
{
	jmethodID method = NULL;
	jlocation location = 0;
	jint frame_count = 0;
	jvmtiError frame = (*g_jvmti)->GetFrameLocation(
	    g_jvmti, NULL, 1, &method, &location);
	jvmtiError count = (*g_jvmti)->GetFrameCount(
	    g_jvmti, NULL, &frame_count);
	if (frame != JVMTI_ERROR_NONE || count != JVMTI_ERROR_NONE) {
		tg_java_scope_transition(TG_SCOPE_ERROR, key, g_scope_depth, 0,
					 loader_id, generation);
		g_scope_depth = 0;
		return;
	}
	scope_frame *top = g_scope_depth
			       ? &g_scope_frames[g_scope_depth - 1]
			       : NULL;
	if (top && top->method == method &&
	    top->frame_count == frame_count) {
		if (top->loader_id != loader_id ||
		    top->generation != generation) {
			tg_java_scope_transition(TG_SCOPE_ERROR, key,
						 g_scope_depth, 0,
						 loader_id, generation);
			g_scope_depth = 0;
			return;
		}
		if (top->nr_keys >= MAX_SCOPE_KEYS) {
			tg_java_scope_transition(TG_SCOPE_ERROR, key,
						 g_scope_depth, 0,
						 loader_id, generation);
			g_scope_depth = 0;
			return;
		}
		top->keys[top->nr_keys++] = key;
	} else {
		/* A missing callback must never leave an older scope eligible
		 * for a later method invocation on the same thread.
		 */
		if (top && top->frame_count >= frame_count) {
			tg_java_scope_transition(TG_SCOPE_ERROR, 0,
						 g_scope_depth, 0,
						 0, 0);
			g_scope_depth = 0;
			return;
		}
		if (g_scope_depth >= MAX_SCOPE_FRAMES) {
			tg_java_scope_transition(TG_SCOPE_ERROR, key,
						 g_scope_depth, 0,
						 loader_id, generation);
			g_scope_depth = 0;
			return;
		}
		if ((*g_jvmti)->NotifyFramePop(g_jvmti, NULL, 1) !=
		    JVMTI_ERROR_NONE) {
			tg_java_scope_transition(TG_SCOPE_ERROR, key,
						 g_scope_depth, 0,
						 loader_id, generation);
			g_scope_depth = 0;
			return;
		}
		top = &g_scope_frames[g_scope_depth++];
		*top = (scope_frame){.method = method,
				     .frame_count = frame_count,
				     .nr_keys = 1,
				     .loader_id = loader_id,
				     .generation = generation,
				     .keys = {key}};
	}
	tg_java_scope_transition(TG_SCOPE_ENTER, key, g_scope_depth, 0,
				 loader_id, generation);
}

static uint16_t input_unit(const void *data, size_t index, uint8_t kind)
{
	if (kind == TG_INPUT_STRING)
		return ((const jchar *)data)[index];
	return ((const uint8_t *)data)[index];
}

static int input_condition_matches(const input_condition *c, const void *data,
				   size_t len, uint8_t kind)
{
	size_t n = c->value_len;
	switch (c->op) {
	case TG_INPUT_LENGTH_AT_LEAST:
		return len >= (size_t)c->number;
	case TG_INPUT_LENGTH_AT_MOST:
		return len <= (size_t)c->number;
	case TG_INPUT_LENGTH_EQUALS:
		return len == (size_t)c->number;
	case TG_INPUT_LENGTH_MODULO:
		return len % (size_t)c->modulus == (size_t)c->number;
	case TG_INPUT_AT: {
		int64_t at = c->offset < 0 ? (int64_t)len + c->offset
						: c->offset;
		return at >= 0 && (uint64_t)at < len &&
		       input_unit(data, (size_t)at, kind) == c->value[0];
	}
	case TG_INPUT_EQUALS:
		if (len != n)
			return 0;
		break;
	case TG_INPUT_STARTS_WITH:
		if (len < n)
			return 0;
		break;
	case TG_INPUT_ENDS_WITH:
		if (len < n)
			return 0;
		for (size_t i = 0; i < n; i++)
			if (input_unit(data, len - n + i, kind) != c->value[i])
				return 0;
		return 1;
	case TG_INPUT_CONTAINS:
		if (len < n)
			return 0;
		/* KMP keeps policy-controlled patterns linear in input length. */
		uint8_t failure[TG_INPUT_MAX_VALUE] = {0};
		for (size_t i = 1, matched = 0; i < n; i++) {
			while (matched && c->value[i] != c->value[matched])
				matched = failure[matched - 1];
			if (c->value[i] == c->value[matched])
				matched++;
			failure[i] = (uint8_t)matched;
		}
		for (size_t i = 0, matched = 0; i < len; i++) {
			uint16_t unit = input_unit(data, i, kind);
			while (matched && unit != c->value[matched])
				matched = failure[matched - 1];
			if (unit == c->value[matched])
				matched++;
			if (matched == n)
				return 1;
		}
		return 0;
	default:
		return 0;
	}
	for (size_t i = 0; i < n; i++)
		if (input_unit(data, i, kind) != c->value[i])
			return 0;
	return 1;
}

static int input_rule_matches(const input_rule *r, const void *data,
			      size_t len)
{
	for (uint8_t g = 0; g < r->groups; g++) {
		const input_group *group = &r->any_of[g];
		uint8_t i = 0;
		for (; i < group->count; i++)
			if (!input_condition_matches(&group->conditions[i], data,
						     len, r->kind))
				break;
		if (i == group->count)
			return 1;
	}
	return 0;
}

/* Called by the injected native method while the selected Java method is
 * the caller at JVMTI depth one. Unknown is distinct from a negative match.
 */
static int input_rule_result(JNIEnv *jni, const input_rule *r, uint16_t slot)
{
	jobject object = NULL;
	if ((*g_jvmti)->GetLocalObject(g_jvmti, NULL, 1, slot,
					   &object) != JVMTI_ERROR_NONE || !object)
		return 2;
	jsize len = r->kind == TG_INPUT_STRING
			? (*jni)->GetStringLength(jni, (jstring)object)
			: (*jni)->GetArrayLength(jni, (jarray)object);
	if ((*jni)->ExceptionCheck(jni) || len < 0 ||
	    len > TG_INPUT_MAX_LENGTH) {
		(*jni)->DeleteLocalRef(jni, object);
		return 2;
	}
	size_t unit = r->kind == TG_INPUT_STRING ? sizeof(jchar) : 1;
	void *data = malloc((size_t)len * unit + 1);
	if (!data) {
		(*jni)->DeleteLocalRef(jni, object);
		return 2;
	}
	if (r->kind == TG_INPUT_STRING)
		(*jni)->GetStringRegion(jni, (jstring)object, 0, len,
					(jchar *)data);
	else
		(*jni)->GetByteArrayRegion(jni, (jbyteArray)object, 0, len,
					    (jbyte *)data);
	int result = (*jni)->ExceptionCheck(jni)
			 ? 2 : input_rule_matches(r, data, (size_t)len);
	free(data);
	(*jni)->DeleteLocalRef(jni, object);
	return result;
}

static void input_rule_action(JNIEnv *jni, uint64_t key, uint64_t ktime,
			      uint32_t tid, const input_rule *r, int result)
{
	if (result == 0)
		return;
	uint8_t action = result == 2 &&
			 r->on_unknown == TG_INPUT_UNKNOWN_IGNORE
			 ? 0 : r->action;
	unsigned char record[24] = {0};
	wr64(record, key);
	wr64(record + 8, ktime);
	wr32(record + 16, tid);
	record[20] = action;
	record[21] = (uint8_t)result;
	ring_write(TG_REC_INPUT_DECISION, record, sizeof(record));
	if (action == TG_INPUT_TERMINATE_JVM)
		kill(getpid(), SIGKILL);
	else if (action == TG_INPUT_DENY) {
		if ((*jni)->ExceptionCheck(jni))
			(*jni)->ExceptionClear(jni);
		jclass error = (*jni)->FindClass(jni,
					   "java/lang/SecurityException");
		if (error) {
			(*jni)->ThrowNew(jni, error,
					   "Tetragon Java input rule denied call");
			(*jni)->DeleteLocalRef(jni, error);
		}
	}
}

static void JNICALL hook_enter(JNIEnv *jni, jclass klass, jlong key)
{
	(void)klass;
	struct timespec ts;
	clock_gettime(CLOCK_MONOTONIC, &ts);
	uint64_t ktime =
	    (uint64_t)ts.tv_sec * 1000000000ull + (uint64_t)ts.tv_nsec;
	uint32_t tid = (uint32_t)syscall(SYS_gettid);
	int known = 0;
	int has_input = 0;
	uint16_t input_slot = 0;
	input_rule input = {0};
	uint64_t loader_id = 0, generation = 0;
	pthread_mutex_lock(&g_lock);
	for (method_match *m = g_methods; m; m = m->next)
		if (m->key == (uint64_t)key) {
			if (!m->defined)
				m->defined = m->scope_only || emit_def(m) == 0;
			if (m->defined) {
				known = 1;
				loader_id = m->loader_id;
				generation = m->generation;
				if (m->input) {
					input = *m->input;
					input_slot = m->input_slot;
					has_input = 1;
				}
				if (!m->scope_only) {
					unsigned char p[24] = {0};
					wr64(p, m->key);
					wr64(p + 8, ktime);
					wr32(p + 16, tid);
					ring_write(TG_REC_METHOD_ENTRY, p,
						   sizeof(p));
				}
			}
			break;
		}
	pthread_mutex_unlock(&g_lock);
	if (known) {
		if (g_frame_pop_available)
			scope_enter((uint64_t)key, loader_id, generation);
		if (has_input) {
			int result = input_rule_result(jni, &input, input_slot);
			input_rule_action(jni, (uint64_t)key, ktime, tid,
					  &input, result);
		}
	} else {
		tg_java_scope_transition(TG_SCOPE_ERROR, (uint64_t)key,
					 g_scope_depth, 0, 0, 0);
		g_scope_depth = 0;
	}
}

static int excluded_class(const char *name)
{
	if (!name || strncmp(name, "io/tetragon/", 12) == 0)
		return 1;
	if (strncmp(name, "java/", 5) && strncmp(name, "jdk/", 4) &&
	    strncmp(name, "sun/", 4))
		return 0;
	/* The bootstrap library remains excluded from general method hooks.
	 * Only an exact, committed input rule may instrument a JDK method.
	 * This function is called with g_lock held by ClassFileLoadHook.
	 */
	for (hook *h = g_hooks; h; h = h->next)
		if (h->committed && h->kind == TG_HOOK_CLASS &&
		    eq(h->class_name, name))
			for (uint16_t i = 0; i < h->nr_methods; i++)
				if (h->methods[i].input)
					return 0;
	return 1;
}

/* Called under g_lock. Weak references distinguish same named classes from
 * different loaders and preserve the installed bytes across policy unload.
 */
static installed_patch *find_installed(JNIEnv *jni, jclass klass)
{
	for (installed_patch *p = g_installed; p; p = p->next)
		if (p->klass && (*jni)->IsSameObject(jni, p->klass, klass))
			return p;
	return NULL;
}

static void sweep_installed(JNIEnv *jni)
{
	installed_patch **p = &g_installed;
	while (*p) {
		installed_patch *it = *p;
		if (it->klass &&
		    (*jni)->IsSameObject(jni, it->klass, NULL)) {
			*p = it->next;
			(*jni)->DeleteWeakGlobalRef(jni, it->klass);
			free(it->bytes);
			free(it);
			g_installed_count--;
		} else
			p = &(*p)->next;
	}
}

static int remember_installed(uint64_t generation, uint32_t policy_id,
			      const unsigned char *bytes, uint32_t len,
			      JNIEnv *jni, jclass klass)
{
	installed_patch *p = klass ? find_installed(jni, klass) : NULL;
	unsigned char *copy = malloc(len);
	if (!copy)
		return -1;
	memcpy(copy, bytes, len);
	if (!p) {
		if (g_installed_count >= MAX_INSTALLED_PATCHES)
			sweep_installed(jni);
		if (g_installed_count >= MAX_INSTALLED_PATCHES) {
			free(copy);
			return -1;
		}
		p = calloc(1, sizeof(*p));
		if (!p) {
			free(copy);
			return -1;
		}
		p->generation = generation;
		if (klass) {
			p->klass = (*jni)->NewWeakGlobalRef(jni, klass);
			if (!p->klass) {
				free(p);
				free(copy);
				return -1;
			}
		}
		p->next = g_installed;
		g_installed = p;
		g_installed_count++;
	}
	free(p->bytes);
	p->bytes = copy;
	p->len = len;
	p->policy_id = policy_id;
	return 0;
}

static void forget_installed(JNIEnv *jni, jclass klass, uint32_t policy_id)
{
	pthread_mutex_lock(&g_lock);
	installed_patch **p = &g_installed;
	while (*p) {
		installed_patch *it = *p;
		if (it->policy_id == policy_id && it->klass &&
		    (*jni)->IsSameObject(jni, it->klass, klass)) {
			*p = it->next;
			(*jni)->DeleteWeakGlobalRef(jni, it->klass);
			free(it->bytes);
			free(it);
			g_installed_count--;
			break;
		}
		p = &(*p)->next;
	}
	pthread_mutex_unlock(&g_lock);
}

static void JNICALL class_prepare(jvmtiEnv *jvmti, JNIEnv *jni,
				   jthread thread, jclass klass)
{
	(void)thread;
	if (!jni)
		return;
	char *signature = NULL;
	jvmtiError err =
	    (*jvmti)->GetClassSignature(jvmti, klass, &signature, NULL);
	if (err != JVMTI_ERROR_NONE || !signature) {
		if (signature)
			(*jvmti)->Deallocate(jvmti, (unsigned char *)signature);
		return;
	}
	size_t length = strlen(signature);
	if (length < 3 || length > MAX_CLASS_NAME + 2 ||
	    signature[0] != 'L' || signature[length - 1] != ';')
		goto done;
	signature[length - 1] = 0;
	jobject loader = NULL;
	if ((*jvmti)->GetClassLoader(jvmti, klass, &loader) !=
	    JVMTI_ERROR_NONE)
		goto done;
	uint64_t loader_id = 0;
	if (loader) {
		jlong tag = 0;
		jvmtiError err = (*jvmti)->GetTag(jvmti, loader, &tag);
		(*jni)->DeleteLocalRef(jni, loader);
		if (err != JVMTI_ERROR_NONE || tag <= 0)
			goto done;
		loader_id = (uint64_t)tag;
	}
	uint32_t defining_tid = 0;
	uint64_t generation = take_unique_pending_class(loader_id, signature + 1,
						     &defining_tid);
	if (generation && generation <= INT64_MAX && defining_tid) {
		/* Patch retention is keyed by class identity and does not depend
		 * on the separate provenance tag publication below. */
		pthread_mutex_lock(&g_lock);
		for (installed_patch *p = g_installed; p; p = p->next)
			if (p->generation == generation && !p->klass) {
				p->klass = (*jni)->NewWeakGlobalRef(jni, klass);
				break;
			}
		pthread_mutex_unlock(&g_lock);
		jlong previous = 0;
		if ((*jvmti)->GetTag(jvmti, klass, &previous) !=
			JVMTI_ERROR_NONE || previous != 0 ||
		    (*jvmti)->SetTag(jvmti, klass, (jlong)generation) !=
			JVMTI_ERROR_NONE)
			goto done;
		unsigned char record[24] = {0};
		wr64(record, loader_id);
		wr64(record + 8, generation);
		wr32(record + 16, defining_tid);
		tg_java_class_publication_transition(loader_id, generation,
						     defining_tid);
		(void)ring_write(TG_REC_CLASS_PUBLISHED, record, sizeof(record));
	}
done:
	(*jvmti)->Deallocate(jvmti, (unsigned char *)signature);
}

static void JNICALL class_file_load_hook(jvmtiEnv *jvmti, JNIEnv *jni,
					 jclass redefining, jobject loader,
					 const char *name, jobject domain,
					 jint len, const unsigned char *bytes,
					 jint *new_len,
					 unsigned char **new_bytes)
{
	if (len <= 0)
		return;
	pthread_mutex_lock(&g_lock);
	uint64_t loader_id = 0;
	if (loader) {
		jlong tag = 0;
		if ((*jvmti)->GetTag(jvmti, loader, &tag) !=
		    JVMTI_ERROR_NONE)
			goto unlock;
		/* Only this agent's positive monotonic tags identify loaders.
		 * Loader identity alone never raises a class's trust level.
		 */
		if (tag < 0 || (tag > 0 && (uint64_t)tag >= g_next_loader_id))
			goto unlock;
		if (tag == 0) {
			if (g_next_loader_id == 0 ||
			    g_next_loader_id > INT64_MAX)
				goto unlock;
			tag = (jlong)g_next_loader_id++;
			if ((*jvmti)->SetTag(jvmti, loader, tag) !=
			    JVMTI_ERROR_NONE)
				goto unlock;
		}
		loader_id = (uint64_t)tag;
	}
	if (g_next_generation == 0)
		goto unlock;
	uint64_t generation = g_next_generation++;
	long tid = syscall(SYS_gettid);
	if (tid <= 0 || (unsigned long)tid > UINT32_MAX)
		goto unlock;
	uint16_t load_kind = redefining ? TG_CLASS_LOAD_EXISTING
					: TG_CLASS_LOAD_INITIAL;
	uint64_t kind_and_ns_tid = ((uint64_t)(uint32_t)tid << 32) |
				   load_kind;
	emit_class_def(loader_id, generation, load_kind, name, bytes,
		       (uint32_t)len);
	queue_source_claim(jni, loader_id, generation, loader, domain);
	if (load_kind == TG_CLASS_LOAD_INITIAL)
		remember_pending_class(loader_id, generation, name,
				       (uint32_t)tid);
	tg_java_class_bytes_transition(TG_CLASS_BYTES_CALLBACK, loader_id,
				       generation, kind_and_ns_tid, bytes,
				       (uint32_t)len);
	installed_patch *installed = redefining
		? find_installed(jni, redefining) : NULL;
	const unsigned char *base = installed && installed->bytes
		? installed->bytes : bytes;
	uint32_t base_len = installed && installed->bytes
		? installed->len : (uint32_t)len;
	uint32_t patch_policy = 0;
	for (patch_rule *r = g_patches; r; r = r->next)
		/* Retain an installed patch when its policy is removed, but also
		 * allow a replacement policy to match the VM's original class
		 * bytes after a controller restart or policy update. */
		if (patch_matches(r, name, base, base_len) ||
		    (installed && patch_matches(r, name, bytes, (size_t)len))) {
			base = r->bytes;
			base_len = r->len;
			patch_policy = r->policy_id;
			break;
		}
	/* Hidden definitions and classes excluded from method instrumentation
	 * still need unproven byte transitions for source correlation. Excluding
	 * Java library methods does not imply those classes are higher trust.
	 */
	unsigned char *transformed = NULL;
	size_t transformed_len = 0;
	const unsigned char *submitted = base;
	uint32_t submitted_len = base_len;
	int rc = 0;
	if (name && !excluded_class(name))
		rc = transform_class(name, loader_id, generation, load_kind, base,
				     base_len, &transformed, &transformed_len);
	int applied = 0;
	if (rc == 1 && transformed_len <= INT32_MAX) {
		submitted = transformed;
		submitted_len = (uint32_t)transformed_len;
	}
	if ((submitted != bytes || submitted_len != (uint32_t)len) &&
	    (*jvmti)->Allocate(jvmti, (jlong)submitted_len, new_bytes) ==
		JVMTI_ERROR_NONE) {
		memcpy(*new_bytes, submitted, submitted_len);
		*new_len = (jint)submitted_len;
		applied = 1;
	}
	if (!applied) {
		submitted = bytes;
		submitted_len = (uint32_t)len;
	}
	if (applied && patch_policy &&
	    remember_installed(generation, patch_policy, base, base_len,
			       jni, redefining) != 0) {
		(*jvmti)->Deallocate(jvmti, *new_bytes);
		*new_bytes = NULL;
		*new_len = 0;
		submitted = bytes;
		submitted_len = (uint32_t)len;
		applied = 0;
	}
	if (g_trace_transforms)
		fprintf(stderr,
			"tetragon-jvmti: transform class=%s loader=%llu "
			"generation=%llu rc=%d applied=%d\n",
			name, (unsigned long long)loader_id,
			(unsigned long long)generation, rc, applied);
	if (applied)
		tg_java_transform_transition(loader_id, generation, bytes,
					     (uint32_t)len, submitted,
					     submitted_len);
	tg_java_class_bytes_transition(TG_CLASS_BYTES_SUBMITTED, loader_id,
				       generation, kind_and_ns_tid, submitted,
				       submitted_len);
	free(transformed);
unlock:
	pthread_mutex_unlock(&g_lock);
}

static int retransform_policy_classes(uint32_t policy_id,
				      int include_committed)
{
	jint count = 0;
	jclass *classes = NULL;
	if ((*g_jvmti)->GetLoadedClasses(g_jvmti, &count, &classes) !=
	    JVMTI_ERROR_NONE)
		return JVMTI_ERROR_INTERNAL;
	JNIEnv *jni = NULL;
	if ((*g_vm)->GetEnv(g_vm, (void **)&jni, JNI_VERSION_1_6) != JNI_OK)
		return JVMTI_ERROR_INTERNAL;
	int first_error = 0;
	for (jint i = 0; i < count; i++) {
		char *sig = NULL, *generic = NULL;
		(*g_jvmti)->GetClassSignature(g_jvmti, classes[i], &sig,
					      &generic);
		int selected = 0;
		int patch_selected = 0;
		if (sig && sig[0] == 'L') {
			size_t n = strlen(sig);
			char *name = calloc(1, n - 1);
			if (name) {
				memcpy(name, sig + 1, n - 2);
				pthread_mutex_lock(&g_lock);
				for (hook *h = g_hooks; h; h = h->next)
					if ((h->policy_id == policy_id ||
					     (include_committed &&
					      h->committed)) &&
					    class_allowed(h, name)) {
						selected = 1;
						break;
					}
				if (!include_committed)
					for (patch_rule *r = g_patches; r; r = r->next)
						if (r->committed &&
						    r->policy_id == policy_id &&
						    eq(r->class_name, name)) {
							for (uint8_t v = 0;
							     v < r->nr_versions; v++)
								if (r->versions[v] ==
								    g_java_feature)
									patch_selected = 1;
							if (patch_selected)
								break;
						}
				selected |= patch_selected;
				pthread_mutex_unlock(&g_lock);
				free(name);
			}
		}
		jboolean modifiable = JNI_FALSE;
		jvmtiError e = selected ? (*g_jvmti)->IsModifiableClass(
					      g_jvmti, classes[i], &modifiable)
					: JVMTI_ERROR_NONE;
		if (sig)
			(*g_jvmti)->Deallocate(g_jvmti, (unsigned char *)sig);
		if (generic)
			(*g_jvmti)->Deallocate(g_jvmti,
					       (unsigned char *)generic);
		if (!selected)
			continue;
		if (e != JVMTI_ERROR_NONE || !modifiable) {
			if (patch_selected && !first_error)
				first_error = e != JVMTI_ERROR_NONE ? e :
					JVMTI_ERROR_UNMODIFIABLE_CLASS;
			continue;
		}
		pthread_mutex_lock(&g_lock);
		installed_patch *previous = find_installed(jni, classes[i]);
		int had_installed = previous && previous->bytes;
		unsigned char *old_bytes = NULL;
		uint32_t old_len = 0, old_policy = 0;
		if (patch_selected && had_installed) {
			old_len = previous->len;
			old_policy = previous->policy_id;
			old_bytes = malloc(old_len);
			if (old_bytes)
				memcpy(old_bytes, previous->bytes, old_len);
		}
		pthread_mutex_unlock(&g_lock);
		if (patch_selected && had_installed && !old_bytes) {
			if (!first_error)
				first_error = JVMTI_ERROR_OUT_OF_MEMORY;
			continue;
		}
		e = (*g_jvmti)->RetransformClasses(g_jvmti, 1, &classes[i]);
		if (e != JVMTI_ERROR_NONE) {
			if (patch_selected && !first_error)
				first_error = e;
			if (!had_installed)
				forget_installed(jni, classes[i], policy_id);
			else if (old_bytes) {
				pthread_mutex_lock(&g_lock);
				installed_patch *current =
					find_installed(jni, classes[i]);
				if (current) {
					free(current->bytes);
					current->bytes = old_bytes;
					current->len = old_len;
					current->policy_id = old_policy;
					old_bytes = NULL;
				}
				pthread_mutex_unlock(&g_lock);
			}
			fprintf(stderr,
				"tetragon-jvmti: class retransformation failed "
				"(%d); already-loaded class replacement requires "
				"JVMTI-compatible schema\n",
				e);
		}
		free(old_bytes);
	}
	(*g_jvmti)->Deallocate(g_jvmti, (unsigned char *)classes);
	return first_error;
}

static void cleanup_control_session(void)
{
	uint32_t *ids = NULL;
	size_t count = 0, capacity = 0;
	pthread_mutex_lock(&g_lock);
	for (hook *h = g_hooks; h; h = h->next) {
		h->committed = 0;
		int seen = 0;
		for (size_t i = 0; i < count; i++)
			if (ids[i] == h->policy_id) {
				seen = 1;
				break;
			}
		if (!seen) {
			if (count == capacity) {
				size_t next = capacity ? capacity * 2 : 8;
				uint32_t *p = realloc(ids, next * sizeof(*p));
				if (!p)
					break;
				ids = p;
				capacity = next;
			}
			ids[count++] = h->policy_id;
		}
	}
	pthread_mutex_unlock(&g_lock);
	for (size_t i = 0; i < count; i++)
		retransform_policy_classes(ids[i], 0);
	free(ids);
	pthread_mutex_lock(&g_lock);
	while (g_hooks) {
		hook *h = g_hooks;
		g_hooks = h->next;
		free_hook(h);
	}
	while (g_patches) {
		patch_rule *r = g_patches;
		g_patches = r->next;
		free_patch(r);
	}
	while (g_methods) {
		method_match *m = g_methods;
		g_methods = m->next;
		g_method_count--;
		free(m->class_name);
		free(m->name);
		free(m->descriptor);
		free(m->input);
		free(m);
	}
	g_source_epoch++; /* queued claims belong to the closed control session */
	pthread_mutex_lock(&g_ring_lock);
	g_ring = NULL;
	void *ring_map = g_ring_map;
	size_t ring_len = g_ring_len;
	int ring_fd = g_ring_fd;
	g_ring_map = MAP_FAILED;
	g_ring_len = 0;
	g_ring_fd = -1;
	pthread_mutex_unlock(&g_ring_lock);
	int fd = g_sock;
	g_sock = -1;
	pthread_mutex_unlock(&g_lock);
	if (fd >= 0)
		close(fd);
	if (ring_map != MAP_FAILED)
		munmap(ring_map, ring_len);
	if (ring_fd >= 0)
		close(ring_fd);
}

static int define_hook_class(JNIEnv *jni)
{
	jclass klass = (*jni)->FindClass(jni, "io/tetragon/TetragonHook");
	if (!klass) {
		(*jni)->ExceptionClear(jni);
		klass =
		    (*jni)->DefineClass(jni, "io/tetragon/TetragonHook", NULL,
					(const jbyte *)tetragon_hook_class,
					(jsize)sizeof(tetragon_hook_class));
	}
	if (!klass)
		return -1;
	JNINativeMethod method = {
	    .name = "enter", .signature = "(J)V", .fnPtr = (void *)hook_enter};
	return (*jni)->RegisterNatives(jni, klass, &method, 1) == JNI_OK ? 0
									 : -1;
}

static int ack(uint32_t seq, int32_t status, uint32_t classes,
	       const char *error)
{
	size_t n = error ? strlen(error) : 0;
	unsigned char p[12 + 256] = {0};
	if (n > 250)
		n = 250;
	wr32(p, seq);
	wr32(p + 4, (uint32_t)status);
	wr32(p + 8, classes);
	wr16(p + 12, (uint16_t)n);
	if (n)
		memcpy(p + 14, error, n);
	return send_packet(TG_MSG_ACK, seq, p, 14 + n);
}

static int handle_command(unsigned char *buf, size_t len)
{
	uint16_t type = rd16(buf);
	uint32_t seq = rd32(buf + 4);
	const unsigned char *p = buf + 8;
	size_t n = len - 8;
	int status = 0;
	if (type == TG_MSG_HOOK_ADD) {
		hook *h = parse_hook(p, n);
		if (!h || (h->kind == TG_HOOK_SCOPE_ALL &&
			   !g_frame_pop_available))
			status = -1;
		else {
			pthread_mutex_lock(&g_lock);
			int duplicate = 0;
			for (hook *it = g_hooks; it; it = it->next)
				if (it->policy_id == h->policy_id &&
				    it->hook_id == h->hook_id) {
					duplicate = 1;
					break;
				}
			if (!duplicate) {
				h->next = g_hooks;
				g_hooks = h;
				h = NULL;
			}
			pthread_mutex_unlock(&g_lock);
		}
		free_hook(h);
	} else if (type == TG_MSG_PATCH_ADD) {
		patch_rule *r = parse_patch(p, n);
		if (!r)
			status = -1;
		else {
			pthread_mutex_lock(&g_lock);
			int count = 0, duplicate = 0;
			for (patch_rule *it = g_patches; it; it = it->next) {
				if (it->policy_id == r->policy_id)
					count++;
				if (it->policy_id == r->policy_id &&
				    it->patch_id == r->patch_id)
					duplicate = 1;
			}
			if (duplicate || count >= MAX_PATCHES)
				status = -1;
			else {
				r->next = g_patches;
				g_patches = r;
				r = NULL;
			}
			pthread_mutex_unlock(&g_lock);
			free_patch(r);
		}
	} else if (type == TG_MSG_POLICY_COMMIT && n == 4) {
		uint32_t id = rd32(p);
		pthread_mutex_lock(&g_lock);
		for (hook *h = g_hooks; h; h = h->next)
			if (h->policy_id == id)
				h->committed = 1;
		for (patch_rule *r = g_patches; r; r = r->next)
			if (r->policy_id == id)
				r->committed = 1;
		pthread_mutex_unlock(&g_lock);
		if (!g_startup_initializing)
			status = retransform_policy_classes(id, 0);
	} else if (type == TG_MSG_POLICY_REMOVE && n == 4) {
		uint32_t id = rd32(p);
		int had_hooks = 0;
		pthread_mutex_lock(&g_lock);
		for (hook *h = g_hooks; h; h = h->next)
			if (h->policy_id == id) {
				h->committed = 0;
				had_hooks = 1;
			}
		for (patch_rule *r = g_patches; r; r = r->next)
			if (r->policy_id == id)
				r->committed = 0;
		pthread_mutex_unlock(&g_lock);
		if (!g_startup_initializing && had_hooks)
			retransform_policy_classes(id, 1);
		pthread_mutex_lock(&g_lock);
		hook **h = &g_hooks;
		while (*h) {
			if ((*h)->policy_id == id) {
				hook *old = *h;
				*h = old->next;
				free_hook(old);
			} else
				h = &(*h)->next;
		}
		patch_rule **r = &g_patches;
		while (*r) {
			if ((*r)->policy_id == id) {
				patch_rule *old = *r;
				*r = old->next;
				free_patch(old);
			} else
				r = &(*r)->next;
		}
		method_match *removed = NULL;
		method_match **m = &g_methods;
		while (*m) {
			if ((*m)->policy_id == id) {
				method_match *old = *m;
				*m = old->next;
				old->next = removed;
				removed = old;
			} else
				m = &(*m)->next;
		}
		while (removed) {
			method_match *old = removed;
			removed = removed->next;
			g_method_count--;
			free(old->class_name);
			free(old->name);
			free(old->descriptor);
			free(old->input);
			free(old);
		}
		pthread_mutex_unlock(&g_lock);
	} else if (type == TG_MSG_START_READY && n == 0 &&
		   g_startup_initializing) {
		/* The caller leaves Agent_OnLoad only after this ACK is sent. */
	} else
		status = -1;
	return ack(seq, status, 0,
		   status > 0
			? "already-loaded class retransformation failed; class must be modifiable and replacement must preserve its schema"
			: status ? "invalid or unsupported command" : "");
}

static int reconnect_control(void);

static void *control_thread(void *unused)
{
	(void)unused;
	JNIEnv *jni = NULL;
	JavaVMAttachArgs args = {.version = JNI_VERSION_1_6,
				 .name = "tetragon-jvmti-control",
				 .group = NULL};
	if ((*g_vm)->AttachCurrentThreadAsDaemon(g_vm, (void **)&jni, &args) !=
	    JNI_OK)
		return NULL;
	for (;;) {
		unsigned char buf[TG_MSG_MAX_SIZE];
		for (;;) {
			size_t n = 0;
			int fd = -1;
			if (receive_packet(buf, sizeof(buf), &n, &fd) != 0) {
				int saved_errno = errno;
				fprintf(stderr, "tetragon-jvmti: control receive ended: %s (%d)\n",
					strerror(saved_errno), saved_errno);
				break;
			}
			if (fd >= 0)
				close(fd);
			if (handle_command(buf, n) != 0) {
				fprintf(stderr,
					"tetragon-jvmti: control command failed: type=%u\n",
					(unsigned)rd16(buf));
				break;
			}
		}
		cleanup_control_session();
		while (reconnect_control() != 0) {
			struct timespec delay = {.tv_sec = 1};
			while (nanosleep(&delay, &delay) != 0 && errno == EINTR)
				;
		}
	}
}

static int connect_control(const char *path)
{
	if (!path ||
	    strlen(path) >= sizeof(((struct sockaddr_un *)0)->sun_path))
		return -1;
	/* A full accept queue must not block startup or the reconnect worker. */
	int fd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
	if (fd < 0)
		return -1;
	struct sockaddr_un addr = {.sun_family = AF_UNIX};
	strncpy(addr.sun_path, path, sizeof(addr.sun_path) - 1);
	if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
		close(fd);
		return -1;
	}
	int current = fcntl(fd, F_GETFL);
	if (current < 0 || fcntl(fd, F_SETFL, current & ~O_NONBLOCK) != 0) {
		close(fd);
		return -1;
	}
	return fd;
}

// Re-establish only the transport. JVMTI capabilities, callbacks, and the
// source worker belong to this already-loaded agent and must not be created
// a second time. The new controller sends a fresh ring and policy snapshot.
static int reconnect_control(void)
{
	int fd = connect_control(g_control_path);
	if (fd < 0)
		return -1;
	struct timeval timeout = {.tv_sec = 10};
	if (setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout,
		       sizeof(timeout)) != 0)
		goto fail;
	pthread_mutex_lock(&g_lock);
	g_sock = fd;
	pthread_mutex_unlock(&g_lock);
	char *vm_version = NULL;
	(*g_jvmti)->GetSystemProperty(g_jvmti, "java.vm.version", &vm_version);
	size_t version_len = vm_version ? strlen(vm_version) : 0;
	if (version_len > 255)
		version_len = 255;
	unsigned char hello[14 + 255] = {0};
	wr16(hello, TG_MSG_HELLO);
	wr16(hello + 2, g_gc_events_available ? TG_HELLO_GC_EVENTS : 0);
	wr32(hello + 8, TG_PROTO_VERSION);
	wr16(hello + 12, (uint16_t)version_len);
	if (version_len)
		memcpy(hello + 14, vm_version, version_len);
	if (vm_version)
		(*g_jvmti)->Deallocate(g_jvmti, (unsigned char *)vm_version);
	if (send(fd, hello, 14 + version_len, MSG_NOSIGNAL) !=
	    (ssize_t)(14 + version_len))
		goto fail;
	unsigned char buf[TG_MSG_MAX_SIZE];
	size_t n = 0;
	int passed = -1;
	if (receive_packet(buf, sizeof(buf), &n, &passed) != 0 ||
	    n < 16 || rd16(buf) != TG_MSG_RING || passed < 0)
		goto fail_passed;
	size_t len = (size_t)rd64(buf + 8);
	struct stat ring_stat;
	if (len < TG_RING_HDR_SIZE + 1024 || len > 64 * 1024 * 1024 ||
	    ((len - TG_RING_HDR_SIZE) & (len - TG_RING_HDR_SIZE - 1)) != 0 ||
	    fstat(passed, &ring_stat) != 0 || ring_stat.st_size < 0 ||
	    (uint64_t)ring_stat.st_size < len)
		goto fail_passed;
	void *map = mmap(NULL, len, PROT_READ | PROT_WRITE, MAP_SHARED,
			 passed, 0);
	if (map == MAP_FAILED)
		goto fail_passed;
	struct tg_ring_hdr *ring = map;
	if (ring->magic != TG_RING_MAGIC ||
	    ring->version != TG_RING_VERSION ||
	    ring->data_size != len - TG_RING_HDR_SIZE) {
		munmap(map, len);
		goto fail_passed;
	}
	pthread_mutex_lock(&g_ring_lock);
	g_ring_map = map;
	g_ring_len = len;
	g_ring_fd = passed;
	g_ring = ring;
	pthread_mutex_unlock(&g_ring_lock);
	struct timeval no_timeout = {0};
	(void)setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &no_timeout,
			 sizeof(no_timeout));
	return 0;
fail_passed:
	if (passed >= 0)
		close(passed);
fail:
	pthread_mutex_lock(&g_lock);
	g_sock = -1;
	pthread_mutex_unlock(&g_lock);
	close(fd);
	return -1;
}

static int request_capabilities(void)
{
	jvmtiCapabilities available = {0};
	jvmtiError err = (*g_jvmti)->GetPotentialCapabilities(g_jvmti,
							 &available);
	if (err != JVMTI_ERROR_NONE) {
		fprintf(stderr, "tetragon-jvmti: GetPotentialCapabilities failed %d\n",
			err);
		return -1;
	}
	if (!available.can_generate_all_class_hook_events ||
	    !available.can_retransform_classes ||
	    !available.can_tag_objects ||
	    (g_gc_events_available &&
	     !available.can_generate_garbage_collection_events)) {
		fprintf(stderr,
			"tetragon-jvmti: unavailable capabilities: class_hook=%u "
			"retransform=%u frame_pop=%u tag_objects=%u\n",
			available.can_generate_all_class_hook_events,
			available.can_retransform_classes,
			available.can_generate_frame_pop_events,
			available.can_tag_objects);
		return -1;
	}
	g_frame_pop_available =
	    available.can_generate_frame_pop_events != 0;
	jvmtiCapabilities requested = {0};
	requested.can_generate_all_class_hook_events = 1;
	requested.can_retransform_classes = 1;
	requested.can_generate_frame_pop_events = g_frame_pop_available;
	requested.can_tag_objects = 1;
	if (g_gc_events_available)
		requested.can_generate_garbage_collection_events = 1;
	err = (*g_jvmti)->AddCapabilities(g_jvmti, &requested);
	if (err != JVMTI_ERROR_NONE) {
		fprintf(stderr, "tetragon-jvmti: AddCapabilities failed %d\n",
			err);
		return -1;
	}
	/* An unavailable optional input capability must not break existing
	 * method events or lower-trust operation enforcement. Input policies
	 * are rejected when their hook is added instead.
	 */
	if (available.can_access_local_variables) {
		jvmtiCapabilities input = {0};
		input.can_access_local_variables = 1;
		g_input_locals_available =
		    (*g_jvmti)->AddCapabilities(g_jvmti, &input) ==
		    JVMTI_ERROR_NONE;
	}
	return 0;
}

static int start_control_thread(void)
{
	pthread_t thread;
	pthread_attr_t attr;
	int perr = pthread_attr_init(&attr);
	if (perr != 0)
		return -1;
	/* The control thread calls deep JVMTI paths while keeping a 64 KiB
	 * receive buffer on its stack. musl's default pthread stack is too
	 * small for RetransformClasses and can crash the JVM.
	 */
	perr = pthread_attr_setstacksize(&attr, 4 * 1024 * 1024);
	if (perr == 0)
		perr = pthread_create(&thread, &attr, control_thread, NULL);
	pthread_attr_destroy(&attr);
	if (perr != 0) {
		fprintf(stderr, "tetragon-jvmti: control thread create failed %d\n",
			perr);
		return -1;
	}
	pthread_detach(thread);
	return 0;
}

/* JVMTI GetSystemProperty exposes only a limited VM property set during
 * Agent_OnLoad. Read the Java specification property through JNI once the
 * VM is initialized, before application classes start loading.
 */
static int java_feature_from_jni(JNIEnv *jni)
{
	jclass system = (*jni)->FindClass(jni, "java/lang/System");
	if (!system)
		goto fail;
	jmethodID get_property = (*jni)->GetStaticMethodID(
		jni, system, "getProperty",
		"(Ljava/lang/String;)Ljava/lang/String;");
	if (!get_property)
		goto fail;
	jstring key = (*jni)->NewStringUTF(jni, "java.specification.version");
	if (!key)
		goto fail;
	jstring value = (jstring)(*jni)->CallStaticObjectMethod(
		jni, system, get_property, key);
	(*jni)->DeleteLocalRef(jni, key);
	if ((*jni)->ExceptionCheck(jni) || !value)
		goto fail;
	const char *text = (*jni)->GetStringUTFChars(jni, value, NULL);
	if (!text) {
		(*jni)->DeleteLocalRef(jni, value);
		goto fail;
	}
	const char *number = strncmp(text, "1.", 2) == 0
		? text + 2 : text;
	char *end = NULL;
	long feature = strtol(number, &end, 10);
	int valid = number != end && *end == 0 &&
		feature >= 1 && feature <= 255;
	(*jni)->ReleaseStringUTFChars(jni, value, text);
	(*jni)->DeleteLocalRef(jni, value);
	(*jni)->DeleteLocalRef(jni, system);
	if (!valid)
		return -1;
	g_java_feature = (uint8_t)feature;
	return 0;
fail:
	if ((*jni)->ExceptionCheck(jni))
		(*jni)->ExceptionClear(jni);
	if (system)
		(*jni)->DeleteLocalRef(jni, system);
	return -1;
}

static void disable_agent_callbacks(void)
{
	jvmtiEventCallbacks disabled = {0};
	(*g_jvmti)->SetEventNotificationMode(g_jvmti, JVMTI_DISABLE,
		JVMTI_EVENT_CLASS_FILE_LOAD_HOOK, NULL);
	(*g_jvmti)->SetEventNotificationMode(g_jvmti, JVMTI_DISABLE,
		JVMTI_EVENT_CLASS_PREPARE, NULL);
	if (g_frame_pop_available)
		(*g_jvmti)->SetEventNotificationMode(g_jvmti, JVMTI_DISABLE,
			JVMTI_EVENT_FRAME_POP, NULL);
	if (g_gc_events_available) {
		(*g_jvmti)->SetEventNotificationMode(g_jvmti, JVMTI_DISABLE,
			JVMTI_EVENT_GARBAGE_COLLECTION_START, NULL);
		(*g_jvmti)->SetEventNotificationMode(g_jvmti, JVMTI_DISABLE,
			JVMTI_EVENT_GARBAGE_COLLECTION_FINISH, NULL);
	}
	(*g_jvmti)->SetEventNotificationMode(g_jvmti, JVMTI_DISABLE,
		JVMTI_EVENT_VM_INIT, NULL);
	(*g_jvmti)->SetEventCallbacks(g_jvmti, &disabled, sizeof(disabled));
	g_startup_initializing = 0;
}

static void JNICALL startup_vm_init(jvmtiEnv *jvmti, JNIEnv *jni,
				    jthread thread)
{
	(void)jvmti;
	(void)thread;
	if (java_feature_from_jni(jni) != 0 ||
	    define_hook_class(jni) != 0 || start_source_worker() != 0 ||
	    start_control_thread() != 0) {
		fprintf(stderr, "tetragon-jvmti: startup VMInit failed\n");
		if ((*jni)->ExceptionCheck(jni))
			(*jni)->ExceptionClear(jni);
		disable_agent_callbacks();
		cleanup_control_session();
	}
}

static jint initialize_agent(JavaVM *vm, char *options, int startup)
{
	g_trace_transforms = getenv("TETRAGON_JVMTI_TRACE_TRANSFORMS") != NULL;
	if (!options || !options[0]) {
		fprintf(stderr, "tetragon-jvmti: no socket option\n");
		return startup ? JNI_OK : JNI_ERR;
	}
	g_vm = vm;
	pthread_mutex_lock(&g_lock);
	int already_attached = g_sock >= 0;
	pthread_mutex_unlock(&g_lock);
	if (already_attached)
		return startup ? JNI_OK : JNI_ERR;
	if (strlen(options) >= sizeof(g_control_path))
		return startup ? JNI_OK : JNI_ERR;
	strcpy(g_control_path, options);
	if ((*vm)->GetEnv(vm, (void **)&g_jvmti, JVMTI_VERSION_1_2) != JNI_OK ||
	    !g_jvmti) {
		fprintf(stderr, "tetragon-jvmti: GetEnv failed\n");
		return startup ? JNI_OK : JNI_ERR;
	}
	jvmtiCapabilities potential = {0};
	if ((*g_jvmti)->GetPotentialCapabilities(g_jvmti, &potential) ==
	    JVMTI_ERROR_NONE)
		g_gc_events_available =
		    potential.can_generate_garbage_collection_events != 0;
	int control_fd = connect_control(options);
	if (control_fd < 0) {
		fprintf(stderr, "tetragon-jvmti: connect failed for %s: %s\n",
			options, strerror(errno));
		return startup ? JNI_OK : JNI_ERR;
	}
	if (startup) {
		struct timeval timeout = {.tv_sec = 5};
		if (setsockopt(control_fd, SOL_SOCKET, SO_RCVTIMEO,
			       &timeout, sizeof(timeout)) != 0 ||
	    setsockopt(control_fd, SOL_SOCKET, SO_SNDTIMEO,
			       &timeout, sizeof(timeout)) != 0) {
			close(control_fd);
			return JNI_OK;
		}
	}
	pthread_mutex_lock(&g_lock);
	g_sock = control_fd;
	pthread_mutex_unlock(&g_lock);
	char *vm_version = NULL;
	(*g_jvmti)->GetSystemProperty(g_jvmti, "java.vm.version", &vm_version);
	size_t version_len = vm_version ? strlen(vm_version) : 0;
	if (version_len > 255)
		version_len = 255;
	unsigned char packet[8 + 4 + 2 + 255] = {0};
	wr16(packet, TG_MSG_HELLO);
	wr16(packet + 2, (startup ? TG_HELLO_STARTUP : 0) |
			 (g_gc_events_available ? TG_HELLO_GC_EVENTS : 0));
	wr32(packet + 4, 0);
	wr32(packet + 8, TG_PROTO_VERSION);
	wr16(packet + 12, (uint16_t)version_len);
	if (version_len)
		memcpy(packet + 14, vm_version, version_len);
	if (vm_version)
		(*g_jvmti)->Deallocate(g_jvmti, (unsigned char *)vm_version);
	if (send(g_sock, packet, 14 + version_len, MSG_NOSIGNAL) !=
	    (ssize_t)(14 + version_len)) {
		fprintf(stderr, "tetragon-jvmti: HELLO send failed\n");
		goto fail_connected;
	}
	unsigned char buf[TG_MSG_MAX_SIZE];
	size_t n = 0;
	int passed = -1;
	int received = receive_packet(buf, sizeof(buf), &n, &passed);
	if (received == 0 && startup && n == 8 && passed < 0 &&
	    rd16(buf) == TG_MSG_START_SKIP && rd16(buf + 2) == 0 &&
	    rd32(buf + 4) == 0) {
		/* No loaded policy selects this JVM; no callbacks were installed. */
		pthread_mutex_lock(&g_lock);
		g_sock = -1;
		pthread_mutex_unlock(&g_lock);
		close(control_fd);
		return JNI_OK;
	}
	if (received != 0 || rd16(buf) != TG_MSG_RING || n < 16 || passed < 0) {
		fprintf(stderr,
			"tetragon-jvmti: ring handoff failed n=%zu type=%u "
			"fd=%d errno=%s\n",
			n, n >= 2 ? rd16(buf) : 0, passed, strerror(errno));
		if (passed >= 0)
			close(passed);
		goto fail_connected;
	}
	g_ring_fd = passed;
	if (request_capabilities() != 0) {
		goto fail_connected;
	}
	g_ring_len = (size_t)rd64(buf + 8);
	struct stat ring_stat;
	if (g_ring_len < TG_RING_HDR_SIZE + 1024 ||
	    g_ring_len > 64 * 1024 * 1024 ||
	    ((g_ring_len - TG_RING_HDR_SIZE) &
	     (g_ring_len - TG_RING_HDR_SIZE - 1)) != 0 ||
	    fstat(g_ring_fd, &ring_stat) != 0 || ring_stat.st_size < 0 ||
	    (uint64_t)ring_stat.st_size < g_ring_len) {
		fprintf(stderr, "tetragon-jvmti: invalid ring length %zu\n",
			g_ring_len);
		goto fail_connected;
	}
	g_ring_map = mmap(NULL, g_ring_len, PROT_READ | PROT_WRITE, MAP_SHARED,
			  g_ring_fd, 0);
	if (g_ring_map == MAP_FAILED) {
		fprintf(stderr, "tetragon-jvmti: mmap ring failed %s\n",
			strerror(errno));
		goto fail_connected;
	}
	g_ring = (struct tg_ring_hdr *)g_ring_map;
	if (g_ring->magic != TG_RING_MAGIC ||
	    g_ring->version != TG_RING_VERSION ||
	    g_ring->data_size != g_ring_len - TG_RING_HDR_SIZE) {
		fprintf(stderr,
			"tetragon-jvmti: invalid ring header magic=%x "
			"version=%u size=%lu len=%zu\n",
			g_ring->magic, g_ring->version,
			(unsigned long)g_ring->data_size, g_ring_len);
		goto fail_connected;
	}
	jvmtiError jerr;
	JNIEnv *jni = NULL;
	if (!startup &&
	    ((*vm)->GetEnv(vm, (void **)&jni, JNI_VERSION_1_6) != JNI_OK ||
	     java_feature_from_jni(jni) != 0 ||
	     define_hook_class(jni) != 0 || start_source_worker() != 0)) {
		fprintf(stderr, "tetragon-jvmti: failed to define TetragonHook "
				"bootstrap class\n");
		goto fail_connected;
	}
	jvmtiEventCallbacks callbacks = {0};
	callbacks.ClassFileLoadHook = class_file_load_hook;
	callbacks.ClassPrepare = class_prepare;
	if (g_frame_pop_available)
		callbacks.FramePop = scope_frame_pop;
	if (g_gc_events_available) {
		callbacks.GarbageCollectionStart = garbage_collection_start;
		callbacks.GarbageCollectionFinish = garbage_collection_finish;
	}
	if (startup)
		callbacks.VMInit = startup_vm_init;
	jerr = (*g_jvmti)->SetEventCallbacks(g_jvmti, &callbacks,
					     sizeof(callbacks));
	if (jerr != JVMTI_ERROR_NONE) {
		fprintf(stderr, "tetragon-jvmti: SetEventCallbacks failed %d\n",
			jerr);
		goto fail_connected;
	}
	jerr = (*g_jvmti)->SetEventNotificationMode(
	    g_jvmti, JVMTI_ENABLE, JVMTI_EVENT_CLASS_FILE_LOAD_HOOK, NULL);
	if (jerr != JVMTI_ERROR_NONE) {
		fprintf(stderr,
			"tetragon-jvmti: enable class load hook failed %d\n",
			jerr);
		goto fail_connected;
	}
	jerr = (*g_jvmti)->SetEventNotificationMode(
	    g_jvmti, JVMTI_ENABLE, JVMTI_EVENT_CLASS_PREPARE, NULL);
	if (jerr != JVMTI_ERROR_NONE) {
		fprintf(stderr, "tetragon-jvmti: enable class prepare failed %d\n",
			jerr);
		goto fail_connected;
	}
	if (g_frame_pop_available) {
		jerr = (*g_jvmti)->SetEventNotificationMode(
		    g_jvmti, JVMTI_ENABLE, JVMTI_EVENT_FRAME_POP, NULL);
		if (jerr != JVMTI_ERROR_NONE) {
			fprintf(stderr,
				"tetragon-jvmti: enable frame pop hook failed %d\n",
				jerr);
			goto fail_connected;
		}
	}
	if (g_gc_events_available) {
		jerr = (*g_jvmti)->SetEventNotificationMode(
		    g_jvmti, JVMTI_ENABLE,
		    JVMTI_EVENT_GARBAGE_COLLECTION_START, NULL);
		if (jerr != JVMTI_ERROR_NONE) {
			fprintf(stderr,
				"tetragon-jvmti: enable GC start failed %d\n",
				jerr);
			goto fail_connected;
		}
		jerr = (*g_jvmti)->SetEventNotificationMode(
		    g_jvmti, JVMTI_ENABLE,
		    JVMTI_EVENT_GARBAGE_COLLECTION_FINISH, NULL);
		if (jerr != JVMTI_ERROR_NONE) {
			fprintf(stderr,
				"tetragon-jvmti: enable GC finish failed %d\n",
				jerr);
			goto fail_connected;
		}
	}
	if (startup) {
		jerr = (*g_jvmti)->SetEventNotificationMode(
		    g_jvmti, JVMTI_ENABLE, JVMTI_EVENT_VM_INIT, NULL);
		if (jerr != JVMTI_ERROR_NONE) {
			fprintf(stderr, "tetragon-jvmti: enable VMInit failed %d\n",
				jerr);
			goto fail_connected;
		}
		g_startup_initializing = 1;
		for (;;) {
			int fd = -1;
			if (receive_packet(buf, sizeof(buf), &n, &fd) != 0) {
				fprintf(stderr, "tetragon-jvmti: startup policy handoff failed\n");
				goto fail_connected;
			}
			if (fd >= 0)
				close(fd);
			uint16_t type = rd16(buf);
			if (handle_command(buf, n) != 0)
				goto fail_connected;
			if (type == TG_MSG_START_READY)
				break;
		}
		g_startup_initializing = 0;
		struct timeval no_timeout = {0};
		if (setsockopt(control_fd, SOL_SOCKET, SO_RCVTIMEO,
			       &no_timeout, sizeof(no_timeout)) != 0 ||
		    setsockopt(control_fd, SOL_SOCKET, SO_SNDTIMEO,
			       &no_timeout, sizeof(no_timeout)) != 0)
			goto fail_connected;
		return JNI_OK;
	}
	if (start_control_thread() == 0)
		return JNI_OK;

fail_connected:
	disable_agent_callbacks();
	cleanup_control_session();
	return startup ? JNI_OK : JNI_ERR;
}

JNIEXPORT jint JNICALL Agent_OnAttach(JavaVM *vm, char *options, void *reserved)
{
	(void)reserved;
	return initialize_agent(vm, options, 0);
}

JNIEXPORT jint JNICALL Agent_OnLoad(JavaVM *vm, char *options, void *reserved)
{
	(void)reserved;
	return initialize_agent(vm, options, 1);
}

/* Decode u64 in the shared little-endian protocol. */
static uint64_t rd64(const unsigned char *p)
{
	uint64_t v = 0;
	for (int i = 0; i < 8; i++)
		v |= (uint64_t)p[i] << (i * 8);
	return v;
}
