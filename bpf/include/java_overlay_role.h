// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
/* Copyright Authors of Tetragon */

#ifndef __JAVA_OVERLAY_ROLE_H__
#define __JAVA_OVERLAY_ROLE_H__

#define JAVA_SOURCE_ROLE_UNKNOWN 0
#define JAVA_SOURCE_ROLE_LOWER 1
#define JAVA_SOURCE_ROLE_UPPER 2

/* OverlayFS keeps these types in module BTF on modular kernels. The CO-RE
 * flavors intentionally describe only the fields used below. If module BTF
 * or a field relocation is unavailable, loading this bounded profile fails.
 */
struct ovl_layer___java_source {
	struct vfsmount *mnt;
	int idx;
} __attribute__((preserve_access_index));

struct ovl_fs___java_source {
	unsigned int numlayer;
	struct ovl_layer___java_source *layers;
} __attribute__((preserve_access_index));

#define JAVA_OVERLAY_MAGIC 0x794c7630
#define JAVA_MNT_READONLY 0x40
#define JAVA_MAX_OVERLAY_LAYERS 64
#define java_core_type_size(type) \
	__builtin_preserve_type_info(*(typeof(type) *)0, BPF_TYPE_SIZE)

/* `outer` is the overlay file used by the read. `data` is the backing file
 * passed by OverlayFS to backing_file_read_iter. Neither the outer path nor
 * its mount flags determine the data layer. Nested overlays are unsupported.
 */
static inline __attribute__((always_inline))
int java_backing_role(struct file *outer,
					    struct file *data)
{
	struct super_block *sb = BPF_CORE_READ(outer, f_inode, i_sb);
	if (!sb || BPF_CORE_READ(sb, s_magic) != JAVA_OVERLAY_MAGIC ||
	    BPF_CORE_READ(data, f_inode, i_sb, s_magic) ==
		JAVA_OVERLAY_MAGIC)
		return JAVA_SOURCE_ROLE_UNKNOWN;
	struct ovl_fs___java_source *ofs =
		(void *)BPF_CORE_READ(sb, s_fs_info);
	struct ovl_layer___java_source *layers = BPF_CORE_READ(ofs, layers);
	unsigned int count = BPF_CORE_READ(ofs, numlayer);
	struct vfsmount *actual = BPF_CORE_READ(data, f_path.mnt);
	if (!layers || !actual || !count || count > JAVA_MAX_OVERLAY_LAYERS)
		return JAVA_SOURCE_ROLE_UNKNOWN;
	for (unsigned int i = 0; i < JAVA_MAX_OVERLAY_LAYERS; i++) {
		if (i >= count)
			break;
		struct ovl_layer___java_source *layer =
			(void *)((char *)layers + i *
				java_core_type_size(struct ovl_layer___java_source));
		if (BPF_CORE_READ(layer, mnt) != actual)
			continue;
		if (BPF_CORE_READ(layer, idx) != (int)i)
			return JAVA_SOURCE_ROLE_UNKNOWN;
		if (i == 0)
			return JAVA_SOURCE_ROLE_UPPER;
		if (!(BPF_CORE_READ(actual, mnt_flags) & JAVA_MNT_READONLY))
			return JAVA_SOURCE_ROLE_UNKNOWN;
		return JAVA_SOURCE_ROLE_LOWER;
	}
	return JAVA_SOURCE_ROLE_UNKNOWN;
}

#endif /* __JAVA_OVERLAY_ROLE_H__ */
