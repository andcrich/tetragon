// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
/* Copyright Authors of Tetragon */

/* A separate generic LSM core keeps ordinary policies free of JVMTI maps. */
#define GENERIC_JVMTI_TRUST
#include "bpf_generic_lsm_core.c"
