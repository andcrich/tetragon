// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Tetragon

#ifndef TG_JVMTI_SHA256_H
#define TG_JVMTI_SHA256_H

#include <stddef.h>
#include <stdint.h>
#include <string.h>

typedef struct {
	uint32_t state[8];
	uint64_t bytes;
	uint8_t block[64];
	size_t used;
} tg_sha256_state;

static inline uint32_t tg_sha256_rotr(uint32_t n, unsigned int bits)
{
	return (n >> bits) | (n << (32 - bits));
}

static inline uint32_t tg_sha256_read32(const uint8_t *p)
{
	return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
	       ((uint32_t)p[2] << 8) | p[3];
}

static inline void tg_sha256_write32(uint8_t *p, uint32_t n)
{
	p[0] = (uint8_t)(n >> 24);
	p[1] = (uint8_t)(n >> 16);
	p[2] = (uint8_t)(n >> 8);
	p[3] = (uint8_t)n;
}

static void tg_sha256_compress(tg_sha256_state *s, const uint8_t block[64])
{
	static const uint32_t k[64] = {
		0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5,
		0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
		0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3,
		0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
		0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc,
		0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
		0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
		0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
		0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
		0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
		0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3,
		0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
		0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5,
		0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
		0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208,
		0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
	};
	uint32_t w[64];
	for (unsigned int i = 0; i < 16; i++)
		w[i] = tg_sha256_read32(block + i * 4);
	for (unsigned int i = 16; i < 64; i++) {
		uint32_t a = w[i - 15], b = w[i - 2];
		w[i] = w[i - 16] +
		       (tg_sha256_rotr(a, 7) ^ tg_sha256_rotr(a, 18) ^
			(a >> 3)) +
		       w[i - 7] +
		       (tg_sha256_rotr(b, 17) ^ tg_sha256_rotr(b, 19) ^
			(b >> 10));
	}
	uint32_t a = s->state[0], b = s->state[1], c = s->state[2];
	uint32_t d = s->state[3], e = s->state[4], f = s->state[5];
	uint32_t g = s->state[6], h = s->state[7];
	for (unsigned int i = 0; i < 64; i++) {
		uint32_t s1 = tg_sha256_rotr(e, 6) ^ tg_sha256_rotr(e, 11) ^
			      tg_sha256_rotr(e, 25);
		uint32_t ch = (e & f) ^ (~e & g);
		uint32_t t1 = h + s1 + ch + k[i] + w[i];
		uint32_t s0 = tg_sha256_rotr(a, 2) ^ tg_sha256_rotr(a, 13) ^
			      tg_sha256_rotr(a, 22);
		uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
		uint32_t t2 = s0 + maj;
		h = g;
		g = f;
		f = e;
		e = d + t1;
		d = c;
		c = b;
		b = a;
		a = t1 + t2;
	}
	s->state[0] += a;
	s->state[1] += b;
	s->state[2] += c;
	s->state[3] += d;
	s->state[4] += e;
	s->state[5] += f;
	s->state[6] += g;
	s->state[7] += h;
}

static inline void tg_sha256_init(tg_sha256_state *s)
{
	static const uint32_t initial[8] = {
		0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
		0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
	};
	memcpy(s->state, initial, sizeof(initial));
	s->bytes = 0;
	s->used = 0;
}

static void tg_sha256_update(tg_sha256_state *s, const uint8_t *data,
			     size_t length)
{
	s->bytes += length;
	while (length) {
		size_t take = sizeof(s->block) - s->used;
		if (take > length)
			take = length;
		memcpy(s->block + s->used, data, take);
		s->used += take;
		data += take;
		length -= take;
		if (s->used == sizeof(s->block)) {
			tg_sha256_compress(s, s->block);
			s->used = 0;
		}
	}
}

static void tg_sha256_finish(tg_sha256_state *s, uint8_t digest[32])
{
	uint64_t bits = s->bytes * 8;
	s->block[s->used++] = 0x80;
	if (s->used > 56) {
		memset(s->block + s->used, 0, sizeof(s->block) - s->used);
		tg_sha256_compress(s, s->block);
		s->used = 0;
	}
	memset(s->block + s->used, 0, 56 - s->used);
	for (unsigned int i = 0; i < 8; i++)
		s->block[56 + i] = (uint8_t)(bits >> (56 - 8 * i));
	tg_sha256_compress(s, s->block);
	for (unsigned int i = 0; i < 8; i++)
		tg_sha256_write32(digest + i * 4, s->state[i]);
}

static inline void tg_sha256(const uint8_t *data, size_t length,
			     uint8_t digest[32])
{
	tg_sha256_state s;
	tg_sha256_init(&s);
	tg_sha256_update(&s, data, length);
	tg_sha256_finish(&s, digest);
}

#endif
