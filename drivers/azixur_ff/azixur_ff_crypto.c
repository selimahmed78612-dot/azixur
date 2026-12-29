/*
 * Free Fire MAX network crypto used by the built-in kernel sanitizer.
 * Port of GCommon.NetworkCryptologyUtil (TEA CBC-like + SipHash keyed XOR).
 */
#include <linux/types.h>
#include <linux/string.h>
#include <linux/kernel.h>

#include "azixur_ff_crypto.h"

#define FF_M32 0xffffffffU
#define FF_M64 0xffffffffffffffffULL
#define FF_DELTA 0x9e3779b9U
#define FF_ROUNDS 16
#define FF_LOG_ROUNDS 4
#define FF_XOR_FALLBACK 0x9e3779b97f4a7c15ULL
#define FF_XOR_STREAM_MUL 0x2545f4914f6cdd1dULL
#define FF_XOR_ENC_LABEL 0x58454e43U
#define FF_XOR_MAC_LABEL 0x584d4143U

static const u8 ff_crc_table[256] = {
	0x00,0x09,0x12,0x1b,0x24,0x2d,0x36,0x3f,0x48,0x41,0x5a,0x53,0x6c,0x65,0x7e,0x77,
	0x19,0x10,0x0b,0x02,0x3d,0x34,0x2f,0x26,0x51,0x58,0x43,0x4a,0x75,0x7c,0x67,0x6e,
	0x32,0x3b,0x20,0x29,0x16,0x1f,0x04,0x0d,0x7a,0x73,0x68,0x61,0x5e,0x57,0x4c,0x45,
	0x2b,0x22,0x39,0x30,0x0f,0x06,0x1d,0x14,0x63,0x6a,0x71,0x78,0x47,0x4e,0x55,0x5c,
	0x64,0x6d,0x76,0x7f,0x40,0x49,0x52,0x5b,0x2c,0x25,0x3e,0x37,0x08,0x01,0x1a,0x13,
	0x7d,0x74,0x6f,0x66,0x59,0x50,0x4b,0x42,0x35,0x3c,0x27,0x2e,0x11,0x18,0x03,0x0a,
	0x56,0x5f,0x44,0x4d,0x72,0x7b,0x60,0x69,0x1e,0x17,0x0c,0x05,0x3a,0x33,0x28,0x21,
	0x4f,0x46,0x5d,0x54,0x6b,0x62,0x79,0x70,0x07,0x0e,0x15,0x1c,0x23,0x2a,0x31,0x38,
	0x41,0x48,0x53,0x5a,0x65,0x6c,0x77,0x7e,0x09,0x00,0x1b,0x12,0x2d,0x24,0x3f,0x36,
	0x58,0x51,0x4a,0x43,0x7c,0x75,0x6e,0x67,0x10,0x19,0x02,0x0b,0x34,0x3d,0x26,0x2f,
	0x73,0x7a,0x61,0x68,0x57,0x5e,0x45,0x4c,0x3b,0x32,0x29,0x20,0x1f,0x16,0x0d,0x04,
	0x6a,0x63,0x78,0x71,0x4e,0x47,0x5c,0x55,0x22,0x2b,0x30,0x39,0x06,0x0f,0x14,0x1d,
	0x25,0x2c,0x37,0x3e,0x01,0x08,0x13,0x1a,0x6d,0x64,0x7f,0x76,0x49,0x40,0x5b,0x52,
	0x3c,0x35,0x2e,0x27,0x18,0x11,0x0a,0x03,0x74,0x7d,0x66,0x6f,0x50,0x59,0x42,0x4b,
	0x17,0x1e,0x05,0x0c,0x33,0x3a,0x21,0x28,0x5f,0x56,0x4d,0x44,0x7b,0x72,0x69,0x60,
	0x0e,0x07,0x1c,0x15,0x2a,0x23,0x38,0x31,0x46,0x4f,0x54,0x5d,0x62,0x6b,0x70,0x79,
};

static inline u32 ff_rd32(const u8 *p)
{
	return (u32)p[0] | ((u32)p[1] << 8) | ((u32)p[2] << 16) |
	       ((u32)p[3] << 24);
}

static inline u64 ff_rd64(const u8 *p)
{
	return (u64)ff_rd32(p) | ((u64)ff_rd32(p + 4) << 32);
}

static inline void ff_wr32(u8 *p, u32 v)
{
	p[0] = (u8)v;
	p[1] = (u8)(v >> 8);
	p[2] = (u8)(v >> 16);
	p[3] = (u8)(v >> 24);
}

static inline void ff_wr64(u8 *p, u64 v)
{
	ff_wr32(p, (u32)v);
	ff_wr32(p + 4, (u32)(v >> 32));
}

u8 azixur_ff_crc7_buf(const u8 *buf, unsigned int len)
{
	u8 c = 0;
	unsigned int i;

	for (i = 0; i < len; i++)
		c = ff_crc_table[((buf[i] & 0xff) ^ ((c & 0xff) << 1)) & 0xff];
	return c;
}

/* ------------------------------------------------------------------ TEA --- */
static void ff_tea_ecb_enc(const u8 *in, u8 *out, const u32 k[4])
{
	u32 v0 = ff_rd32(in);
	u32 v1 = ff_rd32(in + 4);
	u32 s = 0;
	int i;

	for (i = 0; i < FF_ROUNDS; i++) {
		s += FF_DELTA;
		v0 += (((v1 << 4) + k[0]) ^ (v1 + s) ^ ((v1 >> 5) + k[1]));
		v1 += (((v0 << 4) + k[2]) ^ (v0 + s) ^ ((v0 >> 5) + k[3]));
	}
	ff_wr32(out, v0);
	ff_wr32(out + 4, v1);
}

static void ff_tea_ecb_dec(const u8 *in, u8 *out, const u32 k[4])
{
	u32 v0 = ff_rd32(in);
	u32 v1 = ff_rd32(in + 4);
	u32 s = FF_DELTA << FF_LOG_ROUNDS;
	int i;

	for (i = 0; i < FF_ROUNDS; i++) {
		v1 -= (((v0 << 4) + k[2]) ^ (v0 + s) ^ ((v0 >> 5) + k[3]));
		v0 -= (((v1 << 4) + k[0]) ^ (v1 + s) ^ ((v1 >> 5) + k[1]));
		s -= FF_DELTA;
	}
	ff_wr32(out, v0);
	ff_wr32(out + 4, v1);
}

unsigned int azixur_ff_tea_encrypt_len(unsigned int n)
{
	unsigned int t = n + 2 + 7;
	unsigned int u = t + 1;

	return u + ((-u) & 7);
}

int azixur_ff_tea_decrypt(const u8 *cipher, unsigned int len,
			  const u8 *key, u8 *out, unsigned int out_cap)
{
	u32 k[4];
	u8 t_prev[8] = {0}, c_prev[8] = {0}, x[8], u[8], p[8];
	unsigned int off, pad, out_len;

	if (len < 16 || (len & 7) || len > out_cap)
		return -1;
	k[0] = ff_rd32(key);
	k[1] = ff_rd32(key + 4);
	k[2] = ff_rd32(key + 8);
	k[3] = ff_rd32(key + 12);

	for (off = 0; off < len; off += 8) {
		int i;
		const u8 *c = cipher + off;

		for (i = 0; i < 8; i++) {
			x[i] = c[i] ^ t_prev[i];
		}
		ff_tea_ecb_dec(x, u, k);
		for (i = 0; i < 8; i++) {
			p[i] = u[i] ^ c_prev[i];
			out[off + i] = p[i];
			t_prev[i] = u[i];
			c_prev[i] = c[i];
		}
	}

	pad = out[0] & 7;
	if (len < (unsigned int)(pad + 1 + 2 + 7))
		return -1;
	out_len = len - pad - 1 - 2 - 7;
	if (out_len > out_cap)
		return -1;
	for (off = 0; off < 7; off++) {
		if (out[pad + 1 + 2 + out_len + off] != 0)
			return -1;
	}
	off = pad + 1 + 2;
	if (off)
		memmove(out, out + off, out_len);
	return (int)out_len;
}

int azixur_ff_tea_encrypt(const u8 *data, unsigned int data_len,
			  const u8 *key, u8 *out, unsigned int out_cap)
{
	u32 k[4];
	unsigned int need = azixur_ff_tea_encrypt_len(data_len);
	unsigned int p, off, plain_len;
	u8 t_prev[8] = {0}, c_prev[8] = {0}, t[8], u[8], c[8];

	if (need > out_cap)
		return -1;
	k[0] = ff_rd32(key);
	k[1] = ff_rd32(key + 4);
	k[2] = ff_rd32(key + 8);
	k[3] = ff_rd32(key + 12);

	p = (-(data_len + 2 + 7 + 1)) & 7;
	plain_len = 1 + p + 2 + data_len + 7;
	if ((plain_len & 7) || plain_len != need)
		return -1;

	memset(out, 0, plain_len);
	out[0] = (u8)p;
	if (data_len)
		memcpy(out + 1 + p + 2, data, data_len);

	for (off = 0; off < plain_len; off += 8) {
		int i;

		for (i = 0; i < 8; i++)
			t[i] = out[off + i] ^ c_prev[i];
		ff_tea_ecb_enc(t, u, k);
		for (i = 0; i < 8; i++) {
			c[i] = u[i] ^ t_prev[i];
			out[off + i] = c[i];
			t_prev[i] = t[i];
			c_prev[i] = c[i];
		}
	}
	return (int)plain_len;
}

/* -------------------------------------------------------------- SipHash --- */
static inline u64 ff_rotl64(u64 x, int b)
{
	return b ? ((x << b) | (x >> (64 - b))) : x;
}

static void ff_sipround(u64 v[4])
{
	v[0] += v[1]; v[1] = ff_rotl64(v[1], 13) ^ v[0]; v[0] = ff_rotl64(v[0], 32);
	v[2] += v[3]; v[3] = ff_rotl64(v[3], 16) ^ v[2];
	v[0] += v[3]; v[3] = ff_rotl64(v[3], 21) ^ v[0];
	v[2] += v[1]; v[1] = ff_rotl64(v[1], 17) ^ v[2]; v[2] = ff_rotl64(v[2], 32);
}

static u64 ff_siphash(u64 k0, u64 k1, u64 head, const u8 *msg,
		      unsigned int n, int c_rounds, int f_rounds)
{
	u64 v[4], m, final;
	unsigned int off = 0;
	int i;

	v[0] = 0x736f6d6570736575ULL ^ k0;
	v[1] = 0x646f72616e646f6dULL ^ k1;
	v[2] = 0x6c7967656e657261ULL ^ k0;
	v[3] = 0x7465646279746573ULL ^ k1;

	m = head;
	v[3] ^= m;
	for (i = 0; i < c_rounds; i++)
		ff_sipround(v);
	v[0] ^= m;

	while (n - off >= 8) {
		m = ff_rd64(msg + off);
		v[3] ^= m;
		for (i = 0; i < c_rounds; i++)
			ff_sipround(v);
		v[0] ^= m;
		off += 8;
	}

	final = ((u64)((n + 8) & 0xff)) << 56;
	for (i = 0; off + i < n; i++)
		final |= ((u64)msg[off + i]) << (8 * i);
	v[3] ^= final;
	for (i = 0; i < c_rounds; i++)
		ff_sipround(v);
	v[0] ^= final;

	v[2] ^= 0xff;
	for (i = 0; i < f_rounds; i++)
		ff_sipround(v);
	return v[0] ^ v[1] ^ v[2] ^ v[3];
}

static u64 ff_sip24(u64 k0, u64 k1, u64 head, const u8 *msg, unsigned int n)
{
	return ff_siphash(k0, k1, head, msg, n, 2, 4);
}

static u64 ff_sip13(u64 k0, u64 k1, u64 head, const u8 *msg, unsigned int n)
{
	return ff_siphash(k0, k1, head, msg, n, 1, 3);
}

void azixur_ff_xor_cache_init(struct azixur_ff_xor_cache *c,
			      const u8 *key, unsigned int key_len)
{
	u64 k0, k1;

	if (key_len < 16)
		key_len = 16;
	k0 = ff_rd64(key);
	k1 = ff_rd64(key + 8);
	c->enc0 = ff_sip24(k0, k1, (1ULL << 32) | FF_XOR_ENC_LABEL, NULL, 0);
	c->enc1 = ff_sip24(k0, k1, (2ULL << 32) | FF_XOR_ENC_LABEL, NULL, 0);
	c->mac0 = ff_sip24(k0, k1, (1ULL << 32) | FF_XOR_MAC_LABEL, NULL, 0);
	c->mac1 = ff_sip24(k0, k1, (2ULL << 32) | FF_XOR_MAC_LABEL, NULL, 0);
}

static u64 ff_xor_head(u32 nonce, u16 cmd, unsigned int n)
{
	return (u64)(nonce & FF_M32) |
	       ((u64)(cmd & 0xffff) << 32) |
	       ((u64)(n & 0xffff) << 48);
}

static void ff_xor_stream(u64 seed, const u8 *in, u8 *out, unsigned int n)
{
	u64 state = seed ? seed : FF_XOR_FALLBACK;
	unsigned int off = 0;

	while (n - off >= 8) {
		u64 prod;
		u32 a, b;

		state ^= state >> 12;
		state ^= state << 25;
		state ^= state >> 27;
		prod = state * FF_XOR_STREAM_MUL;
		a = ff_rd32(in + off) ^ (u32)prod;
		b = ff_rd32(in + off + 4) ^ (u32)(prod >> 32);
		ff_wr32(out + off, a);
		ff_wr32(out + off + 4, b);
		off += 8;
	}
	if (off < n) {
		u64 prod;
		unsigned int i;

		state ^= state >> 12;
		state ^= state << 25;
		state ^= state >> 27;
		prod = state * FF_XOR_STREAM_MUL;
		for (i = 0; off + i < n; i++)
			out[off + i] = in[off + i] ^
				       (u8)((prod >> (8 * i)) & 0xff);
	}
}

int azixur_ff_xor_decrypt(const struct azixur_ff_xor_cache *c, u16 cmd,
			  const u8 *body, unsigned int len,
			  u8 *out, unsigned int out_cap, u32 *nonce_out)
{
	unsigned int n;
	u32 nonce, tag, want;
	u64 head, h, seed;
	const u8 *ct;

	if (len < 8)
		return -1;
	n = len - 8;
	if (n > out_cap)
		return -1;
	nonce = ff_rd32(body);
	ct = body + 4;
	tag = ff_rd32(body + 4 + n);
	head = ff_xor_head(nonce, cmd, n);
	h = ff_sip13(c->mac0, c->mac1, head, ct, n);
	want = (u32)((h >> 32) ^ h);
	if (tag != want)
		return -1;
	seed = ff_sip24(c->enc0, c->enc1, head, NULL, 0);
	ff_xor_stream(seed, ct, out, n);
	if (nonce_out)
		*nonce_out = nonce;
	return (int)n;
}

int azixur_ff_xor_encrypt(const struct azixur_ff_xor_cache *c, u16 cmd,
			  u32 nonce, const u8 *plain, unsigned int plain_len,
			  u8 *out, unsigned int out_cap)
{
	unsigned int len = plain_len + 8;
	u64 head, h, seed;
	u8 *ct;
	u32 tag;

	if (len > out_cap)
		return -1;
	ff_wr32(out, nonce);
	ct = out + 4;
	head = ff_xor_head(nonce, cmd, plain_len);
	seed = ff_sip24(c->enc0, c->enc1, head, NULL, 0);
	ff_xor_stream(seed, plain, ct, plain_len);
	h = ff_sip13(c->mac0, c->mac1, head, ct, plain_len);
	tag = (u32)((h >> 32) ^ h);
	ff_wr32(out + 4 + plain_len, tag);
	return (int)len;
}
