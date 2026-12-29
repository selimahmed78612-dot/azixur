#ifndef _AZIXUR_FF_CRYPTO_H
#define _AZIXUR_FF_CRYPTO_H

#include <linux/types.h>

struct azixur_ff_xor_cache {
	u64 enc0;
	u64 enc1;
	u64 mac0;
	u64 mac1;
};

u8 azixur_ff_crc7_buf(const u8 *buf, unsigned int len);
int azixur_ff_tea_decrypt(const u8 *cipher, unsigned int len,
			  const u8 *key, u8 *out, unsigned int out_cap);
unsigned int azixur_ff_tea_encrypt_len(unsigned int n);
int azixur_ff_tea_encrypt(const u8 *data, unsigned int data_len,
			  const u8 *key, u8 *out, unsigned int out_cap);
void azixur_ff_xor_cache_init(struct azixur_ff_xor_cache *c,
			      const u8 *key, unsigned int key_len);
int azixur_ff_xor_decrypt(const struct azixur_ff_xor_cache *c, u16 cmd,
			  const u8 *body, unsigned int len,
			  u8 *out, unsigned int out_cap, u32 *nonce_out);
int azixur_ff_xor_encrypt(const struct azixur_ff_xor_cache *c, u16 cmd,
			  u32 nonce, const u8 *plain, unsigned int plain_len,
			  u8 *out, unsigned int out_cap);

#endif
