// SPDX-License-Identifier: BSD-2-Clause
/*
 * ChaCha20 stream cipher (TEE_ALG_CHACHA20) with LibTomCrypt.
 *
 * The key is 128 or 256 bits. The IV is the 64-bit nonce of the original
 * ChaCha (with a 64-bit block counter) or the 96-bit nonce of RFC 8439
 * (with a 32-bit block counter), and the keystream starts at block 0, as
 * GP TEE Internal Core API v1.4 has no initial counter.
 *
 * OP-TEE extension: a 128-bit IV is the 32-bit initial block counter,
 * little endian, followed by the 96-bit nonce of RFC 8439, the ChaCha20
 * state words 12 to 15 as in OpenSSL. PKCS#11 CKM_CHACHA20 needs it.
 */

#include <assert.h>
#include <crypto/crypto.h>
#include <crypto/crypto_impl.h>
#include <io.h>
#include <stdlib.h>
#include <string_ext.h>
#include <tee_api_types.h>
#include <tomcrypt_private.h>
#include <util.h>

/*
 * @blocks_left: keystream blocks the counter has left. LibTomCrypt fails
 * on the block that would wrap the counter after writing the output of
 * the blocks before it, and with the counter wrapped to 0: checked before,
 * and the operation fails from then on, so that it never reuses keystream.
 */
struct ltc_chacha20_ctx {
	struct crypto_cipher_ctx ctx;
	chacha_state state;
	uint64_t blocks_left;
	bool failed;
};

static const struct crypto_cipher_ops ltc_chacha20_ops;

static struct ltc_chacha20_ctx *to_chacha20_ctx(struct crypto_cipher_ctx *ctx)
{
	assert(ctx && ctx->ops == &ltc_chacha20_ops);

	return container_of(ctx, struct ltc_chacha20_ctx, ctx);
}

static TEE_Result ltc_chacha20_init(struct crypto_cipher_ctx *ctx,
				    TEE_OperationMode mode __unused,
				    const uint8_t *key1, size_t key1_len,
				    const uint8_t *key2 __unused,
				    size_t key2_len __unused,
				    const uint8_t *iv, size_t iv_len)
{
	struct ltc_chacha20_ctx *c = to_chacha20_ctx(ctx);
	int ltc_res = CRYPT_OK;

	if (key1_len != 16 && key1_len != 32)
		return TEE_ERROR_BAD_PARAMETERS;
	if (!iv || (iv_len != 8 && iv_len != 12 && iv_len != 16))
		return TEE_ERROR_BAD_PARAMETERS;

	if (chacha_setup(&c->state, key1, key1_len, 20) != CRYPT_OK)
		return TEE_ERROR_BAD_STATE;

	/* The block before the wrap of the counter cannot be used */
	if (iv_len == 8) {
		ltc_res = chacha_ivctr64(&c->state, iv, iv_len, 0);
		c->blocks_left = UINT64_MAX;
	} else if (iv_len == 12) {
		ltc_res = chacha_ivctr32(&c->state, iv, iv_len, 0);
		c->blocks_left = UINT32_MAX;
	} else {
		ltc_res = chacha_ivctr32(&c->state, iv + 4, 12,
					 get_le32(iv));
		c->blocks_left = UINT32_MAX - get_le32(iv);
	}
	if (ltc_res != CRYPT_OK)
		return TEE_ERROR_BAD_STATE;
	c->failed = false;

	return TEE_SUCCESS;
}

static TEE_Result ltc_chacha20_update(struct crypto_cipher_ctx *ctx,
				      bool last_block __unused,
				      const uint8_t *data, size_t len,
				      uint8_t *dst)
{
	struct ltc_chacha20_ctx *c = to_chacha20_ctx(ctx);
	size_t ks = c->state.ksleft;
	uint64_t blocks = 0;

	if (c->failed)
		return TEE_ERROR_GENERIC;

	/* New keystream blocks the data needs past the buffered keystream */
	if (len > ks)
		blocks = (len - ks + 63) / 64;
	if (blocks > c->blocks_left) {
		c->failed = true;
		return TEE_ERROR_GENERIC;
	}

	if (chacha_crypt(&c->state, data, len, dst) != CRYPT_OK) {
		c->failed = true;
		return TEE_ERROR_GENERIC;
	}
	c->blocks_left -= blocks;

	return TEE_SUCCESS;
}

static void ltc_chacha20_final(struct crypto_cipher_ctx *ctx)
{
	chacha_done(&to_chacha20_ctx(ctx)->state);
}

static void ltc_chacha20_free_ctx(struct crypto_cipher_ctx *ctx)
{
	struct ltc_chacha20_ctx *c = to_chacha20_ctx(ctx);

	memzero_explicit(&c->state, sizeof(c->state));
	free(c);
}

static void ltc_chacha20_copy_state(struct crypto_cipher_ctx *dst_ctx,
				    struct crypto_cipher_ctx *src_ctx)
{
	struct ltc_chacha20_ctx *dst = to_chacha20_ctx(dst_ctx);
	struct ltc_chacha20_ctx *src = to_chacha20_ctx(src_ctx);

	dst->state = src->state;
	dst->blocks_left = src->blocks_left;
	dst->failed = src->failed;
}

static const struct crypto_cipher_ops ltc_chacha20_ops = {
	.init = ltc_chacha20_init,
	.update = ltc_chacha20_update,
	.final = ltc_chacha20_final,
	.free_ctx = ltc_chacha20_free_ctx,
	.copy_state = ltc_chacha20_copy_state,
};

TEE_Result crypto_chacha20_alloc_ctx(struct crypto_cipher_ctx **ctx_ret)
{
	struct ltc_chacha20_ctx *c = calloc(1, sizeof(*c));

	if (!c)
		return TEE_ERROR_OUT_OF_MEMORY;

	c->ctx.ops = &ltc_chacha20_ops;
	*ctx_ret = &c->ctx;

	return TEE_SUCCESS;
}
