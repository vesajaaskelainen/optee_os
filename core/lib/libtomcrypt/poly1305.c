// SPDX-License-Identifier: BSD-2-Clause
/*
 * Poly1305 one-time authenticator (TEE_ALG_POLY1305) with LibTomCrypt.
 *
 * The key is the 256-bit one-time key r || s of RFC 8439, section 2.5,
 * and the tag is 128 bits. A key is to be used for one message only.
 */

#include <assert.h>
#include <crypto/crypto.h>
#include <crypto/crypto_impl.h>
#include <stdlib.h>
#include <string.h>
#include <string_ext.h>
#include <tee_api_types.h>
#include <tomcrypt_private.h>
#include <utee_defines.h>
#include <util.h>

struct ltc_poly1305_ctx {
	struct crypto_mac_ctx ctx;
	poly1305_state state;
};

static const struct crypto_mac_ops ltc_poly1305_ops;

static struct ltc_poly1305_ctx *to_poly1305_ctx(struct crypto_mac_ctx *ctx)
{
	assert(ctx && ctx->ops == &ltc_poly1305_ops);

	return container_of(ctx, struct ltc_poly1305_ctx, ctx);
}

static TEE_Result ltc_poly1305_init(struct crypto_mac_ctx *ctx,
				    const uint8_t *key, size_t len)
{
	struct ltc_poly1305_ctx *c = to_poly1305_ctx(ctx);

	if (len != TEE_POLY1305_KEY_SIZE)
		return TEE_ERROR_BAD_PARAMETERS;

	if (poly1305_init(&c->state, key, len) != CRYPT_OK)
		return TEE_ERROR_BAD_STATE;

	return TEE_SUCCESS;
}

static TEE_Result ltc_poly1305_update(struct crypto_mac_ctx *ctx,
				      const uint8_t *data, size_t len)
{
	if (poly1305_process(&to_poly1305_ctx(ctx)->state, data,
			     len) != CRYPT_OK)
		return TEE_ERROR_BAD_STATE;

	return TEE_SUCCESS;
}

static TEE_Result ltc_poly1305_final(struct crypto_mac_ctx *ctx,
				     uint8_t *digest, size_t len)
{
	uint8_t tag[TEE_POLY1305_TAG_SIZE] = { };
	unsigned long tag_len = sizeof(tag);
	TEE_Result res = TEE_SUCCESS;

	if (poly1305_done(&to_poly1305_ctx(ctx)->state, tag,
			  &tag_len) != CRYPT_OK)
		res = TEE_ERROR_BAD_STATE;
	else
		memcpy(digest, tag, MIN(len, sizeof(tag)));

	memzero_explicit(tag, sizeof(tag));
	return res;
}

static void ltc_poly1305_free_ctx(struct crypto_mac_ctx *ctx)
{
	struct ltc_poly1305_ctx *c = to_poly1305_ctx(ctx);

	memzero_explicit(&c->state, sizeof(c->state));
	free(c);
}

static void ltc_poly1305_copy_state(struct crypto_mac_ctx *dst_ctx,
				    struct crypto_mac_ctx *src_ctx)
{
	to_poly1305_ctx(dst_ctx)->state = to_poly1305_ctx(src_ctx)->state;
}

static const struct crypto_mac_ops ltc_poly1305_ops = {
	.init = ltc_poly1305_init,
	.update = ltc_poly1305_update,
	.final = ltc_poly1305_final,
	.free_ctx = ltc_poly1305_free_ctx,
	.copy_state = ltc_poly1305_copy_state,
};

TEE_Result crypto_poly1305_alloc_ctx(struct crypto_mac_ctx **ctx_ret)
{
	struct ltc_poly1305_ctx *c = calloc(1, sizeof(*c));

	if (!c)
		return TEE_ERROR_OUT_OF_MEMORY;

	c->ctx.ops = &ltc_poly1305_ops;
	*ctx_ret = &c->ctx;

	return TEE_SUCCESS;
}
