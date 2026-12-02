// SPDX-License-Identifier: BSD-2-Clause
/*
 * ChaCha20-Poly1305 AEAD (TEE_ALG_CHACHA20_POLY1305) of RFC 8439 with
 * LibTomCrypt: a 256-bit key, a 96-bit nonce and a 128-bit tag.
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

struct ltc_chacha20_poly1305_ctx {
	struct crypto_authenc_ctx aectx;
	chacha20poly1305_state state;
};

static const struct crypto_authenc_ops ltc_chacha20_poly1305_ops;

static struct ltc_chacha20_poly1305_ctx *
to_chacha20_poly1305_ctx(struct crypto_authenc_ctx *aectx)
{
	assert(aectx && aectx->ops == &ltc_chacha20_poly1305_ops);

	return container_of(aectx, struct ltc_chacha20_poly1305_ctx, aectx);
}

static TEE_Result
ltc_chacha20_poly1305_init(struct crypto_authenc_ctx *aectx,
			   TEE_OperationMode mode __unused,
			   const uint8_t *key, size_t key_len,
			   const uint8_t *nonce, size_t nonce_len,
			   size_t tag_len, size_t aad_len __unused,
			   size_t payload_len __unused)
{
	struct ltc_chacha20_poly1305_ctx *c = to_chacha20_poly1305_ctx(aectx);

	/* RFC 8439 only: a 128-bit ChaCha20 key is for TEE_ALG_CHACHA20 */
	if (key_len != TEE_CHACHA20_POLY1305_KEY_SIZE ||
	    tag_len != TEE_POLY1305_TAG_SIZE)
		return TEE_ERROR_NOT_SUPPORTED;
	if (!nonce || nonce_len != TEE_CHACHA20_POLY1305_NONCE_SIZE)
		return TEE_ERROR_BAD_PARAMETERS;

	if (chacha20poly1305_init(&c->state, key, key_len) != CRYPT_OK ||
	    chacha20poly1305_setiv(&c->state, nonce, nonce_len) != CRYPT_OK)
		return TEE_ERROR_BAD_STATE;

	return TEE_SUCCESS;
}

static TEE_Result
ltc_chacha20_poly1305_update_aad(struct crypto_authenc_ctx *aectx,
				 const uint8_t *data, size_t len)
{
	struct ltc_chacha20_poly1305_ctx *c = to_chacha20_poly1305_ctx(aectx);

	/* Refused once the payload has started */
	if (chacha20poly1305_add_aad(&c->state, data, len) != CRYPT_OK)
		return TEE_ERROR_BAD_STATE;

	return TEE_SUCCESS;
}

/*
 * Also called with no data from the final functions: the first call pads
 * the AAD, which the tag needs even for an empty payload.
 */
static int chacha20_poly1305_crypt(struct ltc_chacha20_poly1305_ctx *c,
				   TEE_OperationMode mode, const uint8_t *in,
				   size_t len, uint8_t *out)
{
	if (mode == TEE_MODE_ENCRYPT)
		return chacha20poly1305_encrypt(&c->state, in, len, out);
	return chacha20poly1305_decrypt(&c->state, in, len, out);
}

/* The payload goes through a buffer of the core, a chunk at a time */
static TEE_Result
ltc_chacha20_poly1305_update_payload(struct crypto_authenc_ctx *aectx,
				     TEE_OperationMode mode,
				     const uint8_t *src_data, size_t len,
				     uint8_t *dst_data)
{
	struct ltc_chacha20_poly1305_ctx *c = to_chacha20_poly1305_ctx(aectx);
	uint8_t buf[256] = { };
	int ltc_res = CRYPT_OK;
	size_t n = 0;

	/* With no data, the first call still pads the AAD */
	if (!len)
		ltc_res = chacha20_poly1305_crypt(c, mode, src_data, 0,
						  dst_data);

	while (len && ltc_res == CRYPT_OK) {
		n = MIN(len, sizeof(buf));
		memcpy(buf, src_data, n);
		ltc_res = chacha20_poly1305_crypt(c, mode, buf, n, buf);
		if (ltc_res == CRYPT_OK)
			memcpy(dst_data, buf, n);
		src_data += n;
		dst_data += n;
		len -= n;
	}
	memzero_explicit(buf, sizeof(buf));
	if (ltc_res != CRYPT_OK)
		return TEE_ERROR_BAD_STATE;

	return TEE_SUCCESS;
}

static TEE_Result
ltc_chacha20_poly1305_enc_final(struct crypto_authenc_ctx *aectx,
				const uint8_t *src_data, size_t len,
				uint8_t *dst_data, uint8_t *dst_tag,
				size_t *dst_tag_len)
{
	struct ltc_chacha20_poly1305_ctx *c = to_chacha20_poly1305_ctx(aectx);
	unsigned long tag_len = TEE_POLY1305_TAG_SIZE;
	TEE_Result res = TEE_SUCCESS;

	/* Before changing the state, so that the caller can retry */
	if (*dst_tag_len < TEE_POLY1305_TAG_SIZE) {
		*dst_tag_len = TEE_POLY1305_TAG_SIZE;
		return TEE_ERROR_SHORT_BUFFER;
	}

	res = ltc_chacha20_poly1305_update_payload(aectx, TEE_MODE_ENCRYPT,
						   src_data, len, dst_data);
	if (res)
		return res;

	if (chacha20poly1305_done(&c->state, dst_tag, &tag_len) != CRYPT_OK)
		return TEE_ERROR_BAD_STATE;
	*dst_tag_len = tag_len;

	return TEE_SUCCESS;
}

static TEE_Result
ltc_chacha20_poly1305_dec_final(struct crypto_authenc_ctx *aectx,
				const uint8_t *src_data, size_t len,
				uint8_t *dst_data, const uint8_t *tag,
				size_t tag_len)
{
	struct ltc_chacha20_poly1305_ctx *c = to_chacha20_poly1305_ctx(aectx);
	uint8_t computed[TEE_POLY1305_TAG_SIZE] = { };
	unsigned long computed_len = sizeof(computed);
	TEE_Result res = TEE_SUCCESS;

	if (tag_len != TEE_POLY1305_TAG_SIZE)
		return TEE_ERROR_MAC_INVALID;

	res = ltc_chacha20_poly1305_update_payload(aectx, TEE_MODE_DECRYPT,
						   src_data, len, dst_data);
	if (res)
		return res;

	if (chacha20poly1305_done(&c->state, computed,
				  &computed_len) != CRYPT_OK)
		res = TEE_ERROR_BAD_STATE;
	else if (consttime_memcmp(computed, tag, tag_len))
		res = TEE_ERROR_MAC_INVALID;

	memzero_explicit(computed, sizeof(computed));
	return res;
}

static void ltc_chacha20_poly1305_final(struct crypto_authenc_ctx *aectx)
{
	struct ltc_chacha20_poly1305_ctx *c = to_chacha20_poly1305_ctx(aectx);

	memzero_explicit(&c->state, sizeof(c->state));
}

static void ltc_chacha20_poly1305_free_ctx(struct crypto_authenc_ctx *aectx)
{
	struct ltc_chacha20_poly1305_ctx *c = to_chacha20_poly1305_ctx(aectx);

	memzero_explicit(&c->state, sizeof(c->state));
	free(c);
}

static void
ltc_chacha20_poly1305_copy_state(struct crypto_authenc_ctx *dst_aectx,
				 struct crypto_authenc_ctx *src_aectx)
{
	to_chacha20_poly1305_ctx(dst_aectx)->state =
		to_chacha20_poly1305_ctx(src_aectx)->state;
}

static const struct crypto_authenc_ops ltc_chacha20_poly1305_ops = {
	.init = ltc_chacha20_poly1305_init,
	.update_aad = ltc_chacha20_poly1305_update_aad,
	.update_payload = ltc_chacha20_poly1305_update_payload,
	.enc_final = ltc_chacha20_poly1305_enc_final,
	.dec_final = ltc_chacha20_poly1305_dec_final,
	.final = ltc_chacha20_poly1305_final,
	.free_ctx = ltc_chacha20_poly1305_free_ctx,
	.copy_state = ltc_chacha20_poly1305_copy_state,
};

TEE_Result crypto_chacha20_poly1305_alloc_ctx(struct crypto_authenc_ctx **ctx)
{
	struct ltc_chacha20_poly1305_ctx *c = calloc(1, sizeof(*c));

	if (!c)
		return TEE_ERROR_OUT_OF_MEMORY;

	c->aectx.ops = &ltc_chacha20_poly1305_ops;
	*ctx = &c->aectx;

	return TEE_SUCCESS;
}
