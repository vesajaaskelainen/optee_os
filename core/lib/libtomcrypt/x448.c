// SPDX-License-Identifier: BSD-2-Clause
/*
 * X448 key agreement (TEE_ALG_X448, RFC 7748) with LibTomCrypt.
 */

#include <crypto/crypto.h>
#include <stdlib.h>
#include <string.h>
#include <string_ext.h>
#include <tee_api_types.h>
#include <utee_defines.h>

#include "acipher_helpers.h"

/* An X448 key is an octet string of 56 bytes, RFC 7748 section 5 */
#define X448_KEY_SIZE_BYTES UL(56)

TEE_Result crypto_acipher_alloc_x448_keypair(struct montgomery_keypair *key,
					     size_t key_size_bits)
{
	if (!key)
		return TEE_ERROR_BAD_PARAMETERS;

	memset(key, 0, sizeof(*key));

	if (key_size_bits / 8 != X448_KEY_SIZE_BYTES)
		return TEE_ERROR_BAD_PARAMETERS;

	key->priv = calloc(1, X448_KEY_SIZE_BYTES);
	key->pub = calloc(1, X448_KEY_SIZE_BYTES);
	if (!key->priv || !key->pub) {
		free(key->priv);
		free(key->pub);
		key->priv = NULL;
		key->pub = NULL;
		return TEE_ERROR_OUT_OF_MEMORY;
	}

	return TEE_SUCCESS;
}

TEE_Result crypto_acipher_gen_x448_key(struct montgomery_keypair *key,
				       size_t key_size)
{
	curve448_key ltc_tmp_key = { };
	TEE_Result res = TEE_SUCCESS;

	if (key_size / 8 != X448_KEY_SIZE_BYTES)
		return TEE_ERROR_BAD_PARAMETERS;

	if (x448_make_key(NULL, find_prng("prng_crypto"), &ltc_tmp_key) ==
	    CRYPT_OK) {
		memcpy(key->pub, ltc_tmp_key.pub, X448_KEY_SIZE_BYTES);
		memcpy(key->priv, ltc_tmp_key.priv, X448_KEY_SIZE_BYTES);
	} else {
		res = TEE_ERROR_BAD_PARAMETERS;
	}

	memzero_explicit(&ltc_tmp_key, sizeof(ltc_tmp_key));

	return res;
}

TEE_Result crypto_acipher_x448_shared_secret(struct montgomery_keypair
					     *private_key,
					     void *public_key, void *secret,
					     unsigned long *secret_len)
{
	curve448_key ltc_private_key = {
		.type = PK_PRIVATE,
		.pka = LTC_PKA_X448,
	};
	curve448_key ltc_public_key = {
		.type = PK_PUBLIC,
		.pka = LTC_PKA_X448,
	};
	int err = CRYPT_ERROR;

	if (!private_key || !public_key || !secret || !secret_len)
		return TEE_ERROR_BAD_PARAMETERS;

	memcpy(ltc_public_key.pub, public_key, X448_KEY_SIZE_BYTES);
	memcpy(ltc_private_key.priv, private_key->priv, X448_KEY_SIZE_BYTES);

	err = x448_shared_secret(&ltc_private_key, &ltc_public_key, secret,
				 secret_len);

	memzero_explicit(&ltc_private_key, sizeof(ltc_private_key));

	/*
	 * RFC 7748, sec 6.2: LibTomCrypt refuses an all zero shared secret,
	 * the output of an input point of low order.
	 */
	if (err == CRYPT_INVALID_PACKET)
		return TEE_ERROR_SECURITY;
	if (err != CRYPT_OK || *secret_len != X448_KEY_SIZE_BYTES)
		return TEE_ERROR_BAD_PARAMETERS;

	return TEE_SUCCESS;
}
