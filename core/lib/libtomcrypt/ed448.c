// SPDX-License-Identifier: BSD-2-Clause
/*
 * Ed448 signatures (TEE_ALG_ED448, RFC 8032) with LibTomCrypt.
 *
 * GP TEE Internal Core API v1.4 table 6-8: Ed448 always has a context,
 * empty unless TEE_ATTR_EDDSA_CTX gives one, and with TEE_ATTR_EDDSA_PREHASH
 * the digest parameter is the pre-hashed message of Ed448ph, the 64 bytes
 * of SHAKE256 (RFC 8032 section 5.2). Both are the same signing operation
 * with a DOM4 prefix of a different flag, so they share one path.
 */

#include <crypto/crypto.h>
#include <stdlib.h>
#include <stdlib_ext.h>
#include <string.h>
#include <string_ext.h>
#include <tee_api_types.h>
#include <utee_defines.h>

#include "acipher_helpers.h"

/* Size of the Ed448ph pre-hashed message, RFC 8032 section 5.2 */
#define ED448PH_HASH_SIZE	64
/* "SigEd448", the flag and the length octets, and a context of 255 bytes */
#define ED448_DOM4_MAX_SIZE	(8 + 2 + 255)

/* LibTomCrypt hashes no NULL message, not even an empty one */
static const uint8_t empty_msg[1];

TEE_Result crypto_acipher_alloc_ed448_keypair(struct ed448_keypair *key,
					      size_t key_size_bits)
{
	if (!key || key_size_bits != 448)
		return TEE_ERROR_BAD_PARAMETERS;

	memset(key, 0, sizeof(*key));

	key->priv = calloc(1, ED448_KEY_SIZE_BYTES);
	key->pub = calloc(1, ED448_KEY_SIZE_BYTES);
	if (!key->priv || !key->pub) {
		free(key->priv);
		free(key->pub);
		key->priv = NULL;
		key->pub = NULL;
		return TEE_ERROR_OUT_OF_MEMORY;
	}

	return TEE_SUCCESS;
}

TEE_Result crypto_acipher_alloc_ed448_public_key(struct ed448_public_key *key,
						 size_t key_size_bits)
{
	if (!key || key_size_bits != 448)
		return TEE_ERROR_BAD_PARAMETERS;

	memset(key, 0, sizeof(*key));

	key->pub = calloc(1, ED448_KEY_SIZE_BYTES);
	if (!key->pub)
		return TEE_ERROR_OUT_OF_MEMORY;

	return TEE_SUCCESS;
}

TEE_Result crypto_acipher_gen_ed448_key(struct ed448_keypair *key,
					size_t key_size_bits)
{
	curve448_key ltc_tmp_key = { };
	TEE_Result res = TEE_SUCCESS;

	if (!key || key_size_bits != 448)
		return TEE_ERROR_BAD_PARAMETERS;

	if (ed448_make_key(NULL, find_prng("prng_crypto"), &ltc_tmp_key) ==
	    CRYPT_OK) {
		memcpy(key->pub, ltc_tmp_key.pub, ED448_KEY_SIZE_BYTES);
		memcpy(key->priv, ltc_tmp_key.priv, ED448_KEY_SIZE_BYTES);
	} else {
		res = TEE_ERROR_BAD_PARAMETERS;
	}

	memzero_explicit(&ltc_tmp_key, sizeof(ltc_tmp_key));

	return res;
}

static TEE_Result dom4(bool ph_flag, const uint8_t *ctx, size_t ctx_len,
		       uint8_t *dom, unsigned long *dom_len)
{
	if (ctx_len > 255 || (ctx_len && !ctx))
		return TEE_ERROR_BAD_PARAMETERS;
	if (ec448_crypto_ctx(dom, dom_len, ph_flag, ctx, ctx_len) != CRYPT_OK)
		return TEE_ERROR_BAD_PARAMETERS;

	return TEE_SUCCESS;
}

TEE_Result crypto_acipher_ed448_sign(const struct ed448_keypair *key,
				     bool ph_flag, const uint8_t *ctx,
				     size_t ctx_len, const uint8_t *msg,
				     size_t msg_len, uint8_t *sig,
				     size_t *sig_len)
{
	uint8_t dom[ED448_DOM4_MAX_SIZE] = { };
	unsigned long dom_len = sizeof(dom);
	unsigned long long sm_len = 0;
	size_t sz = 0;
	TEE_Result res = TEE_ERROR_GENERIC;
	uint8_t *sm = NULL;

	if (!key || !sig_len || (msg_len && !msg))
		return TEE_ERROR_BAD_PARAMETERS;
	if (ph_flag && msg_len != ED448PH_HASH_SIZE)
		return TEE_ERROR_BAD_PARAMETERS;
	if (!msg)
		msg = empty_msg;

	if (*sig_len < ED448_SIGNATURE_SIZE) {
		*sig_len = ED448_SIGNATURE_SIZE;
		return TEE_ERROR_SHORT_BUFFER;
	}

	res = dom4(ph_flag, ctx, ctx_len, dom, &dom_len);
	if (res)
		return res;

	/*
	 * The signature goes to the start of sm, a copy of the message after
	 * it: sign the copy, as tweetnacl does for Ed25519.
	 */
	/* In size_t: sm_len is wider on a 32-bit core */
	if (ADD_OVERFLOW(msg_len, ED448_SIGNATURE_SIZE, &sz))
		return TEE_ERROR_OVERFLOW;
	sm_len = sz;
	sm = malloc(sz);
	if (!sm)
		return TEE_ERROR_OUT_OF_MEMORY;
	memcpy(sm + ED448_SIGNATURE_SIZE, msg, msg_len);

	if (ec448_sign_internal(sm, &sm_len, sm + ED448_SIGNATURE_SIZE,
				msg_len, key->priv, key->pub, dom,
				dom_len) == CRYPT_OK) {
		memcpy(sig, sm, ED448_SIGNATURE_SIZE);
		*sig_len = ED448_SIGNATURE_SIZE;
		res = TEE_SUCCESS;
	} else {
		res = TEE_ERROR_BAD_PARAMETERS;
	}

	free_wipe(sm);

	return res;
}

TEE_Result crypto_acipher_ed448_verify(const struct ed448_public_key *key,
				       bool ph_flag, const uint8_t *ctx,
				       size_t ctx_len, const uint8_t *msg,
				       size_t msg_len, const uint8_t *sig,
				       size_t sig_len)
{
	uint8_t dom[ED448_DOM4_MAX_SIZE] = { };
	unsigned long dom_len = sizeof(dom);
	unsigned long long sm_len = 0;
	size_t sz = 0;
	unsigned long long m_len = 0;
	TEE_Result res = TEE_ERROR_GENERIC;
	uint8_t *sm = NULL;
	int stat = 0;

	if (!key || (msg_len && !msg) || (sig_len && !sig))
		return TEE_ERROR_BAD_PARAMETERS;
	if (ph_flag && msg_len != ED448PH_HASH_SIZE)
		return TEE_ERROR_BAD_PARAMETERS;
	if (!msg)
		msg = empty_msg;

	res = dom4(ph_flag, ctx, ctx_len, dom, &dom_len);
	if (res)
		return res;

	if (sig_len != ED448_SIGNATURE_SIZE)
		return TEE_ERROR_SIGNATURE_INVALID;

	/* The verification takes the signature followed by the message */
	/* In size_t: sm_len is wider on a 32-bit core */
	if (ADD_OVERFLOW(msg_len, ED448_SIGNATURE_SIZE, &sz))
		return TEE_ERROR_OVERFLOW;
	sm_len = sz;
	sm = malloc(sz);
	if (!sm)
		return TEE_ERROR_OUT_OF_MEMORY;
	memcpy(sm, sig, ED448_SIGNATURE_SIZE);
	if (msg_len)
		memcpy(sm + ED448_SIGNATURE_SIZE, msg, msg_len);

	/* The message is recovered into the same buffer */
	m_len = sm_len;
	if (ec448_verify_internal(&stat, sm, &m_len, sm, sm_len, dom, dom_len,
				  key->pub) == CRYPT_OK && stat == 1)
		res = TEE_SUCCESS;
	else
		res = TEE_ERROR_SIGNATURE_INVALID;

	free(sm);

	return res;
}
