// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2022, Technology Innovation Institute (TII)
 * Copyright (c) 2022, EPAM Systems
 */

#include <crypto/crypto.h>
#include <stdlib.h>
#include <string.h>
#include <string_ext.h>
#include <tee_api_types.h>
#include <trace.h>
#include <utee_defines.h>

#include "acipher_helpers.h"

#define ED25519_KEY_SIZE UL(256)
/* The pre-hashed message of Ed25519ph, SHA-512, RFC 8032 section 5.1 */
#define ED25519PH_HASH_SIZE UL(64)
#define ED25519_SIG_SIZE UL(64)
/* "SigEd25519 no Ed25519 collisions", the flag and the context length */
#define ED25519_DOM2_MAX_SIZE (32 + 2 + 255)

/*
 * Ed25519ph of GP TEE Internal Core API v1.3.1 table 6-8: the digest is
 * the pre-hashed message, which is signed with the DOM2 prefix of flag 1.
 * LibTomCrypt's ed25519ph_sign() and ed25519ph_verify() take the message
 * instead and hash it, so use its signing primitives directly.
 */
static TEE_Result ed25519ph_dom2(const uint8_t *ctx, size_t ctxlen,
				 uint8_t *dom, unsigned long *dom_len)
{
	if (ctxlen > 255 || (ctxlen && !ctx))
		return TEE_ERROR_BAD_PARAMETERS;
	if (ec25519_crypto_ctx(dom, dom_len, 1, ctx, ctxlen) != CRYPT_OK)
		return TEE_ERROR_BAD_PARAMETERS;
	return TEE_SUCCESS;
}

static TEE_Result sign_prehashed(const struct ed25519_keypair *key,
				 const uint8_t *digest, size_t digest_len,
				 uint8_t *sig, const uint8_t *ctx,
				 size_t ctxlen)
{
	uint8_t sm[ED25519_SIG_SIZE + ED25519PH_HASH_SIZE] = { };
	unsigned long long sm_len = sizeof(sm);
	uint8_t dom[ED25519_DOM2_MAX_SIZE] = { };
	unsigned long dom_len = sizeof(dom);
	TEE_Result res = TEE_ERROR_GENERIC;

	if (digest_len != ED25519PH_HASH_SIZE || !digest)
		return TEE_ERROR_BAD_PARAMETERS;

	res = ed25519ph_dom2(ctx, ctxlen, dom, &dom_len);
	if (res)
		return res;

	if (tweetnacl_crypto_sign(sm, &sm_len, digest, digest_len, key->priv,
				  key->pub, dom, dom_len) != CRYPT_OK)
		return TEE_ERROR_BAD_PARAMETERS;

	memcpy(sig, sm, ED25519_SIG_SIZE);
	return TEE_SUCCESS;
}

static TEE_Result verify_prehashed(const struct ed25519_public_key *key,
				   const uint8_t *digest, size_t digest_len,
				   const uint8_t *sig, size_t sig_len,
				   const uint8_t *ctx, size_t ctxlen)
{
	uint8_t sm[ED25519_SIG_SIZE + ED25519PH_HASH_SIZE] = { };
	unsigned long long m_len = sizeof(sm);
	uint8_t dom[ED25519_DOM2_MAX_SIZE] = { };
	unsigned long dom_len = sizeof(dom);
	TEE_Result res = TEE_ERROR_GENERIC;
	int stat = 0;

	if (digest_len != ED25519PH_HASH_SIZE || !digest)
		return TEE_ERROR_BAD_PARAMETERS;

	res = ed25519ph_dom2(ctx, ctxlen, dom, &dom_len);
	if (res)
		return res;

	if (sig_len != ED25519_SIG_SIZE || !sig)
		return TEE_ERROR_SIGNATURE_INVALID;

	memcpy(sm, sig, ED25519_SIG_SIZE);
	memcpy(sm + ED25519_SIG_SIZE, digest, ED25519PH_HASH_SIZE);

	if (tweetnacl_crypto_sign_open(&stat, sm, &m_len, sm, sizeof(sm), dom,
				       dom_len, key->pub) != CRYPT_OK ||
	    stat != 1)
		return TEE_ERROR_SIGNATURE_INVALID;

	return TEE_SUCCESS;
}

TEE_Result crypto_acipher_alloc_ed25519_keypair(struct ed25519_keypair *key,
						size_t key_size)
{
	if (!key || key_size != ED25519_KEY_SIZE)
		return TEE_ERROR_BAD_PARAMETERS;

	memset(key, 0, sizeof(*key));

	key->priv = calloc(1, key_size >> 3);
	key->pub = calloc(1, key_size >> 3);

	if (!key->priv || !key->pub) {
		free(key->priv);
		free(key->pub);
		return TEE_ERROR_OUT_OF_MEMORY;
	}

	return TEE_SUCCESS;
}

TEE_Result
crypto_acipher_alloc_ed25519_public_key(struct ed25519_public_key *key,
					size_t key_size)
{
	if (!key || key_size != ED25519_KEY_SIZE)
		return TEE_ERROR_BAD_PARAMETERS;

	memset(key, 0, sizeof(*key));

	key->pub = calloc(1, key_size >> 3);

	if (!key->pub)
		return TEE_ERROR_OUT_OF_MEMORY;

	return TEE_SUCCESS;
}

TEE_Result crypto_acipher_gen_ed25519_key(struct ed25519_keypair *key,
					  size_t key_size)
{
	curve25519_key ltc_tmp_key = { };

	if (key_size != ED25519_KEY_SIZE)
		return TEE_ERROR_BAD_PARAMETERS;

	if (ed25519_make_key(NULL, find_prng("prng_crypto"),
			     &ltc_tmp_key) != CRYPT_OK)
		return TEE_ERROR_BAD_PARAMETERS;

	assert(key_size >= sizeof(ltc_tmp_key.pub) &&
	       key_size >= sizeof(ltc_tmp_key.priv));

	memcpy(key->pub, ltc_tmp_key.pub, sizeof(ltc_tmp_key.pub));
	memcpy(key->priv, ltc_tmp_key.priv, sizeof(ltc_tmp_key.priv));
	memzero_explicit(&ltc_tmp_key, sizeof(ltc_tmp_key));

	return TEE_SUCCESS;
}

TEE_Result crypto_acipher_ed25519_sign(struct ed25519_keypair *key,
				       const uint8_t *msg, size_t msg_len,
				       uint8_t *sig, size_t *sig_len)
{
	int err;
	unsigned long siglen = 0;
	curve25519_key private_key = {
		.type = PK_PRIVATE,
		.pka = LTC_PKA_ED25519,
	};

	if (!key || !sig_len)
		return TEE_ERROR_BAD_PARAMETERS;

	if (*sig_len < UL(64)) {
		*sig_len = UL(64);
		return TEE_ERROR_SHORT_BUFFER;
	}

	siglen = *sig_len;

	memcpy(private_key.priv, key->priv, sizeof(private_key.priv));
	memcpy(private_key.pub, key->pub, sizeof(private_key.pub));

	err = ed25519_sign(msg, msg_len, sig, &siglen, &private_key);

	memzero_explicit(&private_key, sizeof(private_key));

	if (err != CRYPT_OK)
		return TEE_ERROR_BAD_PARAMETERS;
	*sig_len = siglen;
	return TEE_SUCCESS;
}

TEE_Result crypto_acipher_ed25519ctx_sign(struct ed25519_keypair *key,
					  const uint8_t *msg, size_t msg_len,
					  uint8_t *sig, size_t *sig_len,
					  bool ph_flag,
					  const uint8_t *ctx, size_t ctxlen)
{
	TEE_Result res = TEE_ERROR_GENERIC;
	int err = CRYPT_ERROR;
	unsigned long siglen = 0;
	curve25519_key private_key = {
		.type = PK_PRIVATE,
		.pka = LTC_PKA_ED25519,
	};

	if (!key || !sig_len)
		return TEE_ERROR_BAD_PARAMETERS;

	if (*sig_len < UL(64)) {
		*sig_len = UL(64);
		return TEE_ERROR_SHORT_BUFFER;
	}

	if (ph_flag) {
		res = sign_prehashed(key, msg, msg_len, sig, ctx, ctxlen);
		if (!res)
			*sig_len = ED25519_SIG_SIZE;
		return res;
	}

	siglen = *sig_len;

	memcpy(private_key.priv, key->priv, sizeof(private_key.priv));
	memcpy(private_key.pub, key->pub, sizeof(private_key.pub));

	err = ed25519ctx_sign(msg, msg_len, sig, &siglen, ctx, ctxlen,
			      &private_key);

	memzero_explicit(&private_key, sizeof(private_key));

	if (err != CRYPT_OK)
		return TEE_ERROR_BAD_PARAMETERS;
	*sig_len = siglen;
	return TEE_SUCCESS;
}

TEE_Result crypto_acipher_ed25519_verify(struct ed25519_public_key *key,
					 const uint8_t *msg, size_t msg_len,
					 const uint8_t *sig, size_t sig_len)
{
	int stat = 0;
	curve25519_key public_key = {
		.type = PK_PUBLIC,
		.pka = LTC_PKA_ED25519,
	};

	if (!key)
		return TEE_ERROR_BAD_PARAMETERS;

	memcpy(public_key.pub, key->pub, sizeof(public_key.pub));

	if (ed25519_verify(msg, msg_len, sig, sig_len, &stat,
			   &public_key) != CRYPT_OK)
		return TEE_ERROR_BAD_PARAMETERS;

	if (stat != 1)
		return TEE_ERROR_SIGNATURE_INVALID;

	return TEE_SUCCESS;
}

TEE_Result crypto_acipher_ed25519ctx_verify(struct ed25519_public_key *key,
					    const uint8_t *msg, size_t msg_len,
					    const uint8_t *sig, size_t sig_len,
					    bool ph_flag,
					    const uint8_t *ctx, size_t ctxlen)
{
	int stat = 0;
	curve25519_key public_key = {
		.type = PK_PUBLIC,
		.pka = LTC_PKA_ED25519,
	};

	if (!key)
		return TEE_ERROR_BAD_PARAMETERS;

	memcpy(public_key.pub, key->pub, sizeof(public_key.pub));

	if (ph_flag)
		return verify_prehashed(key, msg, msg_len, sig, sig_len, ctx,
					ctxlen);

	if (ed25519ctx_verify(msg, msg_len, sig, sig_len, ctx, ctxlen,
			      &stat, &public_key) != CRYPT_OK)
		return TEE_ERROR_BAD_PARAMETERS;

	if (stat != 1)
		return TEE_ERROR_SIGNATURE_INVALID;

	return TEE_SUCCESS;
}
