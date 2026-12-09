// SPDX-License-Identifier: BSD-2-Clause
/*
 * SLH-DSA (FIPS 205) on top of the vendored slhdsa-c library.
 *
 * Pure SLH-DSA with a context is slh_sign() / slh_verify(). For HashSLH-DSA
 * the caller gives the digest of the message, as for HashML-DSA, and this
 * file builds M' = 1 || |ctx| || ctx || OID(PH) || digest (FIPS 205
 * Algorithm 23) for slh_sign_internal() / slh_verify_internal().
 *
 * This file only depends on <crypto/crypto_pqc.h>, the slhdsa-c API and a
 * few libc/OP-TEE helpers.
 */

#include <crypto/crypto.h>
#include <crypto/crypto_pqc.h>
#include <malloc.h>
#include <slh_dsa.h>
#include <stdlib_ext.h>
#include <string.h>
#include <string_ext.h>
#include <tee_api_types.h>
#include <util.h>

static const slh_param_t *const slhdsa_params[] = {
	[SLHDSA_SHA2_128S] = &slh_dsa_sha2_128s,
	[SLHDSA_SHAKE_128S] = &slh_dsa_shake_128s,
	[SLHDSA_SHA2_128F] = &slh_dsa_sha2_128f,
	[SLHDSA_SHAKE_128F] = &slh_dsa_shake_128f,
	[SLHDSA_SHA2_192S] = &slh_dsa_sha2_192s,
	[SLHDSA_SHAKE_192S] = &slh_dsa_shake_192s,
	[SLHDSA_SHA2_192F] = &slh_dsa_sha2_192f,
	[SLHDSA_SHAKE_192F] = &slh_dsa_shake_192f,
	[SLHDSA_SHA2_256S] = &slh_dsa_sha2_256s,
	[SLHDSA_SHAKE_256S] = &slh_dsa_shake_256s,
	[SLHDSA_SHA2_256F] = &slh_dsa_sha2_256f,
	[SLHDSA_SHAKE_256F] = &slh_dsa_shake_256f,
};

static const slh_param_t *get_params(uint32_t param_set)
{
	if (param_set >= ARRAY_SIZE(slhdsa_params))
		return NULL;

	return slhdsa_params[param_set];
}

/* The DER object identifiers of the pre-hash functions, FIPS 205 10.2 */
#define PH_OID_SIZE	11
#define PH_OID(last) { 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, \
		       0x04, 0x02, (last) }

struct slhdsa_prehash {
	uint8_t oid[PH_OID_SIZE];
	size_t digest_size;
};

static const struct slhdsa_prehash slhdsa_prehashes[] = {
	[MLDSA_PREHASH_SHA224] = { PH_OID(0x04), 28 },
	[MLDSA_PREHASH_SHA256] = { PH_OID(0x01), 32 },
	[MLDSA_PREHASH_SHA384] = { PH_OID(0x02), 48 },
	[MLDSA_PREHASH_SHA512] = { PH_OID(0x03), 64 },
	[MLDSA_PREHASH_SHA512_224] = { PH_OID(0x05), 28 },
	[MLDSA_PREHASH_SHA512_256] = { PH_OID(0x06), 32 },
	[MLDSA_PREHASH_SHA3_224] = { PH_OID(0x07), 28 },
	[MLDSA_PREHASH_SHA3_256] = { PH_OID(0x08), 32 },
	[MLDSA_PREHASH_SHA3_384] = { PH_OID(0x09), 48 },
	[MLDSA_PREHASH_SHA3_512] = { PH_OID(0x0a), 64 },
	[MLDSA_PREHASH_SHAKE128] = { PH_OID(0x0b), 32 },
	[MLDSA_PREHASH_SHAKE256] = { PH_OID(0x0c), 64 },
};

/* The library hashes no NULL message, not even an empty one */
static const uint8_t empty_msg[1];

/* M' of HashSLH-DSA: 1, |ctx|, ctx, OID, digest */
#define SLHDSA_PH_MSG_MAX_SIZE	(2 + SLHDSA_CTX_MAX_SIZE + PH_OID_SIZE + 64)

static TEE_Result check_params(const struct slhdsa_sign_params *p,
			       size_t msg_len)
{
	if (!p || p->ctx_len > SLHDSA_CTX_MAX_SIZE || (p->ctx_len && !p->ctx))
		return TEE_ERROR_BAD_PARAMETERS;
	if (p->prehash == MLDSA_PREHASH_NONE)
		return TEE_SUCCESS;
	if ((unsigned int)p->prehash >= ARRAY_SIZE(slhdsa_prehashes) ||
	    msg_len != slhdsa_prehashes[p->prehash].digest_size)
		return TEE_ERROR_BAD_PARAMETERS;

	return TEE_SUCCESS;
}

static size_t ph_message(uint8_t *mp, const struct slhdsa_sign_params *p,
			 const uint8_t *digest, size_t digest_len)
{
	const struct slhdsa_prehash *ph = slhdsa_prehashes + p->prehash;
	size_t n = 0;

	mp[n++] = 1;
	mp[n++] = p->ctx_len;
	if (p->ctx_len)
		memcpy(mp + n, p->ctx, p->ctx_len);
	n += p->ctx_len;
	memcpy(mp + n, ph->oid, sizeof(ph->oid));
	n += sizeof(ph->oid);
	memcpy(mp + n, digest, digest_len);

	return n + digest_len;
}

size_t crypto_slhdsa_pk_size(uint32_t param_set)
{
	const slh_param_t *prm = get_params(param_set);

	return prm ? slh_pk_sz(prm) : 0;
}

size_t crypto_slhdsa_sk_size(uint32_t param_set)
{
	const slh_param_t *prm = get_params(param_set);

	return prm ? slh_sk_sz(prm) : 0;
}

size_t crypto_slhdsa_sig_size(uint32_t param_set)
{
	const slh_param_t *prm = get_params(param_set);

	return prm ? slh_sig_sz(prm) : 0;
}

size_t crypto_slhdsa_n(uint32_t param_set)
{
	return crypto_slhdsa_pk_size(param_set) / 2;
}

static TEE_Result alloc_buf(struct pqc_buf *b, size_t len)
{
	b->data = calloc(1, len);
	if (!b->data)
		return TEE_ERROR_OUT_OF_MEMORY;
	b->len = len;
	b->cap = len;

	return TEE_SUCCESS;
}

static void free_buf(struct pqc_buf *b)
{
	free_wipe(b->data);
	b->data = NULL;
	b->len = 0;
	b->cap = 0;
}

static TEE_Result resize_buf(struct pqc_buf *b, size_t len)
{
	if (!b->data || len > b->cap)
		return TEE_ERROR_BAD_PARAMETERS;
	memzero_explicit(b->data, b->cap);
	b->len = len;
	return TEE_SUCCESS;
}

TEE_Result crypto_slhdsa_keypair_set_param_set(struct slhdsa_keypair *key,
					       uint32_t param_set)
{
	TEE_Result res = TEE_ERROR_GENERIC;

	if (!get_params(param_set))
		return TEE_ERROR_NOT_SUPPORTED;
	res = resize_buf(&key->sk, crypto_slhdsa_sk_size(param_set));
	if (!res)
		res = resize_buf(&key->pk, crypto_slhdsa_pk_size(param_set));
	if (!res)
		key->param_set = param_set;
	return res;
}

TEE_Result
crypto_slhdsa_public_key_set_param_set(struct slhdsa_public_key *key,
				       uint32_t param_set)
{
	TEE_Result res = TEE_ERROR_GENERIC;

	if (!get_params(param_set))
		return TEE_ERROR_NOT_SUPPORTED;
	res = resize_buf(&key->pk, crypto_slhdsa_pk_size(param_set));
	if (!res)
		key->param_set = param_set;
	return res;
}

TEE_Result crypto_acipher_alloc_slhdsa_keypair(struct slhdsa_keypair *key,
					       uint32_t param_set)
{
	TEE_Result res = TEE_ERROR_GENERIC;

	if (!key || !get_params(param_set))
		return TEE_ERROR_NOT_SUPPORTED;

	memset(key, 0, sizeof(*key));
	key->param_set = param_set;

	res = alloc_buf(&key->sk, crypto_slhdsa_sk_size(param_set));
	if (!res)
		res = alloc_buf(&key->pk, crypto_slhdsa_pk_size(param_set));
	if (res)
		crypto_acipher_free_slhdsa_keypair(key);

	return res;
}

TEE_Result
crypto_acipher_alloc_slhdsa_public_key(struct slhdsa_public_key *key,
				       uint32_t param_set)
{
	if (!key || !get_params(param_set))
		return TEE_ERROR_NOT_SUPPORTED;

	memset(key, 0, sizeof(*key));
	key->param_set = param_set;

	return alloc_buf(&key->pk, crypto_slhdsa_pk_size(param_set));
}

void crypto_acipher_free_slhdsa_keypair(struct slhdsa_keypair *key)
{
	if (!key)
		return;
	free_buf(&key->sk);
	free_buf(&key->pk);
}

void crypto_acipher_free_slhdsa_public_key(struct slhdsa_public_key *key)
{
	if (!key)
		return;
	free_buf(&key->pk);
}

static int rbg(uint8_t *x, size_t xlen)
{
	return crypto_rng_read(x, xlen) ? -1 : 0;
}

TEE_Result crypto_acipher_gen_slhdsa_key(struct slhdsa_keypair *key)
{
	const slh_param_t *prm = NULL;
	size_t n = 0;

	if (!key)
		return TEE_ERROR_BAD_PARAMETERS;
	prm = get_params(key->param_set);
	if (!prm || key->sk.len != slh_sk_sz(prm) ||
	    key->pk.len != slh_pk_sz(prm))
		return TEE_ERROR_BAD_PARAMETERS;

	if (slh_keygen(key->sk.data, key->pk.data, rbg, prm))
		return TEE_ERROR_GENERIC;

	/* The public key is the second half of the private key */
	n = key->pk.len;
	if (consttime_memcmp(key->sk.data + n, key->pk.data, n))
		return TEE_ERROR_GENERIC;

	return TEE_SUCCESS;
}

TEE_Result crypto_acipher_slhdsa_check_keypair(struct slhdsa_keypair *key)
{
	uint8_t sk[2 * SLHDSA_MAX_PK_SIZE] = { };
	uint8_t pk[SLHDSA_MAX_PK_SIZE] = { };
	const slh_param_t *prm = NULL;
	TEE_Result res = TEE_ERROR_BAD_PARAMETERS;
	size_t n = 0;

	if (!key)
		return TEE_ERROR_BAD_PARAMETERS;
	prm = get_params(key->param_set);
	if (!prm || key->sk.len != slh_sk_sz(prm) ||
	    key->pk.len != slh_pk_sz(prm) || key->sk.len > sizeof(sk))
		return TEE_ERROR_BAD_PARAMETERS;

	/* SK.seed, SK.prf, PK.seed: recompute PK.root (Algorithm 18) */
	n = key->pk.len / 2;
	if (!slh_keygen_internal(sk, pk, key->sk.data, key->sk.data + n,
				 key->sk.data + 2 * n, prm) &&
	    !consttime_memcmp(sk, key->sk.data, key->sk.len) &&
	    !consttime_memcmp(pk, key->pk.data, key->pk.len))
		res = TEE_SUCCESS;

	memzero_explicit(sk, sizeof(sk));

	return res;
}

TEE_Result crypto_acipher_slhdsa_sign(struct slhdsa_keypair *key,
				      const struct slhdsa_sign_params *params,
				      const uint8_t *msg, size_t msg_len,
				      uint8_t *sig, size_t *sig_len)
{
	uint8_t mp[SLHDSA_PH_MSG_MAX_SIZE] = { };
	uint8_t addrnd[SLHDSA_MAX_PK_SIZE / 2] = { };
	const uint8_t *opt_rand = NULL;
	const slh_param_t *prm = NULL;
	TEE_Result res = TEE_ERROR_GENERIC;
	size_t size = 0;
	size_t len = 0;

	if (!key || !sig_len || (msg_len && !msg))
		return TEE_ERROR_BAD_PARAMETERS;
	prm = get_params(key->param_set);
	if (!prm || key->sk.len != slh_sk_sz(prm))
		return TEE_ERROR_BAD_PARAMETERS;
	res = check_params(params, msg_len);
	if (res)
		return res;
	if (!msg)
		msg = empty_msg;

	size = slh_sig_sz(prm);
	if (*sig_len < size) {
		*sig_len = size;
		return TEE_ERROR_SHORT_BUFFER;
	}
	if (!sig)
		return TEE_ERROR_BAD_PARAMETERS;

	/* Hedged: n random bytes; deterministic: PK.seed (NULL) */
	if (!params->deterministic) {
		res = crypto_rng_read(addrnd, key->pk.len / 2);
		if (res)
			return res;
		opt_rand = addrnd;
	}

	if (params->prehash == MLDSA_PREHASH_NONE) {
		len = slh_sign(sig, msg, msg_len, params->ctx, params->ctx_len,
			       key->sk.data, opt_rand, prm);
	} else {
		len = ph_message(mp, params, msg, msg_len);
		len = slh_sign_internal(sig, mp, len, key->sk.data, opt_rand,
					prm);
	}

	memzero_explicit(addrnd, sizeof(addrnd));
	if (len != size)
		return TEE_ERROR_GENERIC;
	*sig_len = size;

	return TEE_SUCCESS;
}

TEE_Result crypto_acipher_slhdsa_verify(struct slhdsa_public_key *key,
					const struct slhdsa_sign_params *params,
					const uint8_t *msg, size_t msg_len,
					const uint8_t *sig, size_t sig_len)
{
	uint8_t mp[SLHDSA_PH_MSG_MAX_SIZE] = { };
	const slh_param_t *prm = NULL;
	TEE_Result res = TEE_ERROR_GENERIC;
	size_t len = 0;
	int ok = 0;

	if (!key || (msg_len && !msg) || (sig_len && !sig))
		return TEE_ERROR_BAD_PARAMETERS;
	prm = get_params(key->param_set);
	if (!prm || key->pk.len != slh_pk_sz(prm))
		return TEE_ERROR_BAD_PARAMETERS;
	res = check_params(params, msg_len);
	if (res)
		return res;
	if (!msg)
		msg = empty_msg;

	if (sig_len != slh_sig_sz(prm))
		return TEE_ERROR_SIGNATURE_INVALID;

	if (params->prehash == MLDSA_PREHASH_NONE) {
		ok = slh_verify(msg, msg_len, sig, sig_len, params->ctx,
				params->ctx_len, key->pk.data, prm);
	} else {
		len = ph_message(mp, params, msg, msg_len);
		ok = slh_verify_internal(mp, len, sig, sig_len, key->pk.data,
					 prm);
	}

	return ok == 1 ? TEE_SUCCESS : TEE_ERROR_SIGNATURE_INVALID;
}
