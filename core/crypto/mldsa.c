// SPDX-License-Identifier: BSD-2-Clause
/*
 * ML-DSA (FIPS 204) on top of the vendored mldsa-native library.
 *
 * This file only depends on <crypto/crypto_pqc.h>, the mldsa-native API and
 * a few libc/OP-TEE helpers so that it can be built and verified against
 * test vectors outside of OP-TEE as well.
 */

#include <crypto/crypto.h>
#include <crypto/crypto_pqc.h>
#include <malloc.h>
#include <mldsa_optee.h>
#include <string.h>
#include <string_ext.h>
#include <tee_api_types.h>

/* enum mldsa_prehash is numbered as mldsa-native's MLD_PREHASH_* */
#define CHECK_PREHASH(ours, theirs) \
	_Static_assert((int)(ours) == (theirs), #ours " != " #theirs)
CHECK_PREHASH(MLDSA_PREHASH_NONE, MLD_PREHASH_NONE);
CHECK_PREHASH(MLDSA_PREHASH_SHA224, MLD_PREHASH_SHA2_224);
CHECK_PREHASH(MLDSA_PREHASH_SHA256, MLD_PREHASH_SHA2_256);
CHECK_PREHASH(MLDSA_PREHASH_SHA384, MLD_PREHASH_SHA2_384);
CHECK_PREHASH(MLDSA_PREHASH_SHA512, MLD_PREHASH_SHA2_512);
CHECK_PREHASH(MLDSA_PREHASH_SHA512_224, MLD_PREHASH_SHA2_512_224);
CHECK_PREHASH(MLDSA_PREHASH_SHA512_256, MLD_PREHASH_SHA2_512_256);
CHECK_PREHASH(MLDSA_PREHASH_SHA3_224, MLD_PREHASH_SHA3_224);
CHECK_PREHASH(MLDSA_PREHASH_SHA3_256, MLD_PREHASH_SHA3_256);
CHECK_PREHASH(MLDSA_PREHASH_SHA3_384, MLD_PREHASH_SHA3_384);
CHECK_PREHASH(MLDSA_PREHASH_SHA3_512, MLD_PREHASH_SHA3_512);
CHECK_PREHASH(MLDSA_PREHASH_SHAKE128, MLD_PREHASH_SHAKE_128);
CHECK_PREHASH(MLDSA_PREHASH_SHAKE256, MLD_PREHASH_SHAKE_256);
_Static_assert(MLDSA_SEED_SIZE == MLDSA_SEEDBYTES, "seed size");
_Static_assert(MLDSA_MU_SIZE == MLDSA_CRHBYTES, "mu size");

struct mldsa_ops {
	uint32_t param_set;
	size_t pk_size;
	size_t sk_size;
	size_t sig_size;
	int (*keypair_internal)(uint8_t *pk, uint8_t *sk, const uint8_t *seed);
	int (*pk_from_sk)(uint8_t *pk, const uint8_t *sk);
	int (*sign)(uint8_t *sig, const uint8_t *m, size_t mlen,
		    const uint8_t *pre, size_t prelen, const uint8_t *rnd,
		    const uint8_t *sk, int externalmu);
	int (*verify)(const uint8_t *sig, const uint8_t *m, size_t mlen,
		      const uint8_t *pre, size_t prelen, const uint8_t *pk,
		      int externalmu);
	int (*sign_ph)(uint8_t *sig, const uint8_t *ph, size_t phlen,
		       const uint8_t *ctx, size_t ctxlen, const uint8_t *rnd,
		       const uint8_t *sk, int hashalg);
	int (*verify_ph)(const uint8_t *sig, const uint8_t *ph, size_t phlen,
			 const uint8_t *ctx, size_t ctxlen, const uint8_t *pk,
			 int hashalg);
	size_t (*prefix)(uint8_t *prefix, const uint8_t *ph, size_t phlen,
			 const uint8_t *ctx, size_t ctxlen, int hashalg);
};

#define MLDSA_OPS(lvl) {						\
	.param_set = lvl,						\
	.pk_size = MLDSA##lvl##_PUBLICKEYBYTES,				\
	.sk_size = MLDSA##lvl##_SECRETKEYBYTES,				\
	.sig_size = MLDSA##lvl##_BYTES,					\
	.keypair_internal = mldsa##lvl##_keypair_internal,		\
	.pk_from_sk = mldsa##lvl##_pk_from_sk,				\
	.sign = mldsa##lvl##_signature_internal,			\
	.verify = mldsa##lvl##_verify_internal,				\
	.sign_ph = mldsa##lvl##_signature_pre_hash_internal,		\
	.verify_ph = mldsa##lvl##_verify_pre_hash_internal,		\
	.prefix = mldsa##lvl##_prepare_domain_separation_prefix,	\
}

static const struct mldsa_ops mldsa_ops[] = {
	MLDSA_OPS(44), MLDSA_OPS(65), MLDSA_OPS(87),
};

static const struct mldsa_ops *get_ops(uint32_t param_set)
{
	size_t n = 0;

	for (n = 0; n < sizeof(mldsa_ops) / sizeof(mldsa_ops[0]); n++)
		if (mldsa_ops[n].param_set == param_set)
			return mldsa_ops + n;
	return NULL;
}

static TEE_Result res_from_mld(int rc)
{
	switch (rc) {
	case 0:
		return TEE_SUCCESS;
	case MLD_ERR_OUT_OF_MEMORY:
		return TEE_ERROR_OUT_OF_MEMORY;
	case MLD_ERR_INVALID_SIGNATURE:
		return TEE_ERROR_SIGNATURE_INVALID;
	case MLD_ERR_INVALID_KEY:
	case MLD_ERR_INVALID_ARG:
		return TEE_ERROR_BAD_PARAMETERS;
	default:
		/* RNG failure, PCT failure, signing attempts exhausted, ... */
		return TEE_ERROR_GENERIC;
	}
}

size_t crypto_mldsa_pk_size(uint32_t param_set)
{
	const struct mldsa_ops *ops = get_ops(param_set);

	return ops ? ops->pk_size : 0;
}

size_t crypto_mldsa_sk_size(uint32_t param_set)
{
	const struct mldsa_ops *ops = get_ops(param_set);

	return ops ? ops->sk_size : 0;
}

size_t crypto_mldsa_sig_size(uint32_t param_set)
{
	const struct mldsa_ops *ops = get_ops(param_set);

	return ops ? ops->sig_size : 0;
}

static TEE_Result buf_alloc(struct pqc_buf *b, size_t len)
{
	b->data = calloc(1, len);
	if (!b->data)
		return TEE_ERROR_OUT_OF_MEMORY;
	b->len = len;
	b->cap = len;
	return TEE_SUCCESS;
}

static void buf_free(struct pqc_buf *b)
{
	if (b->data) {
		memzero_explicit(b->data, b->cap);
		free(b->data);
	}
	b->data = NULL;
	b->len = 0;
	b->cap = 0;
}

static TEE_Result buf_resize(struct pqc_buf *b, size_t len)
{
	if (!b->data || len > b->cap)
		return TEE_ERROR_BAD_PARAMETERS;
	memzero_explicit(b->data, b->cap);
	b->len = len;
	return TEE_SUCCESS;
}

TEE_Result crypto_mldsa_keypair_set_param_set(struct mldsa_keypair *key,
					      uint32_t param_set)
{
	const struct mldsa_ops *ops = get_ops(param_set);
	TEE_Result res = TEE_ERROR_GENERIC;

	if (!ops)
		return TEE_ERROR_NOT_SUPPORTED;
	res = buf_resize(&key->sk, ops->sk_size);
	if (!res)
		res = buf_resize(&key->pk, ops->pk_size);
	if (!res)
		res = buf_resize(&key->seed, MLDSA_SEED_SIZE);
	if (res)
		return res;
	key->has_seed = false;
	key->param_set = param_set;
	return TEE_SUCCESS;
}

TEE_Result crypto_mldsa_public_key_set_param_set(struct mldsa_public_key *key,
						 uint32_t param_set)
{
	const struct mldsa_ops *ops = get_ops(param_set);
	TEE_Result res = TEE_ERROR_GENERIC;

	if (!ops)
		return TEE_ERROR_NOT_SUPPORTED;
	res = buf_resize(&key->pk, ops->pk_size);
	if (!res)
		key->param_set = param_set;
	return res;
}

TEE_Result crypto_acipher_alloc_mldsa_keypair(struct mldsa_keypair *key,
					      uint32_t param_set)
{
	const struct mldsa_ops *ops = get_ops(param_set);

	memset(key, 0, sizeof(*key));
	if (!ops)
		return TEE_ERROR_NOT_SUPPORTED;
	key->param_set = param_set;
	key->has_seed = false;
	if (buf_alloc(&key->seed, MLDSA_SEED_SIZE) ||
	    buf_alloc(&key->sk, ops->sk_size) ||
	    buf_alloc(&key->pk, ops->pk_size)) {
		crypto_acipher_free_mldsa_keypair(key);
		return TEE_ERROR_OUT_OF_MEMORY;
	}
	return TEE_SUCCESS;
}

TEE_Result crypto_acipher_alloc_mldsa_public_key(struct mldsa_public_key *key,
						 uint32_t param_set)
{
	const struct mldsa_ops *ops = get_ops(param_set);

	memset(key, 0, sizeof(*key));
	if (!ops)
		return TEE_ERROR_NOT_SUPPORTED;
	key->param_set = param_set;
	return buf_alloc(&key->pk, ops->pk_size);
}

void crypto_acipher_free_mldsa_keypair(struct mldsa_keypair *key)
{
	if (!key)
		return;
	buf_free(&key->seed);
	key->has_seed = false;
	buf_free(&key->sk);
	buf_free(&key->pk);
}

void crypto_acipher_free_mldsa_public_key(struct mldsa_public_key *key)
{
	if (!key)
		return;
	buf_free(&key->pk);
}

static const struct mldsa_ops *keypair_ops(struct mldsa_keypair *key)
{
	const struct mldsa_ops *ops = get_ops(key->param_set);

	if (!ops || key->seed.len != MLDSA_SEED_SIZE ||
	    key->sk.len != ops->sk_size || key->pk.len != ops->pk_size)
		return NULL;
	return ops;
}

TEE_Result crypto_acipher_mldsa_key_from_seed(struct mldsa_keypair *key)
{
	const struct mldsa_ops *ops = keypair_ops(key);
	TEE_Result res = TEE_ERROR_GENERIC;

	if (!ops)
		return TEE_ERROR_BAD_PARAMETERS;
	res = res_from_mld(ops->keypair_internal(key->pk.data, key->sk.data,
						 key->seed.data));
	key->has_seed = !res;
	return res;
}

TEE_Result crypto_acipher_gen_mldsa_key(struct mldsa_keypair *key)
{
	TEE_Result res = TEE_ERROR_GENERIC;

	if (!keypair_ops(key))
		return TEE_ERROR_BAD_PARAMETERS;
	res = crypto_rng_read(key->seed.data, key->seed.len);
	if (res)
		return res;
	res = crypto_acipher_mldsa_key_from_seed(key);
	if (res)
		memzero_explicit(key->seed.data, key->seed.len);
	return res;
}

TEE_Result crypto_acipher_mldsa_check_keypair(struct mldsa_keypair *key)
{
	const struct mldsa_ops *ops = keypair_ops(key);
	TEE_Result res = TEE_ERROR_GENERIC;
	uint8_t *pk = NULL;

	if (!ops)
		return TEE_ERROR_BAD_PARAMETERS;
	pk = malloc(ops->pk_size);
	if (!pk)
		return TEE_ERROR_OUT_OF_MEMORY;
	/* Checks the ranges of s1, s2 and recomputes t0 and tr */
	res = res_from_mld(ops->pk_from_sk(pk, key->sk.data));
	/* Public data, no need for a constant-time comparison */
	if (!res && memcmp(pk, key->pk.data, ops->pk_size))
		res = TEE_ERROR_BAD_PARAMETERS;
	free(pk);
	return res;
}

TEE_Result crypto_acipher_mldsa_derive_public_key(struct mldsa_keypair *key)
{
	const struct mldsa_ops *ops = keypair_ops(key);

	if (!ops)
		return TEE_ERROR_BAD_PARAMETERS;
	/* Checks the ranges of s1, s2 and recomputes t0 and tr */
	return res_from_mld(ops->pk_from_sk(key->pk.data, key->sk.data));
}

static TEE_Result check_params(const struct mldsa_sign_params *p,
			       size_t msg_len)
{
	if (!p)
		return TEE_ERROR_BAD_PARAMETERS;
	if (p->ctx_len > MLDSA_CTX_MAX_SIZE || (p->ctx_len && !p->ctx))
		return TEE_ERROR_BAD_PARAMETERS;
	if ((unsigned int)p->prehash > MLDSA_PREHASH_SHAKE256)
		return TEE_ERROR_BAD_PARAMETERS;
	if (p->external_mu &&
	    (p->ctx_len || p->prehash != MLDSA_PREHASH_NONE ||
	     msg_len != MLDSA_MU_SIZE))
		return TEE_ERROR_BAD_PARAMETERS;
	return TEE_SUCCESS;
}

TEE_Result crypto_acipher_mldsa_sign(struct mldsa_keypair *key,
				     const struct mldsa_sign_params *params,
				     const uint8_t *msg, size_t msg_len,
				     uint8_t *sig, size_t *sig_len)
{
	const struct mldsa_ops *ops = keypair_ops(key);
	uint8_t rnd[MLDSA_RNDBYTES] = { 0 };
	uint8_t pre[MLD_DOMAIN_SEPARATION_MAX_BYTES] = { 0 };
	size_t pre_len = 0;
	TEE_Result res = TEE_ERROR_GENERIC;

	if (!ops || !sig_len || (msg_len && !msg))
		return TEE_ERROR_BAD_PARAMETERS;
	res = check_params(params, msg_len);
	if (res)
		return res;
	if (*sig_len < ops->sig_size || !sig) {
		*sig_len = ops->sig_size;
		return TEE_ERROR_SHORT_BUFFER;
	}

	/* FIPS 204 Algorithms 2 and 4: rnd is 0 for the deterministic variant */
	if (!params->deterministic) {
		res = crypto_rng_read(rnd, sizeof(rnd));
		if (res)
			return res;
	}

	if (params->prehash != MLDSA_PREHASH_NONE) {
		res = res_from_mld(ops->sign_ph(sig, msg, msg_len, params->ctx,
						params->ctx_len, rnd,
						key->sk.data,
						params->prehash));
	} else if (params->external_mu) {
		res = res_from_mld(ops->sign(sig, msg, msg_len, NULL, 0, rnd,
					     key->sk.data, 1));
	} else {
		/* M' = 0 || |ctx| || ctx || M, FIPS 204 Algorithm 2 */
		pre_len = ops->prefix(pre, NULL, 0, params->ctx,
				      params->ctx_len, MLD_PREHASH_NONE);
		if (!pre_len)
			res = TEE_ERROR_BAD_PARAMETERS;
		else
			res = res_from_mld(ops->sign(sig, msg, msg_len, pre,
						     pre_len, rnd,
						     key->sk.data, 0));
	}
	memzero_explicit(rnd, sizeof(rnd));

	if (res)
		return res;
	*sig_len = ops->sig_size;
	return TEE_SUCCESS;
}

TEE_Result crypto_acipher_mldsa_verify(struct mldsa_public_key *key,
				       const struct mldsa_sign_params *params,
				       const uint8_t *msg, size_t msg_len,
				       const uint8_t *sig, size_t sig_len)
{
	const struct mldsa_ops *ops = get_ops(key->param_set);
	uint8_t pre[MLD_DOMAIN_SEPARATION_MAX_BYTES] = { 0 };
	size_t pre_len = 0;
	TEE_Result res = TEE_ERROR_GENERIC;

	if (!ops || key->pk.len != ops->pk_size || (msg_len && !msg) || !sig)
		return TEE_ERROR_BAD_PARAMETERS;
	res = check_params(params, msg_len);
	if (res)
		return res;
	if (sig_len != ops->sig_size)
		return TEE_ERROR_SIGNATURE_INVALID;

	if (params->prehash != MLDSA_PREHASH_NONE)
		return res_from_mld(ops->verify_ph(sig, msg, msg_len,
						   params->ctx,
						   params->ctx_len,
						   key->pk.data,
						   params->prehash));
	if (params->external_mu)
		return res_from_mld(ops->verify(sig, msg, msg_len, NULL, 0,
						key->pk.data, 1));

	pre_len = ops->prefix(pre, NULL, 0, params->ctx, params->ctx_len,
			      MLD_PREHASH_NONE);
	if (!pre_len)
		return TEE_ERROR_BAD_PARAMETERS;
	return res_from_mld(ops->verify(sig, msg, msg_len, pre, pre_len,
					key->pk.data, 0));
}
