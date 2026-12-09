// SPDX-License-Identifier: BSD-2-Clause
/*
 * ML-KEM (FIPS 203) on top of the vendored mlkem-native library.
 *
 * This file only depends on <crypto/crypto_pqc.h>, the mlkem-native API and
 * a few libc/OP-TEE helpers so that it can be built and verified against
 * test vectors outside of OP-TEE as well.
 */

#include <crypto/crypto.h>
#include <crypto/crypto_pqc.h>
#include <malloc.h>
#include <mlkem_optee.h>
#include <string.h>
#include <string_ext.h>
#include <tee_api_types.h>

struct mlkem_ops {
	uint32_t param_set;
	size_t ek_size;
	size_t dk_size;
	size_t ct_size;
	int (*keypair_derand)(uint8_t *pk, uint8_t *sk, const uint8_t *coins);
	int (*enc)(uint8_t *ct, uint8_t *ss, const uint8_t *pk);
	int (*dec)(uint8_t *ss, const uint8_t *ct, const uint8_t *sk);
	int (*check_pk)(const uint8_t *pk);
	int (*check_sk)(const uint8_t *sk);
};

/*
 * The upstream prototypes use array parameters of the level-specific size;
 * the casts below only drop that size information.
 */
#define MLKEM_OPS(lvl) {						\
	.param_set = lvl,						\
	.ek_size = MLKEM##lvl##_PUBLICKEYBYTES,				\
	.dk_size = MLKEM##lvl##_SECRETKEYBYTES,				\
	.ct_size = MLKEM##lvl##_CIPHERTEXTBYTES,			\
	.keypair_derand = mlkem##lvl##_keypair_derand,			\
	.enc = mlkem##lvl##_enc,					\
	.dec = mlkem##lvl##_dec,					\
	.check_pk = mlkem##lvl##_check_pk,				\
	.check_sk = mlkem##lvl##_check_sk,				\
}

static const struct mlkem_ops mlkem_ops[] = {
	MLKEM_OPS(512), MLKEM_OPS(768), MLKEM_OPS(1024),
};

static const struct mlkem_ops *get_ops(uint32_t param_set)
{
	size_t n = 0;

	for (n = 0; n < sizeof(mlkem_ops) / sizeof(mlkem_ops[0]); n++)
		if (mlkem_ops[n].param_set == param_set)
			return mlkem_ops + n;
	return NULL;
}

static TEE_Result res_from_mlk(int rc)
{
	switch (rc) {
	case 0:
		return TEE_SUCCESS;
	case MLK_ERR_OUT_OF_MEMORY:
		return TEE_ERROR_OUT_OF_MEMORY;
	case MLK_ERR_INVALID_PK:
	case MLK_ERR_INVALID_SK:
		return TEE_ERROR_BAD_PARAMETERS;
	default:
		/* RNG failure, PCT failure, ... */
		return TEE_ERROR_GENERIC;
	}
}

size_t crypto_mlkem_ek_size(uint32_t param_set)
{
	const struct mlkem_ops *ops = get_ops(param_set);

	return ops ? ops->ek_size : 0;
}

size_t crypto_mlkem_dk_size(uint32_t param_set)
{
	const struct mlkem_ops *ops = get_ops(param_set);

	return ops ? ops->dk_size : 0;
}

size_t crypto_mlkem_ct_size(uint32_t param_set)
{
	const struct mlkem_ops *ops = get_ops(param_set);

	return ops ? ops->ct_size : 0;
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

TEE_Result crypto_mlkem_keypair_set_param_set(struct mlkem_keypair *key,
					      uint32_t param_set)
{
	const struct mlkem_ops *ops = get_ops(param_set);
	TEE_Result res = TEE_ERROR_GENERIC;

	if (!ops)
		return TEE_ERROR_NOT_SUPPORTED;
	res = buf_resize(&key->dk, ops->dk_size);
	if (!res)
		res = buf_resize(&key->ek, ops->ek_size);
	if (!res)
		res = buf_resize(&key->seed, MLKEM_SEED_SIZE);
	if (res)
		return res;
	key->has_seed = false;
	key->param_set = param_set;
	return TEE_SUCCESS;
}

TEE_Result crypto_mlkem_public_key_set_param_set(struct mlkem_public_key *key,
						 uint32_t param_set)
{
	const struct mlkem_ops *ops = get_ops(param_set);
	TEE_Result res = TEE_ERROR_GENERIC;

	if (!ops)
		return TEE_ERROR_NOT_SUPPORTED;
	res = buf_resize(&key->ek, ops->ek_size);
	if (!res)
		key->param_set = param_set;
	return res;
}

TEE_Result crypto_acipher_alloc_mlkem_keypair(struct mlkem_keypair *key,
					      uint32_t param_set)
{
	const struct mlkem_ops *ops = get_ops(param_set);

	memset(key, 0, sizeof(*key));
	if (!ops)
		return TEE_ERROR_NOT_SUPPORTED;
	key->param_set = param_set;
	key->has_seed = false;
	if (buf_alloc(&key->seed, MLKEM_SEED_SIZE) ||
	    buf_alloc(&key->dk, ops->dk_size) ||
	    buf_alloc(&key->ek, ops->ek_size)) {
		crypto_acipher_free_mlkem_keypair(key);
		return TEE_ERROR_OUT_OF_MEMORY;
	}
	return TEE_SUCCESS;
}

TEE_Result crypto_acipher_alloc_mlkem_public_key(struct mlkem_public_key *key,
						 uint32_t param_set)
{
	const struct mlkem_ops *ops = get_ops(param_set);

	memset(key, 0, sizeof(*key));
	if (!ops)
		return TEE_ERROR_NOT_SUPPORTED;
	key->param_set = param_set;
	return buf_alloc(&key->ek, ops->ek_size);
}

void crypto_acipher_free_mlkem_keypair(struct mlkem_keypair *key)
{
	if (!key)
		return;
	buf_free(&key->seed);
	key->has_seed = false;
	buf_free(&key->dk);
	buf_free(&key->ek);
}

void crypto_acipher_free_mlkem_public_key(struct mlkem_public_key *key)
{
	if (!key)
		return;
	buf_free(&key->ek);
}

static const struct mlkem_ops *keypair_ops(struct mlkem_keypair *key)
{
	const struct mlkem_ops *ops = get_ops(key->param_set);

	if (!ops || key->seed.len != MLKEM_SEED_SIZE ||
	    key->dk.len != ops->dk_size || key->ek.len != ops->ek_size)
		return NULL;
	return ops;
}

TEE_Result crypto_acipher_mlkem_key_from_seed(struct mlkem_keypair *key)
{
	const struct mlkem_ops *ops = keypair_ops(key);
	TEE_Result res = TEE_ERROR_GENERIC;

	if (!ops)
		return TEE_ERROR_BAD_PARAMETERS;
	res = res_from_mlk(ops->keypair_derand(key->ek.data, key->dk.data,
					       key->seed.data));
	key->has_seed = !res;
	return res;
}

TEE_Result crypto_acipher_gen_mlkem_key(struct mlkem_keypair *key)
{
	TEE_Result res = TEE_ERROR_GENERIC;

	if (!keypair_ops(key))
		return TEE_ERROR_BAD_PARAMETERS;
	res = crypto_rng_read(key->seed.data, key->seed.len);
	if (res)
		return res;
	res = crypto_acipher_mlkem_key_from_seed(key);
	if (res)
		memzero_explicit(key->seed.data, key->seed.len);
	return res;
}

TEE_Result crypto_acipher_mlkem_check_keypair(struct mlkem_keypair *key)
{
	const struct mlkem_ops *ops = keypair_ops(key);
	TEE_Result res = TEE_ERROR_GENERIC;
	/* dk = dk_PKE || ek || H(ek) || z, FIPS 203 Algorithm 16 */
	size_t ek_offs = 0;

	if (!ops)
		return TEE_ERROR_BAD_PARAMETERS;
	ek_offs = ops->dk_size - ops->ek_size - 2 * 32;
	/* Hash check of FIPS 203 §7.3 */
	res = res_from_mlk(ops->check_sk(key->dk.data));
	if (res)
		return res;
	/* Modulus check of FIPS 203 §7.2 on the embedded ek */
	res = res_from_mlk(ops->check_pk(key->dk.data + ek_offs));
	if (res)
		return res;
	/* Public data, no need for a constant-time comparison */
	if (memcmp(key->dk.data + ek_offs, key->ek.data, ops->ek_size))
		return TEE_ERROR_BAD_PARAMETERS;
	return TEE_SUCCESS;
}

TEE_Result crypto_acipher_mlkem_derive_public_key(struct mlkem_keypair *key)
{
	const struct mlkem_ops *ops = keypair_ops(key);
	TEE_Result res = TEE_ERROR_GENERIC;
	size_t ek_offs = 0;

	if (!ops)
		return TEE_ERROR_BAD_PARAMETERS;
	ek_offs = ops->dk_size - ops->ek_size - 2 * 32;
	res = res_from_mlk(ops->check_sk(key->dk.data));
	if (!res)
		res = res_from_mlk(ops->check_pk(key->dk.data + ek_offs));
	if (!res)
		memcpy(key->ek.data, key->dk.data + ek_offs, ops->ek_size);
	return res;
}

TEE_Result crypto_acipher_mlkem_check_public_key(struct mlkem_public_key *key)
{
	const struct mlkem_ops *ops = get_ops(key->param_set);

	if (!ops || key->ek.len != ops->ek_size)
		return TEE_ERROR_BAD_PARAMETERS;
	return res_from_mlk(ops->check_pk(key->ek.data));
}

TEE_Result crypto_acipher_mlkem_encaps(struct mlkem_public_key *key,
				       uint8_t *ct, size_t *ct_len,
				       uint8_t ss[MLKEM_SHARED_SECRET_SIZE])
{
	const struct mlkem_ops *ops = get_ops(key->param_set);

	if (!ops || key->ek.len != ops->ek_size || !ct_len || !ss)
		return TEE_ERROR_BAD_PARAMETERS;
	if (*ct_len < ops->ct_size || !ct) {
		*ct_len = ops->ct_size;
		return TEE_ERROR_SHORT_BUFFER;
	}
	/* mlkem-native performs the FIPS 203 §7.2 check on ek */
	*ct_len = ops->ct_size;
	return res_from_mlk(ops->enc(ct, ss, key->ek.data));
}

TEE_Result crypto_acipher_mlkem_decaps(struct mlkem_keypair *key,
				       const uint8_t *ct, size_t ct_len,
				       uint8_t ss[MLKEM_SHARED_SECRET_SIZE])
{
	const struct mlkem_ops *ops = keypair_ops(key);

	if (!ops || !ct || !ss || ct_len != ops->ct_size)
		return TEE_ERROR_BAD_PARAMETERS;
	/* mlkem-native performs the FIPS 203 §7.3 hash check on dk */
	return res_from_mlk(ops->dec(ss, ct, key->dk.data));
}
