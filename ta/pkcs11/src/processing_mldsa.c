// SPDX-License-Identifier: BSD-2-Clause
/*
 * ML-DSA (FIPS 204) keys and signatures, PKCS#11 v3.2 sections 6.67.
 */

#include <assert.h>
#include <pkcs11_ta.h>
#include <tee_api_defines.h>
#include <tee_api_defines_extensions.h>
#include <tee_internal_api.h>
#include <tee_internal_api_extensions.h>
#include <util.h>

#include "attributes.h"
#include "object.h"
#include "pkcs11_attributes.h"
#include "pkcs11_helpers.h"
#include "pkcs11_token.h"
#include "processing.h"
#include "serializer.h"

#define MLDSA_CTX_MAX_LEN	255

static const struct {
	uint32_t param_set;
	uint32_t tee_size;
	uint32_t pk_len;
	uint32_t sk_len;
	uint32_t sig_len;
} mldsa_sets[] = {
	{ PKCS11_CKP_ML_DSA_44, 44, 1312, 2560, 2420 },
	{ PKCS11_CKP_ML_DSA_65, 65, 1952, 4032, 3309 },
	{ PKCS11_CKP_ML_DSA_87, 87, 2592, 4896, 4627 },
};

#define MLDSA_SEED_LEN		32

static int mldsa_set_index(struct obj_attrs *attrs)
{
	uint32_t param_set = 0;
	size_t n = 0;

	if (get_u32_attribute(attrs, PKCS11_CKA_PARAMETER_SET, &param_set))
		return -1;

	for (n = 0; n < ARRAY_SIZE(mldsa_sets); n++)
		if (mldsa_sets[n].param_set == param_set)
			return n;

	return -1;
}

size_t mldsa_get_tee_key_size(struct obj_attrs *attrs)
{
	int idx = mldsa_set_index(attrs);

	if (idx < 0)
		return 0;
	return mldsa_sets[idx].tee_size;
}

/*
 * Load the private key values in a transient TEE key: the TEE checks that
 * the seed and the expanded private key match, and that the expanded
 * private key is well formed.
 */
static enum pkcs11_rc mldsa_check_private_key(struct obj_attrs *attrs,
					      int idx)
{
	TEE_ObjectHandle tee_obj = TEE_HANDLE_NULL;
	TEE_Attribute tee_attrs[2] = { };
	TEE_Result res = TEE_ERROR_GENERIC;
	uint32_t size = 0;
	void *ptr = NULL;
	size_t n = 0;

	if (!get_attribute_ptr(attrs, PKCS11_CKA_SEED, &ptr, &size) && size)
		TEE_InitRefAttribute(&tee_attrs[n++],
				     TEE_ATTR_MLDSA_PRIVATE_VALUE, ptr, size);
	if (!get_attribute_ptr(attrs, PKCS11_CKA_VALUE, &ptr, &size) && size)
		TEE_InitRefAttribute(&tee_attrs[n++],
				     TEE_ATTR_MLDSA_PRIVATE_KEY, ptr, size);

	res = TEE_AllocateTransientObject(TEE_TYPE_MLDSA_KEYPAIR,
					  mldsa_sets[idx].tee_size, &tee_obj);
	if (res)
		return tee2pkcs_error(res);

	TEE_MaskPanics(true);
	res = TEE_PopulateTransientObject(tee_obj, tee_attrs, n);
	TEE_MaskPanics(false);
	TEE_FreeTransientObject(tee_obj);
	if (res == TEE_ERROR_BAD_PARAMETERS)
		return PKCS11_CKR_ATTRIBUTE_VALUE_INVALID;

	return tee2pkcs_error(res);
}

/*
 * Check the key values of an imported ML-DSA key: their lengths, and for a
 * private key that it has the seed, the expanded private key or both, and
 * that these are valid and match.
 */
enum pkcs11_rc mldsa_check_imported_attrs(struct obj_attrs *attrs)
{
	uint32_t seed_len = 0;
	uint32_t val_len = 0;
	uint32_t set_len = 0;
	int idx = 0;

	/* An attribute of size 0 is a placeholder: the value is missing */
	if (get_attribute_ptr(attrs, PKCS11_CKA_PARAMETER_SET, NULL,
			      &set_len) || !set_len)
		return PKCS11_CKR_TEMPLATE_INCOMPLETE;
	idx = mldsa_set_index(attrs);
	if (idx < 0)
		return PKCS11_CKR_ATTRIBUTE_VALUE_INVALID;

	if (get_attribute_ptr(attrs, PKCS11_CKA_VALUE, NULL, &val_len))
		val_len = 0;

	if (get_class(attrs) == PKCS11_CKO_PUBLIC_KEY) {
		if (!val_len)
			return PKCS11_CKR_TEMPLATE_INCOMPLETE;
		if (val_len != mldsa_sets[idx].pk_len)
			return PKCS11_CKR_ATTRIBUTE_VALUE_INVALID;
		return PKCS11_CKR_OK;
	}

	if (get_attribute_ptr(attrs, PKCS11_CKA_SEED, NULL, &seed_len))
		seed_len = 0;
	if (!seed_len && !val_len)
		return PKCS11_CKR_TEMPLATE_INCOMPLETE;
	if ((seed_len && seed_len != MLDSA_SEED_LEN) ||
	    (val_len && val_len != mldsa_sets[idx].sk_len))
		return PKCS11_CKR_ATTRIBUTE_VALUE_INVALID;

	return mldsa_check_private_key(attrs, idx);
}

enum pkcs11_rc load_tee_mldsa_key_attrs(TEE_Attribute **tee_attrs,
					size_t *tee_count,
					struct pkcs11_object *obj)
{
	TEE_Attribute *attrs = NULL;
	size_t count = 0;

	assert(get_key_type(obj->attributes) == PKCS11_CKK_ML_DSA);

	attrs = TEE_Malloc(2 * sizeof(TEE_Attribute),
			   TEE_USER_MEM_HINT_NO_FILL_ZERO);
	if (!attrs)
		return PKCS11_CKR_DEVICE_MEMORY;

	switch (get_class(obj->attributes)) {
	case PKCS11_CKO_PUBLIC_KEY:
		if (pkcs2tee_load_attr(&attrs[count],
				       TEE_ATTR_MLDSA_PUBLIC_VALUE, obj,
				       PKCS11_CKA_VALUE))
			count++;
		break;
	case PKCS11_CKO_PRIVATE_KEY:
		/*
		 * The seed, the expanded private key or both. The TEE derives
		 * the public key and checks that both values match. An
		 * imported key has an empty placeholder for a missing one.
		 */
		if (pkcs2tee_load_attr(&attrs[count],
				       TEE_ATTR_MLDSA_PRIVATE_VALUE, obj,
				       PKCS11_CKA_SEED) &&
		    attrs[count].content.ref.length)
			count++;
		if (pkcs2tee_load_attr(&attrs[count],
				       TEE_ATTR_MLDSA_PRIVATE_KEY, obj,
				       PKCS11_CKA_VALUE) &&
		    attrs[count].content.ref.length)
			count++;
		break;
	default:
		assert(0);
		break;
	}

	if (!count) {
		TEE_Free(attrs);
		return PKCS11_CKR_GENERAL_ERROR;
	}

	*tee_attrs = attrs;
	*tee_count = count;
	return PKCS11_CKR_OK;
}

enum pkcs11_rc generate_mldsa_keys(struct pkcs11_attribute_head *proc_params,
				   struct obj_attrs **pub_head,
				   struct obj_attrs **priv_head)
{
	enum pkcs11_rc rc = PKCS11_CKR_GENERAL_ERROR;
	TEE_ObjectHandle tee_obj = TEE_HANDLE_NULL;
	TEE_Result res = TEE_ERROR_GENERIC;
	uint32_t param_set = 0;
	int idx = 0;

	if (!proc_params || !*pub_head || !*priv_head)
		return PKCS11_CKR_TEMPLATE_INCONSISTENT;

	/*
	 * PKCS#11 v3.2: the private key template must not give the parameter
	 * set, the seed or the value: the parameter set of the pair comes
	 * from the public key template.
	 */
	if (remove_empty_attribute(pub_head, PKCS11_CKA_VALUE) ||
	    remove_empty_attribute(priv_head, PKCS11_CKA_VALUE) ||
	    remove_empty_attribute(priv_head, PKCS11_CKA_SEED) ||
	    remove_empty_attribute(priv_head, PKCS11_CKA_PARAMETER_SET)) {
		EMSG("Unexpected attribute(s) found");
		trace_attributes("public-key", *pub_head, 0);
		trace_attributes("private-key", *priv_head, 0);
		return PKCS11_CKR_TEMPLATE_INCONSISTENT;
	}

	/* The parameter set is given in the public key template */
	idx = mldsa_set_index(*pub_head);
	if (idx < 0) {
		EMSG("Invalid CKA_PARAMETER_SET in public key template");
		return PKCS11_CKR_ATTRIBUTE_VALUE_INVALID;
	}
	param_set = mldsa_sets[idx].param_set;

	res = TEE_AllocateTransientObject(TEE_TYPE_MLDSA_KEYPAIR,
					  mldsa_sets[idx].tee_size, &tee_obj);
	if (res) {
		EMSG("Transient alloc failed with %#"PRIx32, res);
		return tee2pkcs_error(res);
	}

	res = TEE_RestrictObjectUsage1(tee_obj, TEE_USAGE_EXTRACTABLE);
	if (!res) {
		TEE_MaskPanics(true);
		res = TEE_GenerateKey(tee_obj, mldsa_sets[idx].tee_size, NULL,
				      0);
		TEE_MaskPanics(false);
	}
	if (res) {
		rc = tee2pkcs_error(res);
		goto out;
	}

	rc = add_attribute(priv_head, PKCS11_CKA_PARAMETER_SET, &param_set,
			   sizeof(param_set));
	if (rc)
		goto out;

	rc = tee2pkcs_add_attribute(priv_head, PKCS11_CKA_SEED, tee_obj,
				    TEE_ATTR_MLDSA_PRIVATE_VALUE);
	if (rc)
		goto out;

	rc = tee2pkcs_add_attribute(priv_head, PKCS11_CKA_VALUE, tee_obj,
				    TEE_ATTR_MLDSA_PRIVATE_KEY);
	if (rc)
		goto out;

	rc = tee2pkcs_add_attribute(pub_head, PKCS11_CKA_VALUE, tee_obj,
				    TEE_ATTR_MLDSA_PUBLIC_VALUE);

out:
	TEE_FreeTransientObject(tee_obj);

	return rc;
}

static uint32_t mldsa_prehash_algo(uint32_t hash_mechanism)
{
	switch (hash_mechanism) {
	case PKCS11_CKM_SHA224:
		return TEE_ALG_SHA224;
	case PKCS11_CKM_SHA256:
		return TEE_ALG_SHA256;
	case PKCS11_CKM_SHA384:
		return TEE_ALG_SHA384;
	case PKCS11_CKM_SHA512:
		return TEE_ALG_SHA512;
	case PKCS11_CKM_SHA3_224:
		return TEE_ALG_SHA3_224;
	case PKCS11_CKM_SHA3_256:
		return TEE_ALG_SHA3_256;
	case PKCS11_CKM_SHA3_384:
		return TEE_ALG_SHA3_384;
	case PKCS11_CKM_SHA3_512:
		return TEE_ALG_SHA3_512;
	default:
		return 0;
	}
}

static enum pkcs11_rc shake256_64(const void *in, size_t in_len,
				  uint8_t out[MLDSA_TR_LEN])
{
	TEE_OperationHandle op = TEE_HANDLE_NULL;
	size_t out_len = MLDSA_TR_LEN;
	TEE_Result res = TEE_ERROR_GENERIC;

	res = TEE_AllocateOperation(&op, TEE_ALG_SHAKE256, TEE_MODE_DIGEST, 0);
	if (res)
		return tee2pkcs_error(res);
	TEE_DigestUpdate(op, in, in_len);
	res = TEE_DigestExtract(op, out, &out_len);
	TEE_FreeOperation(op);

	return tee2pkcs_error(res);
}

/*
 * tr = SHAKE256(pk, 64) (FIPS 204 Algorithm 7 step 6). An expanded private
 * key holds it at bytes 64-127; for a private key known only by its seed,
 * the TEE expands the key to give the public key.
 */
static enum pkcs11_rc mldsa_get_tr(struct pkcs11_object *obj, int idx,
				   uint8_t tr[MLDSA_TR_LEN])
{
	TEE_ObjectHandle key = TEE_HANDLE_NULL;
	TEE_Attribute *tee_attrs = NULL;
	enum pkcs11_rc rc = PKCS11_CKR_OK;
	TEE_Result res = TEE_ERROR_GENERIC;
	size_t tee_count = 0;
	uint8_t *pk = NULL;
	size_t pk_len = 0;
	uint32_t size = 0;
	void *value = NULL;

	if (get_attribute_ptr(obj->attributes, PKCS11_CKA_VALUE, &value,
			      &size))
		size = 0;

	if (get_class(obj->attributes) == PKCS11_CKO_PUBLIC_KEY) {
		if (size != mldsa_sets[idx].pk_len)
			return PKCS11_CKR_KEY_TYPE_INCONSISTENT;
		return shake256_64(value, size, tr);
	}

	if (size == mldsa_sets[idx].sk_len) {
		TEE_MemMove(tr, (uint8_t *)value + 64, MLDSA_TR_LEN);
		return PKCS11_CKR_OK;
	}

	pk_len = mldsa_sets[idx].pk_len;
	pk = TEE_Malloc(pk_len, TEE_MALLOC_FILL_ZERO);
	if (!pk)
		return PKCS11_CKR_DEVICE_MEMORY;

	rc = load_tee_mldsa_key_attrs(&tee_attrs, &tee_count, obj);
	if (rc)
		goto out;

	res = TEE_AllocateTransientObject(TEE_TYPE_MLDSA_KEYPAIR,
					  mldsa_sets[idx].tee_size, &key);
	if (!res) {
		TEE_MaskPanics(true);
		res = TEE_PopulateTransientObject(key, tee_attrs, tee_count);
		TEE_MaskPanics(false);
	}
	if (!res)
		res = TEE_GetObjectBufferAttribute(key,
						   TEE_ATTR_MLDSA_PUBLIC_VALUE,
						   pk, &pk_len);
	rc = tee2pkcs_error(res);
	if (!rc)
		rc = shake256_64(pk, pk_len, tr);
out:
	TEE_FreeTransientObject(key);
	TEE_Free(tee_attrs);
	TEE_Free(pk);
	return rc;
}

/*
 * CK_SIGN_ADDITIONAL_CONTEXT, or CK_HASH_SIGN_ADDITIONAL_CONTEXT for
 * CKM_HASH_ML_DSA and CKM_HASH_SLH_DSA, as serialized by libckteec: hedge
 * variant, context length, context [, hash mechanism]. SLH-DSA (FIPS 205)
 * takes the same parameters as ML-DSA, in the TEE too.
 */
enum pkcs11_rc
pkcs2tee_proc_params_mldsa(struct active_processing *proc,
			   struct pkcs11_attribute_head *proc_params,
			   struct pkcs11_object *obj)
{
	enum pkcs11_rc rc = PKCS11_CKR_GENERAL_ERROR;
	struct mldsa_processing_ctx *ctx = NULL;
	struct serialargs args = { };
	uint32_t ctx_len = 0;
	uint32_t hedge = 0;
	uint32_t hash = 0;
	uint32_t prehash = 0;
	void *ctx_data = NULL;
	uint32_t sig_len = 0;
	int idx = 0;

	if (get_key_type(obj->attributes) == PKCS11_CKK_SLH_DSA) {
		sig_len = slhdsa_get_sig_len(obj->attributes);
	} else {
		idx = mldsa_set_index(obj->attributes);
		if (idx >= 0)
			sig_len = mldsa_sets[idx].sig_len;
	}
	if (!sig_len)
		return PKCS11_CKR_KEY_TYPE_INCONSISTENT;

	serialargs_init(&args, proc_params->data, proc_params->size);

	rc = serialargs_get_u32(&args, &hedge);
	if (rc)
		return rc;

	rc = serialargs_get_u32(&args, &ctx_len);
	if (rc)
		return rc;

	rc = serialargs_get_ptr(&args, &ctx_data, ctx_len);
	if (rc)
		return rc;

	if (proc_params->id == PKCS11_CKM_HASH_ML_DSA ||
	    proc_params->id == PKCS11_CKM_HASH_SLH_DSA) {
		rc = serialargs_get_u32(&args, &hash);
		if (rc)
			return rc;
		prehash = mldsa_prehash_algo(hash);
		if (!prehash)
			return PKCS11_CKR_MECHANISM_PARAM_INVALID;
	} else if (proc_params->id != PKCS11_CKM_ML_DSA &&
		   proc_params->id != PKCS11_CKM_SLH_DSA) {
		/* CKM_HASH_<ML|SLH>_DSA_<hash>: the token computes the hash */
		prehash = proc->tee_hash_algo;
	}

	if (serialargs_remaining_bytes(&args))
		return PKCS11_CKR_ARGUMENTS_BAD;

	if (ctx_len > MLDSA_CTX_MAX_LEN)
		return PKCS11_CKR_MECHANISM_PARAM_INVALID;

	switch (hedge) {
	case PKCS11_CKH_HEDGE_PREFERRED:
	case PKCS11_CKH_HEDGE_REQUIRED:
	case PKCS11_CKH_DETERMINISTIC_REQUIRED:
		break;
	default:
		return PKCS11_CKR_MECHANISM_PARAM_INVALID;
	}

	proc->extra_ctx = TEE_Malloc(sizeof(*ctx) + ctx_len,
				     TEE_USER_MEM_HINT_NO_FILL_ZERO);
	if (!proc->extra_ctx)
		return PKCS11_CKR_DEVICE_MEMORY;

	ctx = proc->extra_ctx;
	ctx->hedge = hedge;
	ctx->prehash = prehash;
	ctx->sig_len = sig_len;
	ctx->mu_started = false;
	ctx->ctx_len = ctx_len;
	TEE_MemMove(ctx->ctx, ctx_data, ctx_len);

	/* CKM_ML_DSA may come in parts: keep tr for mu */
	if (proc_params->id == PKCS11_CKM_ML_DSA)
		return mldsa_get_tr(obj, idx, ctx->tr);

	return PKCS11_CKR_OK;
}

enum pkcs11_rc mldsa_tee_attrs(struct active_processing *proc,
			       TEE_Attribute **tee_attrs, size_t *count)
{
	struct mldsa_processing_ctx *ctx = proc->extra_ctx;
	TEE_Attribute *attrs = NULL;
	size_t n = 0;

	attrs = TEE_Malloc(3 * sizeof(TEE_Attribute),
			   TEE_USER_MEM_HINT_NO_FILL_ZERO);
	if (!attrs)
		return PKCS11_CKR_DEVICE_MEMORY;

	/* The hedge values of PKCS#11 and of the TEE extension are the same */
	TEE_InitValueAttribute(&attrs[n++], TEE_ATTR_MLDSA_HEDGE, ctx->hedge,
			       0);
	if (ctx->ctx_len)
		TEE_InitRefAttribute(&attrs[n++], TEE_ATTR_MLDSA_CTX, ctx->ctx,
				     ctx->ctx_len);
	if (ctx->prehash)
		TEE_InitValueAttribute(&attrs[n++], TEE_ATTR_MLDSA_PREHASH,
				       ctx->prehash, 0);

	*tee_attrs = attrs;
	*count = n;
	return PKCS11_CKR_OK;
}

size_t mldsa_prehash_size(uint32_t tee_hash_algo)
{
	switch (tee_hash_algo) {
	/* FIPS 204 section 5.4 */
	case TEE_ALG_SHAKE128:
		return 32;
	case TEE_ALG_SHAKE256:
		return 64;
	default:
		return TEE_ALG_GET_DIGEST_SIZE(tee_hash_algo);
	}
}

/*
 * CKM_ML_DSA in parts: mu = SHAKE256(tr || M', 64) with M' = 0 || |ctx| ||
 * ctx || M (FIPS 204 Algorithms 2 and 7), absorbed as the parts come.
 */
enum pkcs11_rc mldsa_mu_update(struct active_processing *proc,
			       const void *data, size_t size)
{
	struct mldsa_processing_ctx *ctx = proc->extra_ctx;
	uint8_t prefix[2] = { };
	TEE_Result res = TEE_ERROR_GENERIC;

	if (!ctx->mu_started) {
		assert(proc->tee_op_handle2 == TEE_HANDLE_NULL);
		res = TEE_AllocateOperation(&proc->tee_op_handle2,
					    TEE_ALG_SHAKE256, TEE_MODE_DIGEST,
					    0);
		if (res)
			return tee2pkcs_error(res);

		prefix[1] = ctx->ctx_len;
		TEE_DigestUpdate(proc->tee_op_handle2, ctx->tr, MLDSA_TR_LEN);
		TEE_DigestUpdate(proc->tee_op_handle2, prefix, sizeof(prefix));
		if (ctx->ctx_len)
			TEE_DigestUpdate(proc->tee_op_handle2, ctx->ctx,
					 ctx->ctx_len);
		ctx->mu_started = true;
	}

	if (size)
		TEE_DigestUpdate(proc->tee_op_handle2, data, size);

	return PKCS11_CKR_OK;
}

enum pkcs11_rc mldsa_mu_final(struct active_processing *proc,
			      uint8_t mu[MLDSA_MU_LEN])
{
	size_t mu_len = MLDSA_MU_LEN;
	enum pkcs11_rc rc = PKCS11_CKR_OK;

	/* No part given: the empty message */
	rc = mldsa_mu_update(proc, NULL, 0);
	if (rc)
		return rc;

	return tee2pkcs_error(TEE_DigestExtract(proc->tee_op_handle2, mu,
						&mu_len));
}

/* The context is in mu, only the hedge variant remains */
enum pkcs11_rc mldsa_mu_tee_attrs(struct active_processing *proc,
				  TEE_Attribute **tee_attrs, size_t *count)
{
	struct mldsa_processing_ctx *ctx = proc->extra_ctx;
	TEE_Attribute *attrs = NULL;

	attrs = TEE_Malloc(2 * sizeof(TEE_Attribute),
			   TEE_USER_MEM_HINT_NO_FILL_ZERO);
	if (!attrs)
		return PKCS11_CKR_DEVICE_MEMORY;

	TEE_InitValueAttribute(&attrs[0], TEE_ATTR_MLDSA_HEDGE, ctx->hedge, 0);
	TEE_InitValueAttribute(&attrs[1], TEE_ATTR_MLDSA_EXTERNAL_MU, 1, 0);

	*tee_attrs = attrs;
	*count = 2;
	return PKCS11_CKR_OK;
}
