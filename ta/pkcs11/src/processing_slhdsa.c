// SPDX-License-Identifier: BSD-2-Clause
/*
 * SLH-DSA (FIPS 205) keys, PKCS#11 v3.2 section 6.69. The signatures share
 * their parameters with ML-DSA, see processing_mldsa.c.
 *
 * CKA_VALUE holds the FIPS 205 encodings: SK.seed || SK.prf || PK.seed ||
 * PK.root for a private key, PK.seed || PK.root for a public key, n bytes
 * each. The TEE key is TEE_TYPE_SLHDSA_KEYPAIR / _PUBLIC_KEY of size 8n,
 * with the hash and the optimization of the parameter set.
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

/* The parameter sets of FIPS 205 table 2, CKP_SLH_DSA_* in their order */
static const struct {
	uint32_t param_set;
	uint32_t n;
	uint32_t sig_len;
} slhdsa_sets[] = {
	{ PKCS11_CKP_SLH_DSA_SHA2_128S, 16, 7856 },
	{ PKCS11_CKP_SLH_DSA_SHAKE_128S, 16, 7856 },
	{ PKCS11_CKP_SLH_DSA_SHA2_128F, 16, 17088 },
	{ PKCS11_CKP_SLH_DSA_SHAKE_128F, 16, 17088 },
	{ PKCS11_CKP_SLH_DSA_SHA2_192S, 24, 16224 },
	{ PKCS11_CKP_SLH_DSA_SHAKE_192S, 24, 16224 },
	{ PKCS11_CKP_SLH_DSA_SHA2_192F, 24, 35664 },
	{ PKCS11_CKP_SLH_DSA_SHAKE_192F, 24, 35664 },
	{ PKCS11_CKP_SLH_DSA_SHA2_256S, 32, 29792 },
	{ PKCS11_CKP_SLH_DSA_SHAKE_256S, 32, 29792 },
	{ PKCS11_CKP_SLH_DSA_SHA2_256F, 32, 49856 },
	{ PKCS11_CKP_SLH_DSA_SHAKE_256F, 32, 49856 },
};

/* The SHAKE sets alternate with the SHA2 sets, the f with the s ones */
static uint32_t slhdsa_hash_type(int idx)
{
	return idx & 1 ? TEE_ALG_SHAKE256 : TEE_ALG_SHA256;
}

static uint32_t slhdsa_optimization(int idx)
{
	return idx & 2 ? TEE_ATTR_SLHDSA_FAST : TEE_ATTR_SLHDSA_SMALL;
}

static int slhdsa_set_index(struct obj_attrs *attrs)
{
	uint32_t param_set = 0;
	size_t n = 0;

	if (get_u32_attribute(attrs, PKCS11_CKA_PARAMETER_SET, &param_set))
		return -1;

	for (n = 0; n < ARRAY_SIZE(slhdsa_sets); n++)
		if (slhdsa_sets[n].param_set == param_set)
			return n;

	return -1;
}

size_t slhdsa_get_tee_key_size(struct obj_attrs *attrs)
{
	int idx = slhdsa_set_index(attrs);

	if (idx < 0)
		return 0;
	return slhdsa_sets[idx].n * 8;
}

uint32_t slhdsa_get_sig_len(struct obj_attrs *attrs)
{
	int idx = slhdsa_set_index(attrs);

	if (idx < 0)
		return 0;
	return slhdsa_sets[idx].sig_len;
}

/*
 * The TEE attributes of a key with value @value of @value_len bytes: the
 * parameter set, and the private key or the two halves of the public key.
 * @attrs has room for 4 attributes, which point into @value.
 */
static size_t slhdsa_tee_attrs(TEE_Attribute *attrs, int idx, bool private,
			       void *value, uint32_t value_len)
{
	size_t n = 0;

	TEE_InitValueAttribute(&attrs[n++], TEE_ATTR_HASH_TYPE,
			       slhdsa_hash_type(idx), 0);
	TEE_InitValueAttribute(&attrs[n++], TEE_ATTR_OPTIMIZATION,
			       slhdsa_optimization(idx), 0);
	if (private) {
		TEE_InitRefAttribute(&attrs[n++], TEE_ATTR_SLHDSA_PRIVATE_KEY,
				     value, value_len);
	} else {
		TEE_InitRefAttribute(&attrs[n++], TEE_ATTR_SLHDSA_PUBLIC_SEED,
				     value, value_len / 2);
		TEE_InitRefAttribute(&attrs[n++], TEE_ATTR_SLHDSA_ROOT,
				     (uint8_t *)value + value_len / 2,
				     value_len / 2);
	}

	return n;
}

/*
 * Check the key value of an imported SLH-DSA key: its length, and for a
 * private key that its root is the one of SK.seed and PK.seed, which the
 * TEE checks when the key is loaded.
 */
enum pkcs11_rc slhdsa_check_imported_attrs(struct obj_attrs *attrs)
{
	TEE_ObjectHandle tee_obj = TEE_HANDLE_NULL;
	TEE_Attribute tee_attrs[4] = { };
	TEE_Result res = TEE_ERROR_GENERIC;
	uint32_t set_len = 0;
	uint32_t val_len = 0;
	void *value = NULL;
	size_t count = 0;
	bool private = false;
	int idx = 0;

	/* An attribute of size 0 is a placeholder: the value is missing */
	if (get_attribute_ptr(attrs, PKCS11_CKA_PARAMETER_SET, NULL,
			      &set_len) || !set_len)
		return PKCS11_CKR_TEMPLATE_INCOMPLETE;
	idx = slhdsa_set_index(attrs);
	if (idx < 0)
		return PKCS11_CKR_ATTRIBUTE_VALUE_INVALID;

	if (get_attribute_ptr(attrs, PKCS11_CKA_VALUE, &value, &val_len) ||
	    !val_len)
		return PKCS11_CKR_TEMPLATE_INCOMPLETE;

	private = get_class(attrs) == PKCS11_CKO_PRIVATE_KEY;
	if (val_len != slhdsa_sets[idx].n * (private ? 4 : 2))
		return PKCS11_CKR_ATTRIBUTE_VALUE_INVALID;
	if (!private)
		return PKCS11_CKR_OK;

	count = slhdsa_tee_attrs(tee_attrs, idx, true, value, val_len);
	res = TEE_AllocateTransientObject(TEE_TYPE_SLHDSA_KEYPAIR,
					  slhdsa_sets[idx].n * 8, &tee_obj);
	if (res)
		return tee2pkcs_error(res);

	TEE_MaskPanics(true);
	res = TEE_PopulateTransientObject(tee_obj, tee_attrs, count);
	TEE_MaskPanics(false);
	TEE_FreeTransientObject(tee_obj);
	if (res == TEE_ERROR_BAD_PARAMETERS)
		return PKCS11_CKR_ATTRIBUTE_VALUE_INVALID;

	return tee2pkcs_error(res);
}

enum pkcs11_rc load_tee_slhdsa_key_attrs(TEE_Attribute **tee_attrs,
					 size_t *tee_count,
					 struct pkcs11_object *obj)
{
	TEE_Attribute *attrs = NULL;
	uint32_t size = 0;
	void *value = NULL;
	int idx = 0;

	assert(get_key_type(obj->attributes) == PKCS11_CKK_SLH_DSA);

	idx = slhdsa_set_index(obj->attributes);
	if (idx < 0 ||
	    get_attribute_ptr(obj->attributes, PKCS11_CKA_VALUE, &value,
			      &size) || !size)
		return PKCS11_CKR_GENERAL_ERROR;

	attrs = TEE_Malloc(4 * sizeof(TEE_Attribute),
			   TEE_USER_MEM_HINT_NO_FILL_ZERO);
	if (!attrs)
		return PKCS11_CKR_DEVICE_MEMORY;

	*tee_count = slhdsa_tee_attrs(attrs, idx,
				      get_class(obj->attributes) ==
				      PKCS11_CKO_PRIVATE_KEY, value, size);
	*tee_attrs = attrs;
	return PKCS11_CKR_OK;
}

enum pkcs11_rc generate_slhdsa_keys(struct pkcs11_attribute_head *proc_params,
				    struct obj_attrs **pub_head,
				    struct obj_attrs **priv_head)
{
	enum pkcs11_rc rc = PKCS11_CKR_GENERAL_ERROR;
	TEE_ObjectHandle tee_obj = TEE_HANDLE_NULL;
	TEE_Attribute tee_params[2] = { };
	TEE_Result res = TEE_ERROR_GENERIC;
	uint8_t pk[64] = { };
	uint32_t param_set = 0;
	size_t half_len = 0;
	size_t n = 0;
	int idx = 0;

	if (!proc_params || !*pub_head || !*priv_head)
		return PKCS11_CKR_TEMPLATE_INCONSISTENT;

	/*
	 * PKCS#11 v3.2: the private key template must not give the parameter
	 * set or the value: the parameter set of the pair comes from the
	 * public key template.
	 */
	if (remove_empty_attribute(pub_head, PKCS11_CKA_VALUE) ||
	    remove_empty_attribute(priv_head, PKCS11_CKA_VALUE) ||
	    remove_empty_attribute(priv_head, PKCS11_CKA_PARAMETER_SET)) {
		EMSG("Unexpected attribute(s) found");
		trace_attributes("public-key", *pub_head, 0);
		trace_attributes("private-key", *priv_head, 0);
		return PKCS11_CKR_TEMPLATE_INCONSISTENT;
	}

	/* The parameter set is given in the public key template */
	idx = slhdsa_set_index(*pub_head);
	if (idx < 0) {
		EMSG("Invalid CKA_PARAMETER_SET in public key template");
		return PKCS11_CKR_ATTRIBUTE_VALUE_INVALID;
	}
	param_set = slhdsa_sets[idx].param_set;
	n = slhdsa_sets[idx].n;

	res = TEE_AllocateTransientObject(TEE_TYPE_SLHDSA_KEYPAIR, n * 8,
					  &tee_obj);
	if (res) {
		EMSG("Transient alloc failed with %#"PRIx32, res);
		return tee2pkcs_error(res);
	}

	TEE_InitValueAttribute(&tee_params[0], TEE_ATTR_HASH_TYPE,
			       slhdsa_hash_type(idx), 0);
	TEE_InitValueAttribute(&tee_params[1], TEE_ATTR_OPTIMIZATION,
			       slhdsa_optimization(idx), 0);
	res = TEE_RestrictObjectUsage1(tee_obj, TEE_USAGE_EXTRACTABLE);
	if (!res) {
		TEE_MaskPanics(true);
		res = TEE_GenerateKey(tee_obj, n * 8, tee_params,
				      ARRAY_SIZE(tee_params));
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

	rc = tee2pkcs_add_attribute(priv_head, PKCS11_CKA_VALUE, tee_obj,
				    TEE_ATTR_SLHDSA_PRIVATE_KEY);
	if (rc)
		goto out;

	/* The public key is PK.seed || PK.root */
	half_len = n;
	res = TEE_GetObjectBufferAttribute(tee_obj,
					   TEE_ATTR_SLHDSA_PUBLIC_SEED, pk,
					   &half_len);
	if (!res && half_len == n) {
		half_len = n;
		res = TEE_GetObjectBufferAttribute(tee_obj,
						   TEE_ATTR_SLHDSA_ROOT,
						   pk + n, &half_len);
	}
	if (res || half_len != n) {
		rc = res ? tee2pkcs_error(res) : PKCS11_CKR_GENERAL_ERROR;
		goto out;
	}

	rc = add_attribute(pub_head, PKCS11_CKA_VALUE, pk, 2 * n);

out:
	TEE_FreeTransientObject(tee_obj);

	return rc;
}
