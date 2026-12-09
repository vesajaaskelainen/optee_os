// SPDX-License-Identifier: BSD-2-Clause
/*
 * ML-KEM (FIPS 203) keys and key encapsulation, PKCS#11 v3.2 section 6.68.
 */

#include <assert.h>
#include <pkcs11_ta.h>
#include <string.h>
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

static const struct {
	uint32_t param_set;
	uint32_t tee_size;
	uint32_t ek_len;
	uint32_t dk_len;
	uint32_t ct_len;
} mlkem_sets[] = {
	{ PKCS11_CKP_ML_KEM_512, 512, 800, 1632, 768 },
	{ PKCS11_CKP_ML_KEM_768, 768, 1184, 2400, 1088 },
	{ PKCS11_CKP_ML_KEM_1024, 1024, 1568, 3168, 1568 },
};

#define MLKEM_SEED_LEN		64	/* d || z */

static int mlkem_set_index(struct obj_attrs *attrs)
{
	uint32_t param_set = 0;
	size_t n = 0;

	if (get_u32_attribute(attrs, PKCS11_CKA_PARAMETER_SET, &param_set))
		return -1;

	for (n = 0; n < ARRAY_SIZE(mlkem_sets); n++)
		if (mlkem_sets[n].param_set == param_set)
			return n;

	return -1;
}

size_t mlkem_get_tee_key_size(struct obj_attrs *attrs)
{
	int idx = mlkem_set_index(attrs);

	if (idx < 0)
		return 0;

	return mlkem_sets[idx].tee_size;
}

size_t mlkem_ciphertext_size(struct obj_attrs *attrs)
{
	int idx = mlkem_set_index(attrs);

	if (idx < 0)
		return 0;

	return mlkem_sets[idx].ct_len;
}

/*
 * Load the private key values in a transient TEE key: the TEE checks that
 * the seed and the decapsulation key match, and that the decapsulation key
 * passes the checks of FIPS 203 section 7.3.
 */
static enum pkcs11_rc mlkem_check_private_key(struct obj_attrs *attrs,
					      int idx)
{
	TEE_ObjectHandle tee_obj = TEE_HANDLE_NULL;
	TEE_Attribute tee_attrs[2] = { };
	TEE_Result res = TEE_ERROR_GENERIC;
	uint32_t size = 0;
	void *ptr = NULL;
	size_t n = 0;

	if (!get_attribute_ptr(attrs, PKCS11_CKA_SEED, &ptr, &size) && size)
		TEE_InitRefAttribute(&tee_attrs[n++], TEE_ATTR_MLKEM_SEED, ptr,
				     size);
	if (!get_attribute_ptr(attrs, PKCS11_CKA_VALUE, &ptr, &size) && size)
		TEE_InitRefAttribute(&tee_attrs[n++],
				     TEE_ATTR_MLKEM_PRIVATE_VALUE, ptr, size);

	res = TEE_AllocateTransientObject(TEE_TYPE_MLKEM_KEYPAIR,
					  mlkem_sets[idx].tee_size, &tee_obj);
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

/* The TEE checks an encapsulation key as FIPS 203 section 7.2 requires */
static enum pkcs11_rc mlkem_check_public_key(struct obj_attrs *attrs,
					     int idx)
{
	TEE_ObjectHandle tee_obj = TEE_HANDLE_NULL;
	TEE_Attribute tee_attr = { };
	TEE_Result res = TEE_ERROR_GENERIC;
	uint32_t size = 0;
	void *ptr = NULL;

	if (get_attribute_ptr(attrs, PKCS11_CKA_VALUE, &ptr, &size))
		return PKCS11_CKR_TEMPLATE_INCOMPLETE;
	TEE_InitRefAttribute(&tee_attr, TEE_ATTR_MLKEM_PUBLIC_VALUE, ptr,
			     size);

	res = TEE_AllocateTransientObject(TEE_TYPE_MLKEM_PUBLIC_KEY,
					  mlkem_sets[idx].tee_size, &tee_obj);
	if (res)
		return tee2pkcs_error(res);

	TEE_MaskPanics(true);
	res = TEE_PopulateTransientObject(tee_obj, &tee_attr, 1);
	TEE_MaskPanics(false);
	TEE_FreeTransientObject(tee_obj);
	if (res == TEE_ERROR_BAD_PARAMETERS)
		return PKCS11_CKR_ATTRIBUTE_VALUE_INVALID;

	return tee2pkcs_error(res);
}

/*
 * Check the key values of an imported ML-KEM key: their lengths, and that
 * they are valid. A private key has the seed, the decapsulation key or
 * both, which must then match.
 */
enum pkcs11_rc mlkem_check_imported_attrs(struct obj_attrs *attrs)
{
	uint32_t seed_len = 0;
	uint32_t val_len = 0;
	uint32_t set_len = 0;
	int idx = 0;

	/* An attribute of size 0 is a placeholder: the value is missing */
	if (get_attribute_ptr(attrs, PKCS11_CKA_PARAMETER_SET, NULL,
			      &set_len) || !set_len)
		return PKCS11_CKR_TEMPLATE_INCOMPLETE;
	idx = mlkem_set_index(attrs);
	if (idx < 0)
		return PKCS11_CKR_ATTRIBUTE_VALUE_INVALID;

	if (get_attribute_ptr(attrs, PKCS11_CKA_VALUE, NULL, &val_len))
		val_len = 0;

	if (get_class(attrs) == PKCS11_CKO_PUBLIC_KEY) {
		if (!val_len)
			return PKCS11_CKR_TEMPLATE_INCOMPLETE;
		if (val_len != mlkem_sets[idx].ek_len)
			return PKCS11_CKR_ATTRIBUTE_VALUE_INVALID;
		return mlkem_check_public_key(attrs, idx);
	}

	if (get_attribute_ptr(attrs, PKCS11_CKA_SEED, NULL, &seed_len))
		seed_len = 0;
	if (!seed_len && !val_len)
		return PKCS11_CKR_TEMPLATE_INCOMPLETE;
	if ((seed_len && seed_len != MLKEM_SEED_LEN) ||
	    (val_len && val_len != mlkem_sets[idx].dk_len))
		return PKCS11_CKR_ATTRIBUTE_VALUE_INVALID;

	return mlkem_check_private_key(attrs, idx);
}

enum pkcs11_rc load_tee_mlkem_key_attrs(TEE_Attribute **tee_attrs,
					size_t *tee_count,
					struct pkcs11_object *obj)
{
	TEE_Attribute *attrs = NULL;
	size_t count = 0;

	assert(get_key_type(obj->attributes) == PKCS11_CKK_ML_KEM);

	attrs = TEE_Malloc(2 * sizeof(TEE_Attribute),
			   TEE_USER_MEM_HINT_NO_FILL_ZERO);
	if (!attrs)
		return PKCS11_CKR_DEVICE_MEMORY;

	switch (get_class(obj->attributes)) {
	case PKCS11_CKO_PUBLIC_KEY:
		if (pkcs2tee_load_attr(&attrs[count],
				       TEE_ATTR_MLKEM_PUBLIC_VALUE, obj,
				       PKCS11_CKA_VALUE))
			count++;
		break;
	case PKCS11_CKO_PRIVATE_KEY:
		/*
		 * The seed, the decapsulation key or both. The TEE derives
		 * the encapsulation key and checks that both values match.
		 * An imported key has an empty placeholder for a missing one.
		 */
		if (pkcs2tee_load_attr(&attrs[count], TEE_ATTR_MLKEM_SEED, obj,
				       PKCS11_CKA_SEED) &&
		    attrs[count].content.ref.length)
			count++;
		if (pkcs2tee_load_attr(&attrs[count],
				       TEE_ATTR_MLKEM_PRIVATE_VALUE, obj,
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

enum pkcs11_rc generate_mlkem_keys(struct pkcs11_attribute_head *proc_params,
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

	idx = mlkem_set_index(*pub_head);
	if (idx < 0) {
		EMSG("Invalid CKA_PARAMETER_SET in public key template");
		return PKCS11_CKR_ATTRIBUTE_VALUE_INVALID;
	}
	param_set = mlkem_sets[idx].param_set;

	res = TEE_AllocateTransientObject(TEE_TYPE_MLKEM_KEYPAIR,
					  mlkem_sets[idx].tee_size, &tee_obj);
	if (res) {
		EMSG("Transient alloc failed with %#"PRIx32, res);
		return tee2pkcs_error(res);
	}

	res = TEE_RestrictObjectUsage1(tee_obj, TEE_USAGE_EXTRACTABLE);
	if (!res) {
		TEE_MaskPanics(true);
		res = TEE_GenerateKey(tee_obj, mlkem_sets[idx].tee_size, NULL,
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
				    TEE_ATTR_MLKEM_SEED);
	if (rc)
		goto out;

	rc = tee2pkcs_add_attribute(priv_head, PKCS11_CKA_VALUE, tee_obj,
				    TEE_ATTR_MLKEM_PRIVATE_VALUE);
	if (rc)
		goto out;

	rc = tee2pkcs_add_attribute(pub_head, PKCS11_CKA_VALUE, tee_obj,
				    TEE_ATTR_MLKEM_PUBLIC_VALUE);

out:
	TEE_FreeTransientObject(tee_obj);

	return rc;
}

/* CKM_ML_KEM has no parameters */
enum pkcs11_rc
pkcs2tee_proc_params_mlkem(struct pkcs11_attribute_head *proc_params)
{
	if (proc_params->size)
		return PKCS11_CKR_MECHANISM_PARAM_INVALID;

	return PKCS11_CKR_OK;
}

/*
 * Encapsulate (@in = NULL) or decapsulate (@in = ciphertext) with the TEE
 * operation of the active processing, giving the 32-byte shared secret in
 * @ss. For encapsulation, @out receives the ciphertext of size *@out_size.
 */
enum pkcs11_rc mlkem_kem(struct pkcs11_session *session, enum processing_func
			 function, const void *in, size_t in_size, void *out,
			 size_t *out_size, uint8_t ss[PKCS11_MLKEM_SS_LEN])
{
	struct active_processing *proc = session->processing;
	TEE_ObjectHandle ss_obj = TEE_HANDLE_NULL;
	TEE_Result res = TEE_ERROR_GENERIC;
	size_t ss_len = PKCS11_MLKEM_SS_LEN;

	res = TEE_AllocateTransientObject(TEE_TYPE_GENERIC_SECRET,
					  PKCS11_MLKEM_SS_LEN * 8, &ss_obj);
	if (res)
		return tee2pkcs_error(res);

	TEE_MaskPanics(true);
	if (function == PKCS11_FUNCTION_ENCAPSULATE)
		res = TEE_EncapsulateKey(proc->tee_op_handle,
					 PKCS11_MLKEM_SS_LEN * 8, NULL, 0, out,
					 out_size, ss_obj);
	else
		res = TEE_DecapsulateKey(proc->tee_op_handle,
					 PKCS11_MLKEM_SS_LEN * 8, NULL, 0, in,
					 in_size, ss_obj);
	TEE_MaskPanics(false);
	if (!res)
		res = TEE_GetObjectBufferAttribute(ss_obj,
						   TEE_ATTR_SECRET_VALUE, ss,
						   &ss_len);
	TEE_FreeTransientObject(ss_obj);

	if (res)
		return tee2pkcs_error(res);
	if (ss_len != PKCS11_MLKEM_SS_LEN)
		return PKCS11_CKR_GENERAL_ERROR;

	return PKCS11_CKR_OK;
}
