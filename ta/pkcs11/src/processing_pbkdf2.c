// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2026, Vaisala Oyj
 */

#include <pkcs11_ta.h>
#include <string_ext.h>
#include <tee_api_defines_extensions.h>
#include <tee_internal_api.h>
#include <util.h>

#include "attributes.h"
#include "pkcs11_attributes.h"
#include "processing.h"
#include "processing_pbkdf2.h"
#include "serializer.h"

/* Sizes of TEE_TYPE_PBKDF2_PASSWORD and TEE_TYPE_GENERIC_SECRET objects */
#define PBKDF2_PASSWORD_MAX_SIZE	512
#define PBKDF2_KEY_MAX_SIZE		512

static enum pkcs11_rc pkcs2tee_pbkdf2_prf(uint32_t prf, uint32_t *tee_algo)
{
	switch (prf) {
	case PKCS11_CKP_PKCS5_PBKD2_HMAC_SHA1:
		*tee_algo = TEE_ALG_PBKDF2_HMAC_SHA1_DERIVE_KEY;
		break;
	case PKCS11_CKP_PKCS5_PBKD2_HMAC_SHA224:
		*tee_algo = TEE_ALG_PBKDF2_HMAC_SHA224_DERIVE_KEY;
		break;
	case PKCS11_CKP_PKCS5_PBKD2_HMAC_SHA256:
		*tee_algo = TEE_ALG_PBKDF2_HMAC_SHA256_DERIVE_KEY;
		break;
	case PKCS11_CKP_PKCS5_PBKD2_HMAC_SHA384:
		*tee_algo = TEE_ALG_PBKDF2_HMAC_SHA384_DERIVE_KEY;
		break;
	case PKCS11_CKP_PKCS5_PBKD2_HMAC_SHA512:
		*tee_algo = TEE_ALG_PBKDF2_HMAC_SHA512_DERIVE_KEY;
		break;
	default:
		return PKCS11_CKR_MECHANISM_PARAM_INVALID;
	}

	return PKCS11_CKR_OK;
}

static enum pkcs11_rc pbkdf2(uint32_t tee_algo, const void *password,
			     uint32_t password_len, const void *salt,
			     uint32_t salt_len, uint32_t iterations,
			     void *out, uint32_t out_len)
{
	enum pkcs11_rc rc = PKCS11_CKR_GENERAL_ERROR;
	TEE_OperationHandle op = TEE_HANDLE_NULL;
	TEE_ObjectHandle pwd_obj = TEE_HANDLE_NULL;
	TEE_ObjectHandle key_obj = TEE_HANDLE_NULL;
	TEE_Attribute attrs[3] = { };
	TEE_Result res = TEE_ERROR_GENERIC;
	void *value = NULL;
	size_t value_len = 0;

	res = TEE_AllocateOperation(&op, tee_algo, TEE_MODE_DERIVE,
				    PBKDF2_PASSWORD_MAX_SIZE * 8);
	if (res) {
		rc = tee2pkcs_error(res);
		goto out;
	}

	res = TEE_AllocateTransientObject(TEE_TYPE_PBKDF2_PASSWORD,
					  password_len * 8, &pwd_obj);
	if (res) {
		rc = tee2pkcs_error(res);
		goto out;
	}

	TEE_InitRefAttribute(attrs, TEE_ATTR_PBKDF2_PASSWORD, password,
			     password_len);
	res = TEE_PopulateTransientObject(pwd_obj, attrs, 1);
	if (res) {
		rc = tee2pkcs_error(res);
		goto out;
	}

	res = TEE_SetOperationKey(op, pwd_obj);
	if (res) {
		rc = tee2pkcs_error(res);
		goto out;
	}

	res = TEE_AllocateTransientObject(TEE_TYPE_GENERIC_SECRET, out_len * 8,
					  &key_obj);
	if (res) {
		rc = tee2pkcs_error(res);
		goto out;
	}

	TEE_InitRefAttribute(attrs, TEE_ATTR_PBKDF2_SALT, salt, salt_len);
	TEE_InitValueAttribute(attrs + 1, TEE_ATTR_PBKDF2_ITERATION_COUNT,
			       iterations, 0);
	TEE_InitValueAttribute(attrs + 2, TEE_ATTR_PBKDF2_DKM_LENGTH,
			       out_len, 0);
	/*
	 * The salt and the iteration count come from the client: parameters
	 * the TEE refuses must not panic the TA, which all clients share
	 */
	TEE_MaskPanics(true);
	res = TEE_DeriveKey_PS(op, attrs, ARRAY_SIZE(attrs), key_obj);
	TEE_MaskPanics(false);
	if (res == TEE_PANIC_BAD_PARAMETERS ||
	    res == TEE_PANIC_MISSING_PARAMETER) {
		rc = PKCS11_CKR_MECHANISM_PARAM_INVALID;
		goto out;
	}
	if (res) {
		rc = PKCS11_CKR_FUNCTION_FAILED;
		goto out;
	}

	rc = alloc_get_tee_attribute_data(key_obj, TEE_ATTR_SECRET_VALUE,
					  &value, &value_len);
	if (rc)
		goto out;

	if (value_len == out_len)
		TEE_MemMove(out, value, out_len);
	else
		rc = PKCS11_CKR_GENERAL_ERROR;

	memzero_explicit(value, value_len);
	TEE_Free(value);
out:
	TEE_FreeTransientObject(key_obj);
	TEE_FreeTransientObject(pwd_obj);
	TEE_FreeOperation(op);

	return rc;
}

enum pkcs11_rc
generate_pbkdf2_key_value(struct pkcs11_attribute_head *proc_params,
			  struct obj_attrs **head)
{
	enum pkcs11_rc rc = PKCS11_CKR_GENERAL_ERROR;
	struct serialargs args = { };
	uint32_t salt_source = 0;
	uint32_t salt_len = 0;
	void *salt = NULL;
	uint32_t iterations = 0;
	uint32_t prf = 0;
	uint32_t prf_data_len = 0;
	void *prf_data = NULL;
	uint32_t password_len = 0;
	void *password = NULL;
	uint32_t tee_algo = 0;
	uint32_t value_len = 0;
	void *value = NULL;

	serialargs_init(&args, proc_params->data, proc_params->size);

	rc = serialargs_get_u32(&args, &salt_source);
	if (!rc)
		rc = serialargs_get_u32(&args, &salt_len);
	if (!rc)
		rc = serialargs_get_ptr(&args, &salt, salt_len);
	if (!rc)
		rc = serialargs_get_u32(&args, &iterations);
	if (!rc)
		rc = serialargs_get_u32(&args, &prf);
	if (!rc)
		rc = serialargs_get_u32(&args, &prf_data_len);
	if (!rc)
		rc = serialargs_get_ptr(&args, &prf_data, prf_data_len);
	if (!rc)
		rc = serialargs_get_u32(&args, &password_len);
	if (!rc)
		rc = serialargs_get_ptr(&args, &password, password_len);
	if (rc)
		return rc;

	if (serialargs_remaining_bytes(&args))
		return PKCS11_CKR_ARGUMENTS_BAD;

	/* No PRF defined for this mechanism takes data, see Table 187 */
	if (salt_source != PKCS11_CKZ_SALT_SPECIFIED || !iterations ||
	    prf_data_len || password_len > PBKDF2_PASSWORD_MAX_SIZE)
		return PKCS11_CKR_MECHANISM_PARAM_INVALID;

	rc = pkcs2tee_pbkdf2_prf(prf, &tee_algo);
	if (rc)
		return rc;

	rc = get_u32_attribute(*head, PKCS11_CKA_VALUE_LEN, &value_len);
	if (rc)
		return PKCS11_CKR_TEMPLATE_INCOMPLETE;

	if (!value_len || value_len > PBKDF2_KEY_MAX_SIZE)
		return PKCS11_CKR_KEY_SIZE_RANGE;

	/* Remove the default empty value attribute if found */
	rc = remove_empty_attribute(head, PKCS11_CKA_VALUE);
	if (rc != PKCS11_CKR_OK && rc != PKCS11_RV_NOT_FOUND)
		return PKCS11_CKR_GENERAL_ERROR;

	value = TEE_Malloc(value_len, TEE_MALLOC_FILL_ZERO);
	if (!value)
		return PKCS11_CKR_DEVICE_MEMORY;

	rc = pbkdf2(tee_algo, password, password_len, salt, salt_len,
		    iterations, value, value_len);
	if (!rc)
		rc = add_attribute(head, PKCS11_CKA_VALUE, value, value_len);
	if (!rc)
		rc = set_check_value_attr(head);

	memzero_explicit(value, value_len);
	TEE_Free(value);

	return rc;
}
