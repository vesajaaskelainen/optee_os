// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2026, Vaisala Oyj
 */

#include <assert.h>
#include <pkcs11_ta.h>
#include <string_ext.h>
#include <tee_internal_api.h>
#include <tee_internal_api_extensions.h>
#include <util.h>

#include "attributes.h"
#include "object.h"
#include "pkcs11_attributes.h"
#include "processing.h"
#include "processing_x25519.h"
#include "serializer.h"

/* PrintableString "curve25519" (RFC 7748) */
static const uint8_t curve25519_name_der[] = {
	0x13, 0x0a, 'c', 'u', 'r', 'v', 'e', '2', '5', '5', '1', '9',
};

/* OID 1.3.101.110, id-X25519 (RFC 8410) */
static const uint8_t curve25519_oid_der[] = {
	0x06, 0x03, 0x2b, 0x65, 0x6e,
};

/* The u-coordinate 9 of the base point, little endian (RFC 7748) */
static const uint8_t x25519_base_point[X25519_KEY_SIZE] = { 9 };

bool ec_params_is_curve25519(const void *ec_params, size_t size)
{
	return (size == sizeof(curve25519_name_der) &&
		!TEE_MemCompare(ec_params, curve25519_name_der, size)) ||
	       (size == sizeof(curve25519_oid_der) &&
		!TEE_MemCompare(ec_params, curve25519_oid_der, size));
}

/* Public value of a private value: X25519 of it and the base point */
static enum pkcs11_rc x25519_public_value(const void *priv, void *pub)
{
	enum pkcs11_rc rc = PKCS11_CKR_GENERAL_ERROR;
	TEE_OperationHandle op = TEE_HANDLE_NULL;
	TEE_ObjectHandle key = TEE_HANDLE_NULL;
	TEE_ObjectHandle out = TEE_HANDLE_NULL;
	TEE_Attribute attrs[2] = { };
	TEE_Result res = TEE_ERROR_GENERIC;
	size_t size = X25519_KEY_SIZE;

	res = TEE_AllocateOperation(&op, TEE_ALG_X25519, TEE_MODE_DERIVE,
				    X25519_KEY_BITS);
	if (res)
		goto out;

	res = TEE_AllocateTransientObject(TEE_TYPE_X25519_KEYPAIR,
					  X25519_KEY_BITS, &key);
	if (res)
		goto out;

	/*
	 * The key needs a public value the derivation does not use: give
	 * the base point until the public value is known.
	 */
	TEE_InitRefAttribute(attrs, TEE_ATTR_X25519_PRIVATE_VALUE, priv,
			     X25519_KEY_SIZE);
	TEE_InitRefAttribute(attrs + 1, TEE_ATTR_X25519_PUBLIC_VALUE,
			     x25519_base_point, X25519_KEY_SIZE);
	res = TEE_PopulateTransientObject(key, attrs, ARRAY_SIZE(attrs));
	if (res)
		goto out;

	res = TEE_SetOperationKey(op, key);
	if (res)
		goto out;

	res = TEE_AllocateTransientObject(TEE_TYPE_GENERIC_SECRET,
					  X25519_KEY_BITS, &out);
	if (res)
		goto out;

	TEE_DeriveKey(op, attrs + 1, 1, out);

	res = TEE_GetObjectBufferAttribute(out, TEE_ATTR_SECRET_VALUE, pub,
					   &size);
	if (!res && size != X25519_KEY_SIZE)
		res = TEE_ERROR_GENERIC;
out:
	rc = tee2pkcs_error(res);
	TEE_FreeTransientObject(out);
	TEE_FreeTransientObject(key);
	TEE_FreeOperation(op);

	return rc;
}

enum pkcs11_rc check_x25519_key_attrs(struct obj_attrs **head)
{
	enum pkcs11_rc rc = PKCS11_CKR_GENERAL_ERROR;
	uint8_t pub[X25519_KEY_SIZE] = { };
	void *a_ptr = NULL;
	uint32_t a_size = 0;

	assert(get_key_type(*head) == PKCS11_CKK_EC_MONTGOMERY);

	if (get_attribute_ptr(*head, PKCS11_CKA_EC_PARAMS, &a_ptr, &a_size) ||
	    !a_ptr)
		return PKCS11_CKR_TEMPLATE_INCOMPLETE;

	if (!ec_params_is_curve25519(a_ptr, a_size))
		return PKCS11_CKR_CURVE_NOT_SUPPORTED;

	switch (get_class(*head)) {
	case PKCS11_CKO_PUBLIC_KEY:
		if (get_attribute_ptr(*head, PKCS11_CKA_EC_POINT, NULL,
				      &a_size) || a_size != X25519_KEY_SIZE)
			return PKCS11_CKR_ATTRIBUTE_VALUE_INVALID;

		return PKCS11_CKR_OK;
	case PKCS11_CKO_PRIVATE_KEY:
		if (get_attribute_ptr(*head, PKCS11_CKA_VALUE, &a_ptr,
				      &a_size) || a_size != X25519_KEY_SIZE)
			return PKCS11_CKR_ATTRIBUTE_VALUE_INVALID;

		rc = x25519_public_value(a_ptr, pub);
		if (!rc)
			rc = add_attribute(head,
					   PKCS11_CKA_OPTEE_HIDDEN_EC_POINT,
					   pub, sizeof(pub));
		return rc;
	default:
		return PKCS11_CKR_TEMPLATE_INCONSISTENT;
	}
}

enum pkcs11_rc generate_x25519_keys(struct pkcs11_attribute_head *proc_params,
				    struct obj_attrs **pub_head,
				    struct obj_attrs **priv_head)
{
	enum pkcs11_rc rc = PKCS11_CKR_GENERAL_ERROR;
	TEE_ObjectHandle tee_obj = TEE_HANDLE_NULL;
	TEE_Result res = TEE_ERROR_GENERIC;
	void *a_ptr = NULL;
	uint32_t a_size = 0;

	if (!proc_params || !*pub_head || !*priv_head)
		return PKCS11_CKR_TEMPLATE_INCONSISTENT;

	if (remove_empty_attribute(pub_head, PKCS11_CKA_EC_POINT) ||
	    remove_empty_attribute(priv_head, PKCS11_CKA_VALUE) ||
	    remove_empty_attribute(priv_head, PKCS11_CKA_EC_PARAMS)) {
		EMSG("Unexpected attribute(s) found");
		return PKCS11_CKR_TEMPLATE_INCONSISTENT;
	}

	if (get_attribute_ptr(*pub_head, PKCS11_CKA_EC_PARAMS, &a_ptr,
			      &a_size) || !a_ptr)
		return PKCS11_CKR_TEMPLATE_INCOMPLETE;

	if (!ec_params_is_curve25519(a_ptr, a_size))
		return PKCS11_CKR_CURVE_NOT_SUPPORTED;

	res = TEE_AllocateTransientObject(TEE_TYPE_X25519_KEYPAIR,
					  X25519_KEY_BITS, &tee_obj);
	if (res)
		return tee2pkcs_error(res);

	res = TEE_RestrictObjectUsage1(tee_obj, TEE_USAGE_EXTRACTABLE);
	if (!res)
		res = TEE_GenerateKey(tee_obj, X25519_KEY_BITS, NULL, 0);
	if (res) {
		rc = tee2pkcs_error(res);
		goto out;
	}

	/* The private key has the EC_PARAMS of the public key */
	rc = add_attribute(priv_head, PKCS11_CKA_EC_PARAMS, a_ptr, a_size);
	if (rc)
		goto out;

	rc = tee2pkcs_add_attribute(priv_head, PKCS11_CKA_VALUE, tee_obj,
				    TEE_ATTR_X25519_PRIVATE_VALUE);
	if (rc)
		goto out;

	/* PKCS#11 has no public value with a private key, the TEE does */
	rc = tee2pkcs_add_attribute(priv_head, PKCS11_CKA_OPTEE_HIDDEN_EC_POINT,
				    tee_obj, TEE_ATTR_X25519_PUBLIC_VALUE);
	if (rc)
		goto out;

	rc = tee2pkcs_add_attribute(pub_head, PKCS11_CKA_EC_POINT, tee_obj,
				    TEE_ATTR_X25519_PUBLIC_VALUE);
out:
	TEE_FreeTransientObject(tee_obj);

	return rc;
}

enum pkcs11_rc load_tee_x25519_key_attrs(TEE_Attribute **tee_attrs,
					 size_t *tee_count,
					 struct pkcs11_object *obj)
{
	TEE_Attribute *attrs = NULL;
	void *priv = NULL;
	void *pub = NULL;
	uint32_t priv_size = 0;
	uint32_t pub_size = 0;

	assert(get_key_type(obj->attributes) == PKCS11_CKK_EC_MONTGOMERY &&
	       get_class(obj->attributes) == PKCS11_CKO_PRIVATE_KEY);

	if (get_attribute_ptr(obj->attributes, PKCS11_CKA_VALUE, &priv,
			      &priv_size) ||
	    get_attribute_ptr(obj->attributes,
			      PKCS11_CKA_OPTEE_HIDDEN_EC_POINT, &pub,
			      &pub_size) ||
	    priv_size != X25519_KEY_SIZE || pub_size != X25519_KEY_SIZE)
		return PKCS11_CKR_GENERAL_ERROR;

	attrs = TEE_Malloc(2 * sizeof(*attrs), TEE_MALLOC_FILL_ZERO);
	if (!attrs)
		return PKCS11_CKR_DEVICE_MEMORY;

	TEE_InitRefAttribute(attrs, TEE_ATTR_X25519_PRIVATE_VALUE, priv,
			     priv_size);
	TEE_InitRefAttribute(attrs + 1, TEE_ATTR_X25519_PUBLIC_VALUE, pub,
			     pub_size);

	*tee_attrs = attrs;
	*tee_count = 2;

	return PKCS11_CKR_OK;
}

enum pkcs11_rc pkcs2tee_param_x25519(struct pkcs11_attribute_head *proc_params,
				     void **pub_data)
{
	enum pkcs11_rc rc = PKCS11_CKR_GENERAL_ERROR;
	struct serialargs args = { };
	uint32_t kdf = 0;
	uint32_t shared_size = 0;
	uint32_t pub_size = 0;

	serialargs_init(&args, proc_params->data, proc_params->size);

	rc = serialargs_get_u32(&args, &kdf);
	if (!rc)
		rc = serialargs_get_u32(&args, &shared_size);
	if (rc)
		return rc;

	/* CKD_NULL takes no shared data */
	if (kdf != PKCS11_CKD_NULL || shared_size)
		return PKCS11_CKR_MECHANISM_PARAM_INVALID;

	rc = serialargs_get_u32(&args, &pub_size);
	if (rc)
		return rc;

	/* PKCS#11 3.2 6.3.16: the public value of RFC 7748 */
	if (pub_size != X25519_KEY_SIZE)
		return PKCS11_CKR_MECHANISM_PARAM_INVALID;

	rc = serialargs_get_ptr(&args, pub_data, pub_size);
	if (rc)
		return rc;

	if (serialargs_remaining_bytes(&args))
		return PKCS11_CKR_ARGUMENTS_BAD;

	return PKCS11_CKR_OK;
}
