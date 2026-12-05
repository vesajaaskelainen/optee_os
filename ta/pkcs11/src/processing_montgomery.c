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
#include "processing_montgomery.h"
#include "serializer.h"

/* PrintableString "curve25519" and "curve448" (RFC 7748) */
static const uint8_t curve25519_name_der[] = {
	0x13, 0x0a, 'c', 'u', 'r', 'v', 'e', '2', '5', '5', '1', '9',
};

static const uint8_t curve448_name_der[] = {
	0x13, 0x08, 'c', 'u', 'r', 'v', 'e', '4', '4', '8',
};

/* OID 1.3.101.110 id-X25519 and 1.3.101.111 id-X448 (RFC 8410) */
static const uint8_t curve25519_oid_der[] = {
	0x06, 0x03, 0x2b, 0x65, 0x6e,
};

static const uint8_t curve448_oid_der[] = {
	0x06, 0x03, 0x2b, 0x65, 0x6f,
};

/* The u-coordinate of the base point, little endian (RFC 7748) */
static const uint8_t x25519_base_point[] = { 9 };
static const uint8_t x448_base_point[] = { 5 };

struct montgomery_curve {
	const uint8_t *name_der;
	size_t name_size;
	const uint8_t *oid_der;
	size_t oid_size;
	const uint8_t *base_point;
	size_t base_point_size;
	/* Size of the keys in bytes, and of the TEE key in bits */
	size_t key_size;
	uint32_t tee_bits;
	uint32_t tee_type;
	uint32_t tee_algo;
	uint32_t tee_curve;
	uint32_t attr_priv;
	uint32_t attr_pub;
	/* Field size in bits, of PKCS#11 mechanism information */
	uint32_t field_bits;
};

#define MONTGOMERY_CURVE(_name, _x, _X, _key_size, _tee_bits, _field, \
			 _tee_curve) \
	{ \
		.name_der = _name ## _name_der, \
		.name_size = sizeof(_name ## _name_der), \
		.oid_der = _name ## _oid_der, \
		.oid_size = sizeof(_name ## _oid_der), \
		.base_point = _x ## _base_point, \
		.base_point_size = sizeof(_x ## _base_point), \
		.key_size = (_key_size), \
		.tee_bits = (_tee_bits), \
		.tee_type = TEE_TYPE_ ## _X ## _KEYPAIR, \
		.tee_algo = TEE_ALG_ ## _X, \
		.tee_curve = (_tee_curve), \
		.attr_priv = TEE_ATTR_ ## _X ## _PRIVATE_VALUE, \
		.attr_pub = TEE_ATTR_ ## _X ## _PUBLIC_VALUE, \
		.field_bits = (_field), \
	}

static const struct montgomery_curve montgomery_curves[] = {
	MONTGOMERY_CURVE(curve25519, x25519, X25519, 32, 256, 255,
			 TEE_ECC_CURVE_25519),
	MONTGOMERY_CURVE(curve448, x448, X448, 56, 448, 448,
			 TEE_ECC_CURVE_448),
};

static bool curve_supported(const struct montgomery_curve *curve)
{
	return TEE_IsAlgorithmSupported(curve->tee_algo, curve->tee_curve) ==
	       TEE_SUCCESS;
}

/* The curve of CKA_EC_PARAMS, if the TEE supports it */
static const struct montgomery_curve *get_curve(const void *ec_params,
						size_t size)
{
	const struct montgomery_curve *curve = NULL;
	size_t n = 0;

	for (n = 0; n < ARRAY_SIZE(montgomery_curves); n++) {
		curve = montgomery_curves + n;

		if ((size == curve->name_size &&
		     !TEE_MemCompare(ec_params, curve->name_der, size)) ||
		    (size == curve->oid_size &&
		     !TEE_MemCompare(ec_params, curve->oid_der, size)))
			return curve_supported(curve) ? curve : NULL;
	}

	return NULL;
}

static const struct montgomery_curve *
get_object_curve(struct obj_attrs *head)
{
	void *a_ptr = NULL;
	uint32_t a_size = 0;

	if (get_attribute_ptr(head, PKCS11_CKA_EC_PARAMS, &a_ptr, &a_size) ||
	    !a_ptr)
		return NULL;

	return get_curve(a_ptr, a_size);
}

size_t montgomery_key_bits(const void *ec_params, size_t size)
{
	const struct montgomery_curve *curve = get_curve(ec_params, size);

	if (!curve)
		return 0;

	return curve->tee_bits;
}

uint32_t montgomery_max_field_bits(void)
{
	uint32_t bits = 0;
	size_t n = 0;

	for (n = 0; n < ARRAY_SIZE(montgomery_curves); n++)
		if (curve_supported(montgomery_curves + n))
			bits = MAX(bits, montgomery_curves[n].field_bits);

	return bits;
}

/* Public value of a private value: X25519 or X448 of it and the base point */
static enum pkcs11_rc public_value(const struct montgomery_curve *curve,
				   const void *priv, void *pub)
{
	enum pkcs11_rc rc = PKCS11_CKR_GENERAL_ERROR;
	uint8_t base[MONTGOMERY_MAX_KEY_SIZE] = { };
	TEE_OperationHandle op = TEE_HANDLE_NULL;
	TEE_ObjectHandle key = TEE_HANDLE_NULL;
	TEE_ObjectHandle out = TEE_HANDLE_NULL;
	TEE_Attribute attrs[2] = { };
	TEE_Result res = TEE_ERROR_GENERIC;
	size_t size = curve->key_size;

	TEE_MemMove(base, curve->base_point, curve->base_point_size);

	res = TEE_AllocateOperation(&op, curve->tee_algo, TEE_MODE_DERIVE,
				    curve->tee_bits);
	if (res)
		goto out;

	res = TEE_AllocateTransientObject(curve->tee_type, curve->tee_bits,
					  &key);
	if (res)
		goto out;

	/*
	 * The key needs a public value the derivation does not use: give
	 * the base point until the public value is known.
	 */
	TEE_InitRefAttribute(attrs, curve->attr_priv, priv, curve->key_size);
	TEE_InitRefAttribute(attrs + 1, curve->attr_pub, base,
			     curve->key_size);
	res = TEE_PopulateTransientObject(key, attrs, ARRAY_SIZE(attrs));
	if (res)
		goto out;

	res = TEE_SetOperationKey(op, key);
	if (res)
		goto out;

	res = TEE_AllocateTransientObject(TEE_TYPE_GENERIC_SECRET,
					  curve->key_size * 8, &out);
	if (res)
		goto out;

	/*
	 * A private value the TEE refuses must not panic the TA, which all
	 * clients share
	 */
	TEE_MaskPanics(true);
	res = TEE_DeriveKey_PS(op, attrs + 1, 1, out);
	TEE_MaskPanics(false);
	if (res == TEE_ERROR_INVALID_PUBLIC_KEY ||
	    res == TEE_PANIC_BAD_PARAMETERS) {
		rc = PKCS11_CKR_ATTRIBUTE_VALUE_INVALID;
		goto free;
	}
	if (res)
		goto out;

	res = TEE_GetObjectBufferAttribute(out, TEE_ATTR_SECRET_VALUE, pub,
					   &size);
	if (!res && size != curve->key_size)
		res = TEE_ERROR_GENERIC;
out:
	rc = tee2pkcs_error(res);
free:
	TEE_FreeTransientObject(out);
	TEE_FreeTransientObject(key);
	TEE_FreeOperation(op);

	return rc;
}

enum pkcs11_rc check_montgomery_key_attrs(struct obj_attrs **head)
{
	const struct montgomery_curve *curve = NULL;
	enum pkcs11_rc rc = PKCS11_CKR_GENERAL_ERROR;
	uint8_t pub[MONTGOMERY_MAX_KEY_SIZE] = { };
	void *a_ptr = NULL;
	uint32_t a_size = 0;

	assert(get_key_type(*head) == PKCS11_CKK_EC_MONTGOMERY);

	if (get_attribute_ptr(*head, PKCS11_CKA_EC_PARAMS, &a_ptr, &a_size) ||
	    !a_ptr)
		return PKCS11_CKR_TEMPLATE_INCOMPLETE;

	curve = get_curve(a_ptr, a_size);
	if (!curve)
		return PKCS11_CKR_CURVE_NOT_SUPPORTED;

	switch (get_class(*head)) {
	case PKCS11_CKO_PUBLIC_KEY:
		if (get_attribute_ptr(*head, PKCS11_CKA_EC_POINT, NULL,
				      &a_size) || a_size != curve->key_size)
			return PKCS11_CKR_ATTRIBUTE_VALUE_INVALID;

		return PKCS11_CKR_OK;
	case PKCS11_CKO_PRIVATE_KEY:
		if (get_attribute_ptr(*head, PKCS11_CKA_VALUE, &a_ptr,
				      &a_size) || a_size != curve->key_size)
			return PKCS11_CKR_ATTRIBUTE_VALUE_INVALID;

		rc = public_value(curve, a_ptr, pub);
		if (!rc)
			rc = add_attribute(head,
					   PKCS11_CKA_OPTEE_HIDDEN_EC_POINT,
					   pub, curve->key_size);
		return rc;
	default:
		return PKCS11_CKR_TEMPLATE_INCONSISTENT;
	}
}

enum pkcs11_rc
generate_montgomery_keys(struct pkcs11_attribute_head *proc_params,
			 struct obj_attrs **pub_head,
			 struct obj_attrs **priv_head)
{
	const struct montgomery_curve *curve = NULL;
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

	curve = get_curve(a_ptr, a_size);
	if (!curve)
		return PKCS11_CKR_CURVE_NOT_SUPPORTED;

	res = TEE_AllocateTransientObject(curve->tee_type, curve->tee_bits,
					  &tee_obj);
	if (res)
		return tee2pkcs_error(res);

	res = TEE_RestrictObjectUsage1(tee_obj, TEE_USAGE_EXTRACTABLE);
	if (!res)
		res = TEE_GenerateKey(tee_obj, curve->tee_bits, NULL, 0);
	if (res) {
		rc = tee2pkcs_error(res);
		goto out;
	}

	/* The private key has the EC_PARAMS of the public key */
	rc = add_attribute(priv_head, PKCS11_CKA_EC_PARAMS, a_ptr, a_size);
	if (rc)
		goto out;

	rc = tee2pkcs_add_attribute(priv_head, PKCS11_CKA_VALUE, tee_obj,
				    curve->attr_priv);
	if (rc)
		goto out;

	/* PKCS#11 has no public value with a private key, the TEE does */
	rc = tee2pkcs_add_attribute(priv_head, PKCS11_CKA_OPTEE_HIDDEN_EC_POINT,
				    tee_obj, curve->attr_pub);
	if (rc)
		goto out;

	rc = tee2pkcs_add_attribute(pub_head, PKCS11_CKA_EC_POINT, tee_obj,
				    curve->attr_pub);
out:
	TEE_FreeTransientObject(tee_obj);

	return rc;
}

enum pkcs11_rc load_tee_montgomery_key_attrs(TEE_Attribute **tee_attrs,
					     size_t *tee_count,
					     struct pkcs11_object *obj)
{
	const struct montgomery_curve *curve = NULL;
	TEE_Attribute *attrs = NULL;
	void *priv = NULL;
	void *pub = NULL;
	uint32_t priv_size = 0;
	uint32_t pub_size = 0;

	assert(get_key_type(obj->attributes) == PKCS11_CKK_EC_MONTGOMERY &&
	       get_class(obj->attributes) == PKCS11_CKO_PRIVATE_KEY);

	curve = get_object_curve(obj->attributes);
	if (!curve)
		return PKCS11_CKR_CURVE_NOT_SUPPORTED;

	if (get_attribute_ptr(obj->attributes, PKCS11_CKA_VALUE, &priv,
			      &priv_size) ||
	    get_attribute_ptr(obj->attributes,
			      PKCS11_CKA_OPTEE_HIDDEN_EC_POINT, &pub,
			      &pub_size) ||
	    priv_size != curve->key_size || pub_size != curve->key_size)
		return PKCS11_CKR_GENERAL_ERROR;

	attrs = TEE_Malloc(2 * sizeof(*attrs), TEE_MALLOC_FILL_ZERO);
	if (!attrs)
		return PKCS11_CKR_DEVICE_MEMORY;

	TEE_InitRefAttribute(attrs, curve->attr_priv, priv, priv_size);
	TEE_InitRefAttribute(attrs + 1, curve->attr_pub, pub, pub_size);

	*tee_attrs = attrs;
	*tee_count = 2;

	return PKCS11_CKR_OK;
}

enum pkcs11_rc montgomery_tee_type(struct pkcs11_object *obj,
				   uint32_t *tee_type, uint32_t *tee_algo)
{
	const struct montgomery_curve *curve = NULL;

	curve = get_object_curve(obj->attributes);
	if (!curve)
		return PKCS11_CKR_CURVE_NOT_SUPPORTED;

	*tee_type = curve->tee_type;
	if (tee_algo)
		*tee_algo = curve->tee_algo;

	return PKCS11_CKR_OK;
}

enum pkcs11_rc
pkcs2tee_param_montgomery(struct pkcs11_attribute_head *proc_params,
			  uint32_t tee_algo, uint32_t *pub_attr,
			  void **pub_data, size_t *pub_size)
{
	const struct montgomery_curve *curve = NULL;
	enum pkcs11_rc rc = PKCS11_CKR_GENERAL_ERROR;
	struct serialargs args = { };
	uint32_t kdf = 0;
	uint32_t shared_size = 0;
	uint32_t size = 0;
	size_t n = 0;

	for (n = 0; n < ARRAY_SIZE(montgomery_curves); n++)
		if (montgomery_curves[n].tee_algo == tee_algo)
			curve = montgomery_curves + n;
	if (!curve)
		return PKCS11_CKR_GENERAL_ERROR;

	serialargs_init(&args, proc_params->data, proc_params->size);

	rc = serialargs_get_u32(&args, &kdf);
	if (!rc)
		rc = serialargs_get_u32(&args, &shared_size);
	if (rc)
		return rc;

	/* CKD_NULL takes no shared data */
	if (kdf != PKCS11_CKD_NULL || shared_size)
		return PKCS11_CKR_MECHANISM_PARAM_INVALID;

	rc = serialargs_get_u32(&args, &size);
	if (rc)
		return rc;

	/* PKCS#11 3.2 6.3.16: the public value of RFC 7748 */
	if (size != curve->key_size)
		return PKCS11_CKR_MECHANISM_PARAM_INVALID;

	rc = serialargs_get_ptr(&args, pub_data, size);
	if (rc)
		return rc;

	if (serialargs_remaining_bytes(&args))
		return PKCS11_CKR_ARGUMENTS_BAD;

	*pub_attr = curve->attr_pub;
	*pub_size = size;

	return PKCS11_CKR_OK;
}
