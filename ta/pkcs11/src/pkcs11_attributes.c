// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2017-2020, Linaro Limited
 */

#include <assert.h>
#include <config.h>
#include <inttypes.h>
#include <mbedtls/asn1write.h>
#include <mbedtls/ecp.h>
#include <mbedtls/pk.h>
#include <pkcs11_ta.h>
#include <stdlib.h>
#include <tee_internal_api_extensions.h>
#include <tee_internal_api.h>
#include <trace.h>
#include <util.h>

#include "attributes.h"
#include "handle.h"
#include "pkcs11_attributes.h"
#include "pkcs11_helpers.h"
#include "pkcs11_token.h"
#include "processing.h"
#include "processing_montgomery.h"
#include "sanitize_object.h"
#include "serializer.h"
#include "token_capabilities.h"

static uint32_t pkcs11_func2ckfm(enum processing_func function)
{
	switch (function) {
	case PKCS11_FUNCTION_DIGEST:
		return PKCS11_CKFM_DIGEST;
	case PKCS11_FUNCTION_GENERATE:
		return PKCS11_CKFM_GENERATE;
	case PKCS11_FUNCTION_GENERATE_PAIR:
		return PKCS11_CKFM_GENERATE_KEY_PAIR;
	case PKCS11_FUNCTION_DERIVE:
		return PKCS11_CKFM_DERIVE;
	case PKCS11_FUNCTION_WRAP:
		return PKCS11_CKFM_WRAP;
	case PKCS11_FUNCTION_UNWRAP:
		return PKCS11_CKFM_UNWRAP;
	case PKCS11_FUNCTION_ENCAPSULATE:
		return PKCS11_CKFM_ENCAPSULATE;
	case PKCS11_FUNCTION_DECAPSULATE:
		return PKCS11_CKFM_DECAPSULATE;
	case PKCS11_FUNCTION_ENCRYPT:
		return PKCS11_CKFM_ENCRYPT;
	case PKCS11_FUNCTION_DECRYPT:
		return PKCS11_CKFM_DECRYPT;
	case PKCS11_FUNCTION_SIGN:
		return PKCS11_CKFM_SIGN;
	case PKCS11_FUNCTION_VERIFY:
		return PKCS11_CKFM_VERIFY;
	case PKCS11_FUNCTION_SIGN_RECOVER:
		return PKCS11_CKFM_SIGN_RECOVER;
	case PKCS11_FUNCTION_VERIFY_RECOVER:
		return PKCS11_CKFM_VERIFY_RECOVER;
	default:
		return 0;
	}
}

/*
 * PKCS#11 v3.2 Table 280 footnote 1: CKM_ML_DSA verifies in parts only
 * through C_VerifySignatureInit(); C_Verify() is single part. (The v3.3
 * draft lifts this.)
 */
static bool mldsa_verify_in_parts_refused(struct pkcs11_session *session,
					  uint32_t mechanism_type,
					  enum processing_func function)
{
	return mechanism_type == PKCS11_CKM_ML_DSA &&
	       function == PKCS11_FUNCTION_VERIFY &&
	       !session->processing->verify_signature;
}

enum pkcs11_rc
check_mechanism_against_processing(struct pkcs11_session *session,
				   enum pkcs11_mechanism_id mechanism_type,
				   enum processing_func function,
				   enum processing_step step)
{
	bool allowed = false;

	switch (step) {
	case PKCS11_FUNC_STEP_INIT:
		switch (function) {
		case PKCS11_FUNCTION_IMPORT:
		case PKCS11_FUNCTION_COPY:
		case PKCS11_FUNCTION_MODIFY:
		case PKCS11_FUNCTION_DESTROY:
			return PKCS11_CKR_OK;
		default:
			break;
		}
		/*
		 * Check that the returned PKCS11_CKFM_* flag from
		 * pkcs11_func2ckfm() is among the ones from
		 * mechanism_supported_flags().
		 */
		allowed = mechanism_supported_flags(mechanism_type) &
			  pkcs11_func2ckfm(function);
		break;

	case PKCS11_FUNC_STEP_ONESHOT:
		if (session->processing->always_authen &&
		    !session->processing->relogged)
			return PKCS11_CKR_USER_NOT_LOGGED_IN;

		if (session->processing->step == PKCS11_FUNC_STEP_UPDATE ||
		    session->processing->step == PKCS11_FUNC_STEP_FINAL) {
			EMSG("Cannot perform one-shot on active processing");
			return PKCS11_CKR_OPERATION_ACTIVE;
		}

		allowed = true;
		break;

	case PKCS11_FUNC_STEP_UPDATE:
		if (session->processing->always_authen &&
		    !session->processing->relogged)
			return PKCS11_CKR_USER_NOT_LOGGED_IN;

		if (session->processing->step == PKCS11_FUNC_STEP_ONESHOT ||
		    session->processing->step == PKCS11_FUNC_STEP_FINAL) {
			EMSG("Cannot perform update on finalized processing");
			return PKCS11_CKR_OPERATION_ACTIVE;
		}

		allowed = !mechanism_is_one_shot_only(mechanism_type) &&
			  !mldsa_verify_in_parts_refused(session,
							 mechanism_type,
							 function);
		break;

	case PKCS11_FUNC_STEP_UPDATE_KEY:
		assert(function == PKCS11_FUNCTION_DIGEST);

		if (session->processing->always_authen &&
		    !session->processing->relogged)
			return PKCS11_CKR_USER_NOT_LOGGED_IN;

		allowed = true;
		break;

	case PKCS11_FUNC_STEP_FINAL:
		if (session->processing->always_authen &&
		    !session->processing->relogged)
			return PKCS11_CKR_USER_NOT_LOGGED_IN;

		if (session->processing->step == PKCS11_FUNC_STEP_ONESHOT) {
			EMSG("Cannot perform final on oneshot processing");
			return PKCS11_CKR_OPERATION_ACTIVE;
		}

		allowed = !mldsa_verify_in_parts_refused(session,
							 mechanism_type,
							 function);
		break;

	default:
		TEE_Panic(step);
		break;
	}

	if (!allowed) {
		EMSG("Processing %#x/%s not permitted (%u/%u)",
		     (unsigned int)mechanism_type, id2str_proc(mechanism_type),
		     function, step);
		return PKCS11_CKR_MECHANISM_INVALID;
	}

	return PKCS11_CKR_OK;
}

/*
 * Object default boolean attributes as per PKCS#11
 */
static const uint8_t *pkcs11_object_default_boolprop(uint32_t attribute)
{
	static const uint8_t bool_true = 1;
	static const uint8_t bool_false;

	switch (attribute) {
	/* As per PKCS#11 default value */
	case PKCS11_CKA_MODIFIABLE:
	case PKCS11_CKA_COPYABLE:
	case PKCS11_CKA_DESTROYABLE:
		return &bool_true;
	case PKCS11_CKA_TOKEN:
	case PKCS11_CKA_PRIVATE:
	case PKCS11_CKA_WRAP_WITH_TRUSTED:
	case PKCS11_CKA_ALWAYS_AUTHENTICATE:
	case PKCS11_CKA_SENSITIVE:
		return &bool_false;
	/* Token specific default value */
	case PKCS11_CKA_SIGN:
	case PKCS11_CKA_VERIFY:
	case PKCS11_CKA_DERIVE:
	case PKCS11_CKA_ENCRYPT:
	case PKCS11_CKA_DECRYPT:
	case PKCS11_CKA_SIGN_RECOVER:
	case PKCS11_CKA_VERIFY_RECOVER:
	case PKCS11_CKA_WRAP:
	case PKCS11_CKA_UNWRAP:
	case PKCS11_CKA_EXTRACTABLE:
	case PKCS11_CKA_TRUSTED:
	case PKCS11_CKA_ENCAPSULATE:
	case PKCS11_CKA_DECAPSULATE:
		return &bool_false;
	default:
		DMSG("No default for boolprop attribute %#"PRIx32, attribute);
		return NULL;
	}
}

/*
 * Object expects several boolean attributes to be set to a default value
 * or to a validate client configuration value. This function append the input
 * attribute (id/size/value) in the serialized object.
 */
static enum pkcs11_rc pkcs11_import_object_boolprop(struct obj_attrs **out,
						    struct obj_attrs *templ,
						    uint32_t attribute)
{
	enum pkcs11_rc rc = PKCS11_CKR_OK;
	uint8_t bbool = 0;
	uint32_t size = sizeof(uint8_t);
	const void *attr = NULL;

	rc = get_attribute(templ, attribute, &bbool, &size);
	if (rc) {
		if (rc != PKCS11_RV_NOT_FOUND)
			return rc;
		attr = pkcs11_object_default_boolprop(attribute);
		if (!attr)
			return PKCS11_CKR_TEMPLATE_INCOMPLETE;
	} else {
		attr = &bbool;
	}

	/* Boolean attributes are 1byte in the ABI, no alignment issue */
	return add_attribute(out, attribute, attr, sizeof(uint8_t));
}

static enum pkcs11_rc set_mandatory_boolprops(struct obj_attrs **out,
					      struct obj_attrs *temp,
					      uint32_t const *bp,
					      size_t bp_count)
{
	enum pkcs11_rc rc = PKCS11_CKR_OK;
	size_t n = 0;

	for (n = 0; n < bp_count; n++) {
		rc = pkcs11_import_object_boolprop(out, temp, bp[n]);
		if (rc)
			return rc;
	}

	return rc;
}

static enum pkcs11_rc set_mandatory_attributes(struct obj_attrs **out,
					       struct obj_attrs *temp,
					       uint32_t const *attrs,
					       size_t attrs_count)
{
	enum pkcs11_rc rc = PKCS11_CKR_OK;
	size_t n = 0;

	for (n = 0; n < attrs_count; n++) {
		uint32_t size = 0;
		void *value = NULL;

		if (get_attribute_ptr(temp, attrs[n], &value, &size))
			return PKCS11_CKR_TEMPLATE_INCOMPLETE;

		rc = add_attribute(out, attrs[n], value, size);
		if (rc)
			return rc;
	}

	return rc;
}

static enum pkcs11_rc get_default_value(enum pkcs11_attr_id id __maybe_unused,
					void **value, uint32_t *size)
{
	/* should have been taken care of already */
	assert(!pkcs11_attr_is_boolean(id));

	/* All other attributes have an empty default value */
	*value = NULL;
	*size = 0;
	return PKCS11_CKR_OK;
}

static enum pkcs11_rc set_optional_attributes_with_def(struct obj_attrs **out,
						       struct obj_attrs *temp,
						       uint32_t const *attrs,
						       size_t attrs_count,
						       bool default_to_null)
{
	enum pkcs11_rc rc = PKCS11_CKR_OK;
	size_t n = 0;

	for (n = 0; n < attrs_count; n++) {
		uint32_t size = 0;
		void *value = NULL;

		rc = get_attribute_ptr(temp, attrs[n], &value, &size);
		if (rc == PKCS11_RV_NOT_FOUND) {
			if (default_to_null) {
				rc = get_default_value(attrs[n], &value, &size);
			} else {
				rc = PKCS11_CKR_OK;
				continue;
			}
		}
		if (rc)
			return rc;

		rc = add_attribute(out, attrs[n], value, size);
		if (rc)
			return rc;
	}

	return rc;
}

static enum pkcs11_rc set_attributes_opt_or_null(struct obj_attrs **out,
						 struct obj_attrs *temp,
						 uint32_t const *attrs,
						 size_t attrs_count)
{
	return set_optional_attributes_with_def(out, temp, attrs, attrs_count,
						true /* defaults to empty */);
}

static enum pkcs11_rc set_optional_attributes(struct obj_attrs **out,
					      struct obj_attrs *temp,
					      uint32_t const *attrs,
					      size_t attrs_count)
{
	return set_optional_attributes_with_def(out, temp, attrs, attrs_count,
						false /* no default value */);
}

/*
 * Below are listed the mandated or optional expected attributes for
 * PKCS#11 storage objects.
 *
 * Note: boolprops (mandated boolean attributes) PKCS11_CKA_ALWAYS_SENSITIVE,
 * and PKCS11_CKA_NEVER_EXTRACTABLE are set by the token, not provided
 * in the client template.
 */

/* PKCS#11 specification for any object (session/token) of the storage */
static const uint32_t any_object_boolprops[] = {
	PKCS11_CKA_TOKEN, PKCS11_CKA_PRIVATE,
	PKCS11_CKA_MODIFIABLE, PKCS11_CKA_COPYABLE, PKCS11_CKA_DESTROYABLE,
};

static const uint32_t any_object_opt_or_null[] = {
	PKCS11_CKA_LABEL,
};

/* PKCS#11 specification for raw data object (+any_object_xxx) */
const uint32_t raw_data_opt_or_null[] = {
	PKCS11_CKA_OBJECT_ID, PKCS11_CKA_APPLICATION, PKCS11_CKA_VALUE,
};

/* PKCS#11 specification for certificate object (+pkcs11_any_object_xxx) */
static const uint32_t pkcs11_certificate_mandated[] = {
	PKCS11_CKA_CERTIFICATE_TYPE,
};

static const uint32_t pkcs11_certificate_boolprops[] = {
	PKCS11_CKA_TRUSTED,
};

static const uint32_t pkcs11_certificate_optional[] = {
	PKCS11_CKA_CERTIFICATE_CATEGORY, PKCS11_CKA_START_DATE,
	PKCS11_CKA_END_DATE, PKCS11_CKA_PUBLIC_KEY_INFO,
#ifdef CFG_PKCS11_TA_CHECK_VALUE_ATTRIBUTE
	/* Consider KCV attribute only when supported */
	PKCS11_CKA_CHECK_VALUE,
#endif
};

/*
 * PKCS#11 specification for X.509 certificate object (+pkcs11_certificate_xxx)
 */
static const uint32_t pkcs11_x509_certificate_mandated[] = {
	PKCS11_CKA_SUBJECT,
};

static const uint32_t pkcs11_x509_certificate_optional[] = {
	PKCS11_CKA_ID, PKCS11_CKA_ISSUER, PKCS11_CKA_SERIAL_NUMBER,
	PKCS11_CKA_VALUE, PKCS11_CKA_URL,
	PKCS11_CKA_HASH_OF_SUBJECT_PUBLIC_KEY,
	PKCS11_CKA_HASH_OF_ISSUER_PUBLIC_KEY,
	PKCS11_CKA_JAVA_MIDP_SECURITY_DOMAIN, PKCS11_CKA_NAME_HASH_ALGORITHM,
};

/* PKCS#11 specification for any key object (+any_object_xxx) */
static const uint32_t any_key_boolprops[] = {
	PKCS11_CKA_DERIVE,
};

static const uint32_t any_key_opt_or_null[] = {
	PKCS11_CKA_ID,
	PKCS11_CKA_START_DATE, PKCS11_CKA_END_DATE,
};

static const uint32_t any_key_optional[] = {
	PKCS11_CKA_ALLOWED_MECHANISMS,
};

/* PKCS#11 specification for any symmetric key (+any_key_xxx) */
static const uint32_t symm_key_boolprops[] = {
	PKCS11_CKA_ENCRYPT, PKCS11_CKA_DECRYPT,
	PKCS11_CKA_SIGN, PKCS11_CKA_VERIFY,
	PKCS11_CKA_WRAP, PKCS11_CKA_UNWRAP,
	PKCS11_CKA_SENSITIVE, PKCS11_CKA_EXTRACTABLE,
	PKCS11_CKA_WRAP_WITH_TRUSTED, PKCS11_CKA_TRUSTED,
};

static const uint32_t symm_key_opt_or_null[] = {
	PKCS11_CKA_WRAP_TEMPLATE, PKCS11_CKA_UNWRAP_TEMPLATE,
	PKCS11_CKA_DERIVE_TEMPLATE, PKCS11_CKA_VALUE,
};

static const uint32_t symm_key_optional[] = {
	PKCS11_CKA_VALUE_LEN,
#ifdef CFG_PKCS11_TA_CHECK_VALUE_ATTRIBUTE
	/* Consider KCV attribute only when supported */
	PKCS11_CKA_CHECK_VALUE,
#endif
};

/* PKCS#11 specification for any asymmetric public key (+any_key_xxx) */
static const uint32_t public_key_boolprops[] = {
	PKCS11_CKA_ENCRYPT, PKCS11_CKA_VERIFY, PKCS11_CKA_VERIFY_RECOVER,
	PKCS11_CKA_WRAP, PKCS11_CKA_ENCAPSULATE,
	PKCS11_CKA_TRUSTED,
};

static const uint32_t public_key_mandated[] = {
};

static const uint32_t public_key_opt_or_null[] = {
	PKCS11_CKA_SUBJECT, PKCS11_CKA_WRAP_TEMPLATE,
	PKCS11_CKA_PUBLIC_KEY_INFO,
};

/* PKCS#11 specification for any asymmetric private key (+any_key_xxx) */
static const uint32_t private_key_boolprops[] = {
	PKCS11_CKA_DECRYPT, PKCS11_CKA_SIGN, PKCS11_CKA_SIGN_RECOVER,
	PKCS11_CKA_UNWRAP, PKCS11_CKA_DECAPSULATE,
	PKCS11_CKA_SENSITIVE, PKCS11_CKA_EXTRACTABLE,
	PKCS11_CKA_WRAP_WITH_TRUSTED, PKCS11_CKA_ALWAYS_AUTHENTICATE,
};

static const uint32_t private_key_mandated[] = {
};

static const uint32_t private_key_opt_or_null[] = {
	PKCS11_CKA_SUBJECT, PKCS11_CKA_UNWRAP_TEMPLATE,
	PKCS11_CKA_PUBLIC_KEY_INFO,
};

/* PKCS#11 specification for any RSA key (+public/private_key_xxx) */
static const uint32_t rsa_pub_key_gen_mand[] = {
	PKCS11_CKA_MODULUS_BITS,
};

static const uint32_t rsa_pub_key_create_mand[] = {
	PKCS11_CKA_MODULUS, PKCS11_CKA_PUBLIC_EXPONENT,
};

static const uint32_t rsa_pub_key_gen_opt_or_null[] = {
	PKCS11_CKA_PUBLIC_EXPONENT,
};

static const uint32_t rsa_priv_key_opt_or_null[] = {
	PKCS11_CKA_MODULUS, PKCS11_CKA_PUBLIC_EXPONENT,
	PKCS11_CKA_PRIVATE_EXPONENT,
	PKCS11_CKA_PRIME_1, PKCS11_CKA_PRIME_2,
	PKCS11_CKA_EXPONENT_1, PKCS11_CKA_EXPONENT_2, PKCS11_CKA_COEFFICIENT,
};

/* PKCS#11 specification for any EC key (+public/private_key_xxx) */
static const uint32_t ec_public_key_mandated[] = {
	PKCS11_CKA_EC_PARAMS,
};

static const uint32_t ec_public_key_opt_or_null[] = {
	PKCS11_CKA_EC_POINT,
};

static const uint32_t ec_private_key_mandated[] = {
};

static const uint32_t ec_private_key_opt_or_null[] = {
	PKCS11_CKA_EC_PARAMS,
	PKCS11_CKA_VALUE,
};

static const uint32_t eddsa_private_key_opt_or_null[] = {
	PKCS11_CKA_EC_PARAMS,
	PKCS11_CKA_VALUE,
	PKCS11_CKA_EC_POINT,
};

/* PKCS#11 v3.2 ML-DSA, ML-KEM and SLH-DSA keys (+public/private_key_xxx) */
static const uint32_t pqc_public_key_mandated[] = {
	PKCS11_CKA_PARAMETER_SET,
};

static const uint32_t pqc_public_key_opt_or_null[] = {
	PKCS11_CKA_VALUE,
};

static const uint32_t pqc_private_key_opt_or_null[] = {
	PKCS11_CKA_PARAMETER_SET,
	PKCS11_CKA_SEED,
	PKCS11_CKA_VALUE,
};

/* An SLH-DSA private key has no seed: CKA_VALUE holds SK.seed and SK.prf */
static const uint32_t slhdsa_private_key_opt_or_null[] = {
	PKCS11_CKA_PARAMETER_SET,
	PKCS11_CKA_VALUE,
};

/* Check the key values of an imported ML-DSA, ML-KEM or SLH-DSA key */
static enum pkcs11_rc pqc_check_imported_attrs(struct obj_attrs *attrs)
{
	switch (get_key_type(attrs)) {
	case PKCS11_CKK_ML_DSA:
		return mldsa_check_imported_attrs(attrs);
	case PKCS11_CKK_SLH_DSA:
		return slhdsa_check_imported_attrs(attrs);
	case PKCS11_CKK_ML_KEM:
		return mlkem_check_imported_attrs(attrs);
	default:
		return PKCS11_CKR_OK;
	}
}

static enum pkcs11_rc create_storage_attributes(struct obj_attrs **out,
						struct obj_attrs *temp)
{
	enum pkcs11_class_id class = PKCS11_CKO_UNDEFINED_ID;
	enum pkcs11_rc rc = PKCS11_CKR_OK;

	rc = init_attributes_head(out);
	if (rc)
		return rc;

	/* Object class is mandatory */
	class = get_class(temp);
	if (class == PKCS11_CKO_UNDEFINED_ID) {
		EMSG("Class attribute not found");

		return PKCS11_CKR_TEMPLATE_INCONSISTENT;
	}
	rc = add_attribute(out, PKCS11_CKA_CLASS, &class, sizeof(uint32_t));
	if (rc)
		return rc;

	rc = set_mandatory_boolprops(out, temp, any_object_boolprops,
				     ARRAY_SIZE(any_object_boolprops));
	if (rc)
		return rc;

	return set_attributes_opt_or_null(out, temp, any_object_opt_or_null,
					  ARRAY_SIZE(any_object_opt_or_null));
}

static enum pkcs11_rc create_genkey_attributes(struct obj_attrs **out,
					       struct obj_attrs *temp)
{
	uint32_t type = PKCS11_CKO_UNDEFINED_ID;
	enum pkcs11_rc rc = PKCS11_CKR_OK;

	rc = create_storage_attributes(out, temp);
	if (rc)
		return rc;

	type = get_key_type(temp);
	if (type == PKCS11_CKK_UNDEFINED_ID) {
		EMSG("Key type attribute not found");

		return PKCS11_CKR_TEMPLATE_INCONSISTENT;
	}
	rc = add_attribute(out, PKCS11_CKA_KEY_TYPE, &type, sizeof(uint32_t));
	if (rc)
		return rc;

	rc = set_mandatory_boolprops(out, temp, any_key_boolprops,
				     ARRAY_SIZE(any_key_boolprops));
	if (rc)
		return rc;

	rc = set_attributes_opt_or_null(out, temp, any_key_opt_or_null,
					ARRAY_SIZE(any_key_opt_or_null));
	if (rc)
		return rc;

	return set_optional_attributes(out, temp, any_key_optional,
				       ARRAY_SIZE(any_key_optional));

}

static enum pkcs11_rc create_symm_key_attributes(struct obj_attrs **out,
						 struct obj_attrs *temp)
{
	enum pkcs11_rc rc = PKCS11_CKR_OK;

	assert(get_class(temp) == PKCS11_CKO_SECRET_KEY);

	rc = create_genkey_attributes(out, temp);
	if (rc)
		return rc;

	assert(get_class(*out) == PKCS11_CKO_SECRET_KEY);

	switch (get_key_type(*out)) {
	case PKCS11_CKK_GENERIC_SECRET:
	case PKCS11_CKK_AES:
	case PKCS11_CKK_CHACHA20:
	case PKCS11_CKK_AES_XTS:
	case PKCS11_CKK_POLY1305:
	case PKCS11_CKK_HKDF:
	case PKCS11_CKK_MD5_HMAC:
	case PKCS11_CKK_SHA_1_HMAC:
	case PKCS11_CKK_SHA256_HMAC:
	case PKCS11_CKK_SHA384_HMAC:
	case PKCS11_CKK_SHA512_HMAC:
	case PKCS11_CKK_SHA3_224_HMAC:
	case PKCS11_CKK_SHA3_256_HMAC:
	case PKCS11_CKK_SHA3_384_HMAC:
	case PKCS11_CKK_SHA3_512_HMAC:
	case PKCS11_CKK_SHA224_HMAC:
		break;
	default:
		EMSG("Invalid key type %#"PRIx32"/%s",
		     get_key_type(*out), id2str_key_type(get_key_type(*out)));

		return PKCS11_CKR_TEMPLATE_INCONSISTENT;
	}

	rc = set_mandatory_boolprops(out, temp, symm_key_boolprops,
				     ARRAY_SIZE(symm_key_boolprops));
	if (rc)
		return rc;

	rc = set_attributes_opt_or_null(out, temp, symm_key_opt_or_null,
					ARRAY_SIZE(symm_key_opt_or_null));
	if (rc)
		return rc;

	return set_optional_attributes(out, temp, symm_key_optional,
				       ARRAY_SIZE(symm_key_optional));
}

static enum pkcs11_rc create_data_attributes(struct obj_attrs **out,
					     struct obj_attrs *temp)
{
	enum pkcs11_rc rc = PKCS11_CKR_OK;

	assert(get_class(temp) == PKCS11_CKO_DATA);

	rc = create_storage_attributes(out, temp);
	if (rc)
		return rc;

	assert(get_class(*out) == PKCS11_CKO_DATA);

	return set_attributes_opt_or_null(out, temp, raw_data_opt_or_null,
					  ARRAY_SIZE(raw_data_opt_or_null));
}

static enum pkcs11_rc create_certificate_attributes(struct obj_attrs **out,
						    struct obj_attrs *temp)
{
	uint32_t const *mandated = NULL;
	uint32_t const *optional = NULL;
	size_t mandated_count = 0;
	size_t optional_count = 0;
	void *attr_value = NULL;
	uint32_t attr_size = 0;
	uint32_t default_cert_category =
		PKCS11_CK_CERTIFICATE_CATEGORY_UNSPECIFIED;
	uint32_t default_name_hash_alg = PKCS11_CKM_SHA_1;
	uint32_t cert_category = 0;
	enum pkcs11_rc rc = PKCS11_CKR_OK;

	assert(get_class(temp) == PKCS11_CKO_CERTIFICATE);

	rc = create_storage_attributes(out, temp);
	if (rc)
		return rc;

	assert(get_class(*out) == PKCS11_CKO_CERTIFICATE);

	rc = set_mandatory_boolprops(out, temp, pkcs11_certificate_boolprops,
				     ARRAY_SIZE(pkcs11_certificate_boolprops));
	if (rc)
		return rc;

	rc = set_mandatory_attributes(out, temp, pkcs11_certificate_mandated,
				      ARRAY_SIZE(pkcs11_certificate_mandated));
	if (rc)
		return rc;

	rc = set_optional_attributes(out, temp, pkcs11_certificate_optional,
				     ARRAY_SIZE(pkcs11_certificate_optional));
	if (rc)
		return rc;

	switch (get_certificate_type(*out)) {
	case PKCS11_CKC_X_509:
		mandated = pkcs11_x509_certificate_mandated;
		optional = pkcs11_x509_certificate_optional;
		mandated_count = ARRAY_SIZE(pkcs11_x509_certificate_mandated);
		optional_count = ARRAY_SIZE(pkcs11_x509_certificate_optional);
		break;
	default:
		EMSG("Invalid certificate type %#"PRIx32"/%s",
		     get_certificate_type(*out),
		     id2str_certificate_type(get_certificate_type(*out)));

		return PKCS11_CKR_TEMPLATE_INCONSISTENT;
	}

	rc = set_mandatory_attributes(out, temp, mandated, mandated_count);
	if (rc)
		return rc;

	rc = set_optional_attributes(out, temp, optional, optional_count);
	if (rc)
		return rc;

	attr_size = 0;
	rc = get_attribute_ptr(*out, PKCS11_CKA_CERTIFICATE_CATEGORY,
			       &attr_value, &attr_size);
	if (rc == PKCS11_CKR_OK && attr_size == sizeof(cert_category)) {
		/* Sanitize certificate category */
		TEE_MemMove(&cert_category, attr_value, sizeof(cert_category));

		switch (cert_category) {
		case PKCS11_CK_CERTIFICATE_CATEGORY_UNSPECIFIED:
		case PKCS11_CK_CERTIFICATE_CATEGORY_TOKEN_USER:
		case PKCS11_CK_CERTIFICATE_CATEGORY_AUTHORITY:
		case PKCS11_CK_CERTIFICATE_CATEGORY_OTHER_ENTITY:
			break;
		default:
			EMSG("Invalid certificate category %#"PRIx32,
			     cert_category);

			return PKCS11_CKR_ATTRIBUTE_VALUE_INVALID;
		}
	} else if (rc == PKCS11_RV_NOT_FOUND) {
		/* Set default category when missing */
		rc = set_attribute(out, PKCS11_CKA_CERTIFICATE_CATEGORY,
				   &default_cert_category,
				   sizeof(default_cert_category));
		if (rc)
			return rc;
	} else {
		/* All other cases are errors */
		EMSG("Invalid certificate category");

		return PKCS11_CKR_TEMPLATE_INCONSISTENT;
	}

	attr_size = 0;
	rc = get_attribute_ptr(*out, PKCS11_CKA_NAME_HASH_ALGORITHM, NULL,
			       &attr_size);
	if (rc == PKCS11_CKR_OK && attr_size == sizeof(uint32_t)) {
		/* We accept any algorithm what caller wanted to specify */
	} else if (rc == PKCS11_RV_NOT_FOUND) {
		/* Set default hash algorithm when missing */
		rc = set_attribute(out, PKCS11_CKA_NAME_HASH_ALGORITHM,
				   &default_name_hash_alg,
				   sizeof(default_name_hash_alg));
		if (rc)
			return rc;
	} else {
		/* All other cases are errors */
		EMSG("Invalid name hash algorithm");

		return PKCS11_CKR_TEMPLATE_INCONSISTENT;
	}

	return rc;
}

static enum pkcs11_rc create_pub_key_attributes(struct obj_attrs **out,
						struct obj_attrs *temp,
						enum processing_func function)
{
	uint32_t const *mandated = NULL;
	uint32_t const *oon = NULL;
	size_t mandated_count = 0;
	size_t oon_count = 0;
	enum pkcs11_rc rc = PKCS11_CKR_OK;

	assert(get_class(temp) == PKCS11_CKO_PUBLIC_KEY);

	rc = create_genkey_attributes(out, temp);
	if (rc)
		return rc;

	assert(get_class(*out) == PKCS11_CKO_PUBLIC_KEY);

	rc = set_mandatory_boolprops(out, temp, public_key_boolprops,
				     ARRAY_SIZE(public_key_boolprops));
	if (rc)
		return rc;

	rc = set_mandatory_attributes(out, temp, public_key_mandated,
				      ARRAY_SIZE(public_key_mandated));
	if (rc)
		return rc;

	rc = set_attributes_opt_or_null(out, temp,
					public_key_opt_or_null,
					ARRAY_SIZE(public_key_opt_or_null));
	if (rc)
		return rc;

	switch (get_key_type(*out)) {
	case PKCS11_CKK_RSA:
		switch (function) {
		case PKCS11_FUNCTION_GENERATE_PAIR:
			mandated = rsa_pub_key_gen_mand;
			oon = rsa_pub_key_gen_opt_or_null;
			mandated_count = ARRAY_SIZE(rsa_pub_key_gen_mand);
			oon_count = ARRAY_SIZE(rsa_pub_key_gen_opt_or_null);
			break;
		case PKCS11_FUNCTION_IMPORT:
			mandated = rsa_pub_key_create_mand;
			mandated_count = ARRAY_SIZE(rsa_pub_key_create_mand);
			break;
		default:
			EMSG("Unsupported function %#"PRIx32"/%s", function,
			     id2str_function(function));

			return PKCS11_CKR_TEMPLATE_INCONSISTENT;
		}
		break;
	case PKCS11_CKK_EC:
	case PKCS11_CKK_EC_EDWARDS:
	case PKCS11_CKK_EC_MONTGOMERY:
		mandated = ec_public_key_mandated;
		oon = ec_public_key_opt_or_null;
		mandated_count = ARRAY_SIZE(ec_public_key_mandated);
		oon_count = ARRAY_SIZE(ec_public_key_opt_or_null);
		break;
	case PKCS11_CKK_ML_DSA:
	case PKCS11_CKK_ML_KEM:
	case PKCS11_CKK_SLH_DSA:
		mandated = pqc_public_key_mandated;
		oon = pqc_public_key_opt_or_null;
		mandated_count = ARRAY_SIZE(pqc_public_key_mandated);
		oon_count = ARRAY_SIZE(pqc_public_key_opt_or_null);
		break;
	default:
		EMSG("Invalid key type %#"PRIx32"/%s",
		     get_key_type(*out), id2str_key_type(get_key_type(*out)));

		return PKCS11_CKR_TEMPLATE_INCONSISTENT;
	}

	rc = set_mandatory_attributes(out, temp, mandated, mandated_count);
	if (rc)
		return rc;

	return set_attributes_opt_or_null(out, temp, oon, oon_count);
}

static enum pkcs11_rc
create_pub_key_rsa_generated_attributes(struct obj_attrs **out,
					struct obj_attrs *temp,
					enum processing_func function)
{
	uint32_t key_bits = 0;
	void *a_ptr = NULL;
	uint32_t a_size = 0;

	if (function != PKCS11_FUNCTION_IMPORT)
		return PKCS11_CKR_OK;

	/* Calculate CKA_MODULUS_BITS */

	if (get_attribute_ptr(temp, PKCS11_CKA_MODULUS,
			      &a_ptr, &a_size) || !a_ptr) {
		EMSG("No CKA_MODULUS attribute found in public key");
		return PKCS11_CKR_ATTRIBUTE_TYPE_INVALID;
	}

	key_bits = a_size * 8;

	return add_attribute(out, PKCS11_CKA_MODULUS_BITS, &key_bits,
			     sizeof(key_bits));
}

static enum pkcs11_rc
create_pub_key_generated_attributes(struct obj_attrs **out,
				    struct obj_attrs *temp,
				    enum processing_func function)
{
	enum pkcs11_rc rc = PKCS11_CKR_OK;

	switch (get_key_type(*out)) {
	case PKCS11_CKK_RSA:
		rc = create_pub_key_rsa_generated_attributes(out, temp,
							     function);
		break;
	case PKCS11_CKK_EC_MONTGOMERY:
		if (function == PKCS11_FUNCTION_IMPORT)
			rc = check_montgomery_key_attrs(out);
		break;
	case PKCS11_CKK_EC_EDWARDS:
		if (function == PKCS11_FUNCTION_IMPORT)
			rc = check_edwards_key_attrs(*out);
		break;
	default:
		/* no-op */
		break;
	}

	return rc;
}

static enum pkcs11_rc create_priv_key_attributes(struct obj_attrs **out,
						 struct obj_attrs *temp)
{
	uint32_t const *mandated = NULL;
	uint32_t const *oon = NULL;
	size_t mandated_count = 0;
	size_t oon_count = 0;
	enum pkcs11_rc rc = PKCS11_CKR_OK;

	assert(get_class(temp) == PKCS11_CKO_PRIVATE_KEY);

	rc = create_genkey_attributes(out, temp);
	if (rc)
		return rc;

	assert(get_class(*out) == PKCS11_CKO_PRIVATE_KEY);

	rc = set_mandatory_boolprops(out, temp, private_key_boolprops,
				     ARRAY_SIZE(private_key_boolprops));
	if (rc)
		return rc;

	rc = set_mandatory_attributes(out, temp, private_key_mandated,
				      ARRAY_SIZE(private_key_mandated));
	if (rc)
		return rc;

	rc = set_attributes_opt_or_null(out, temp, private_key_opt_or_null,
					ARRAY_SIZE(private_key_opt_or_null));
	if (rc)
		return rc;

	switch (get_key_type(*out)) {
	case PKCS11_CKK_RSA:
		oon = rsa_priv_key_opt_or_null;
		oon_count = ARRAY_SIZE(rsa_priv_key_opt_or_null);
		break;
	case PKCS11_CKK_EC:
	case PKCS11_CKK_EC_MONTGOMERY:
		mandated = ec_private_key_mandated;
		oon = ec_private_key_opt_or_null;
		mandated_count = ARRAY_SIZE(ec_private_key_mandated);
		oon_count = ARRAY_SIZE(ec_private_key_opt_or_null);
		break;
	case PKCS11_CKK_EC_EDWARDS:
		mandated = ec_private_key_mandated;
		oon = eddsa_private_key_opt_or_null;
		mandated_count = ARRAY_SIZE(ec_private_key_mandated);
		oon_count = ARRAY_SIZE(eddsa_private_key_opt_or_null);
		break;
	case PKCS11_CKK_ML_DSA:
	case PKCS11_CKK_ML_KEM:
		oon = pqc_private_key_opt_or_null;
		oon_count = ARRAY_SIZE(pqc_private_key_opt_or_null);
		break;
	case PKCS11_CKK_SLH_DSA:
		oon = slhdsa_private_key_opt_or_null;
		oon_count = ARRAY_SIZE(slhdsa_private_key_opt_or_null);
		break;
	default:
		EMSG("Invalid key type %#"PRIx32"/%s",
		     get_key_type(*out), id2str_key_type(get_key_type(*out)));

		return PKCS11_CKR_TEMPLATE_INCONSISTENT;
	}

	rc = set_mandatory_attributes(out, temp, mandated, mandated_count);
	if (rc)
		return rc;

	return set_attributes_opt_or_null(out, temp, oon, oon_count);
}

static int mbd_rand(void *rng_state __unused, unsigned char *output, size_t len)
{
	TEE_GenerateRandom(output, len);
	return 0;
}

static enum pkcs11_rc
create_ec_priv_key_hidden_attributes(struct obj_attrs **out,
				     struct obj_attrs *temp,
				     enum processing_func function)
{
	struct mbedtls_ecp_keypair key_pair = { };
	mbedtls_ecp_group_id ec_curve = MBEDTLS_ECP_DP_NONE;
	mbedtls_ecp_group key_pair_grp = { };
	mbedtls_ecp_point key_pair_Q = { };
	mbedtls_mpi key_pair_d = { };
	size_t buflen = 0;
	uint8_t *buf = NULL;
	size_t asnbuflen = 0;
	uint8_t *asnbuf = NULL;
	uint8_t *ptr = NULL;
	enum pkcs11_rc rc = PKCS11_CKR_GENERAL_ERROR;
	int tee_size = 0;
	int tee_curve = 0;
	void *a_ptr = NULL;
	uint32_t a_size = 0;
	int ret = 0;

	if (function != PKCS11_FUNCTION_IMPORT)
		return PKCS11_CKR_OK;

	/*
	 * TEE internal API requires that for private key operations there
	 * needs to be also public key available.
	 *
	 * Generate hidden EC point from private key.
	 */

	if (get_attribute_ptr(temp, PKCS11_CKA_EC_PARAMS,
			      &a_ptr, &a_size) || !a_ptr) {
		EMSG("No EC_PARAMS attribute found in private key");
		return PKCS11_CKR_ATTRIBUTE_TYPE_INVALID;
	}

	/* Just valdiate that curve is found */
	tee_size = ec_params2tee_keysize(a_ptr, a_size);
	if (!tee_size) {
		EMSG("Unsupported EC_PARAMS curve");
		return PKCS11_CKR_CURVE_NOT_SUPPORTED;
	}

	tee_curve = ec_params2tee_curve(a_ptr, a_size);

	switch (tee_curve) {
	case TEE_ECC_CURVE_NIST_P192:
		ec_curve = MBEDTLS_ECP_DP_SECP192R1;
		break;
	case TEE_ECC_CURVE_NIST_P224:
		ec_curve = MBEDTLS_ECP_DP_SECP224R1;
		break;
	case TEE_ECC_CURVE_NIST_P256:
		ec_curve = MBEDTLS_ECP_DP_SECP256R1;
		break;
	case TEE_ECC_CURVE_NIST_P384:
		ec_curve = MBEDTLS_ECP_DP_SECP384R1;
		break;
	case TEE_ECC_CURVE_NIST_P521:
		ec_curve = MBEDTLS_ECP_DP_SECP521R1;
		break;
	case TEE_ECC_CURVE_BSI_P256r1:
		ec_curve = MBEDTLS_ECP_DP_BP256R1;
		break;
	case TEE_ECC_CURVE_BSI_P384r1:
		ec_curve = MBEDTLS_ECP_DP_BP384R1;
		break;
	case TEE_ECC_CURVE_BSI_P512r1:
		ec_curve = MBEDTLS_ECP_DP_BP512R1;
		break;
	case TEE_ECC_CURVE_SEC_P256k1:
		ec_curve = MBEDTLS_ECP_DP_SECP256K1;
		break;
	default:
		EMSG("Failed to map EC_PARAMS to supported curve");
		return PKCS11_CKR_CURVE_NOT_SUPPORTED;
	}

	if (get_attribute_ptr(temp, PKCS11_CKA_VALUE,
			      &a_ptr, &a_size) || !a_ptr) {
		EMSG("No VALUE attribute found in private key");
		return PKCS11_CKR_ATTRIBUTE_TYPE_INVALID;
	}

	mbedtls_ecp_keypair_init(&key_pair);
	mbedtls_ecp_group_init(&key_pair_grp);
	mbedtls_mpi_init(&key_pair_d);
	mbedtls_ecp_point_init(&key_pair_Q);

	ret = mbedtls_ecp_read_key(ec_curve, &key_pair, a_ptr, a_size);
	if (ret) {
		EMSG("Failed to parse CKA_VALUE");
		rc = PKCS11_CKR_ATTRIBUTE_TYPE_INVALID;
		goto out;
	}

	ret = mbedtls_ecp_export(&key_pair, &key_pair_grp, &key_pair_d,
				 &key_pair_Q);
	if (ret) {
		EMSG("Failed to export key");
		goto out;
	}

	ret = mbedtls_ecp_mul(&key_pair_grp, &key_pair_Q, &key_pair_d,
			      &key_pair_grp.G, mbd_rand, NULL);
	if (ret) {
		EMSG("Failed to create public key");
		goto out;
	}

	ret = mbedtls_ecp_check_privkey(&key_pair_grp, &key_pair_d);
	if (ret) {
		EMSG("Failed to verify private key");
		goto out;
	}

	ret = mbedtls_ecp_check_pubkey(&key_pair_grp, &key_pair_Q);
	if (ret) {
		EMSG("Failed to verify public key");
		goto out;
	}

	ret = mbedtls_ecp_point_write_binary(&key_pair_grp, &key_pair_Q,
					     MBEDTLS_ECP_PF_UNCOMPRESSED,
					     &buflen, NULL, 0);
	if (ret != MBEDTLS_ERR_ECP_BUFFER_TOO_SMALL) {
		EMSG("Failed to determine size of binary public key");
		goto out;
	}

	buf = TEE_Malloc(buflen, TEE_MALLOC_FILL_ZERO);
	if (!buf) {
		EMSG("Failed to allocate memory for public key");
		rc = PKCS11_CKR_DEVICE_MEMORY;
		goto out;
	}

	asnbuflen = 1 /* octet string */ + 5 /* length */ + buflen;

	asnbuf = TEE_Malloc(asnbuflen, TEE_MALLOC_FILL_ZERO);
	if (!asnbuf) {
		EMSG("Failed to allocate memory for public key");
		rc = PKCS11_CKR_DEVICE_MEMORY;
		goto out;
	}

	ret = mbedtls_ecp_point_write_binary(&key_pair_grp, &key_pair_Q,
					     MBEDTLS_ECP_PF_UNCOMPRESSED,
					     &buflen, buf, buflen);
	if (ret) {
		EMSG("Failed to write binary public key");
		goto out;
	}

	/* Note: ASN.1 writing works backwards */
	ptr = asnbuf + asnbuflen;

	ret = mbedtls_asn1_write_octet_string(&ptr, asnbuf, buf, buflen);
	if (ret < 0) {
		EMSG("Failed to write asn1 public key");
		goto out;
	}

	rc = add_attribute(out, PKCS11_CKA_OPTEE_HIDDEN_EC_POINT, ptr,
			   (size_t)ret);

out:
	TEE_Free(asnbuf);
	TEE_Free(buf);
	mbedtls_ecp_keypair_free(&key_pair);
	mbedtls_ecp_group_free(&key_pair_grp);
	mbedtls_mpi_free(&key_pair_d);
	mbedtls_ecp_point_free(&key_pair_Q);

	return rc;
}

static enum pkcs11_rc
create_priv_key_hidden_attributes(struct obj_attrs **out,
				  struct obj_attrs *temp,
				  enum processing_func function)
{
	enum pkcs11_rc rc = PKCS11_CKR_OK;

	switch (get_key_type(*out)) {
	case PKCS11_CKK_EC:
		rc = create_ec_priv_key_hidden_attributes(out, temp, function);
		break;
	case PKCS11_CKK_EC_MONTGOMERY:
		if (function == PKCS11_FUNCTION_IMPORT)
			rc = check_montgomery_key_attrs(out);
		break;
	case PKCS11_CKK_EC_EDWARDS:
		if (function == PKCS11_FUNCTION_IMPORT)
			rc = check_edwards_key_attrs(*out);
		break;
	default:
		/* no-op */
		break;
	}

	return rc;
}

static enum pkcs11_rc
sanitize_symm_key_attributes(struct obj_attrs **temp,
			     enum processing_func function)
{
	enum pkcs11_rc rc = PKCS11_CKR_OK;
	uint32_t a_size = 0;

	assert(get_class(*temp) == PKCS11_CKO_SECRET_KEY);

	rc = get_attribute_ptr(*temp, PKCS11_CKA_VALUE, NULL, &a_size);

	switch (get_key_type(*temp)) {
	case PKCS11_CKK_GENERIC_SECRET:
	case PKCS11_CKK_AES:
	case PKCS11_CKK_CHACHA20:
	case PKCS11_CKK_AES_XTS:
	case PKCS11_CKK_POLY1305:
	case PKCS11_CKK_HKDF:
	case PKCS11_CKK_MD5_HMAC:
	case PKCS11_CKK_SHA_1_HMAC:
	case PKCS11_CKK_SHA256_HMAC:
	case PKCS11_CKK_SHA384_HMAC:
	case PKCS11_CKK_SHA512_HMAC:
	case PKCS11_CKK_SHA3_224_HMAC:
	case PKCS11_CKK_SHA3_256_HMAC:
	case PKCS11_CKK_SHA3_384_HMAC:
	case PKCS11_CKK_SHA3_512_HMAC:
	case PKCS11_CKK_SHA224_HMAC:
		switch (function) {
		case PKCS11_FUNCTION_IMPORT:
			/* CKA_VALUE is a mandatory with C_CreateObject */
			if (rc || a_size == 0)
				return PKCS11_CKR_TEMPLATE_INCONSISTENT;

			if (get_attribute_ptr(*temp, PKCS11_CKA_VALUE_LEN, NULL,
					      NULL) != PKCS11_RV_NOT_FOUND)
				return PKCS11_CKR_TEMPLATE_INCONSISTENT;

			return add_attribute(temp, PKCS11_CKA_VALUE_LEN,
					     &a_size, sizeof(uint32_t));
		case PKCS11_FUNCTION_GENERATE:
			if (rc != PKCS11_RV_NOT_FOUND)
				return PKCS11_CKR_TEMPLATE_INCONSISTENT;
			break;
		default:
			break;
		}
		break;
	default:
		EMSG("Invalid key type %#"PRIx32"/%s",
		     get_key_type(*temp), id2str_key_type(get_key_type(*temp)));

		return PKCS11_CKR_TEMPLATE_INCONSISTENT;
	}

	return PKCS11_CKR_OK;
}

/*
 * Create an attribute list for a new object from a template and a parent
 * object (optional) for an object generation function (generate, copy,
 * derive...).
 *
 * PKCS#11 directives on the supplied template and expected return value:
 * - template has an invalid attribute ID: ATTRIBUTE_TYPE_INVALID
 * - template has an invalid value for an attribute: ATTRIBUTE_VALID_INVALID
 * - template has value for a read-only attribute: ATTRIBUTE_READ_ONLY
 * - template+default+parent => still miss an attribute: TEMPLATE_INCONSISTENT
 *
 * INFO on PKCS11_CMD_COPY_OBJECT:
 * - parent PKCS11_CKA_COPYIABLE=false => return ACTION_PROHIBITED.
 * - template can specify PKCS11_CKA_TOKEN, PKCS11_CKA_PRIVATE,
 *   PKCS11_CKA_MODIFIABLE, PKCS11_CKA_DESTROYABLE.
 * - SENSITIVE can change from false to true, not from true to false.
 * - LOCAL is the parent LOCAL
 */
enum pkcs11_rc
create_attributes_from_template(struct obj_attrs **out, void *template,
				size_t template_size,
				struct obj_attrs *parent,
				enum processing_func function,
				enum pkcs11_mechanism_id mecha,
				enum pkcs11_class_id template_class)
{
	struct obj_attrs *temp = NULL;
	struct obj_attrs *attrs = NULL;
	enum pkcs11_rc rc = PKCS11_CKR_OK;
	uint8_t local = 0;
	uint8_t always_sensitive = 0;
	uint8_t never_extract = 0;
	uint8_t extractable = 0;
	uint32_t class = PKCS11_UNDEFINED_ID;
	uint32_t type = PKCS11_UNDEFINED_ID;
	uint32_t mechanism_id = PKCS11_CKM_UNDEFINED_ID;
	struct obj_attrs *req_attrs = NULL;
	uint32_t size = 0;
	uint32_t indirect_template = PKCS11_CKA_UNDEFINED_ID;

#ifdef DEBUG	/* Sanity: check function argument */
	trace_attributes_from_api_head("template", template, template_size, 0);
	switch (function) {
	case PKCS11_FUNCTION_GENERATE:
	case PKCS11_FUNCTION_GENERATE_PAIR:
	case PKCS11_FUNCTION_IMPORT:
	case PKCS11_FUNCTION_MODIFY:
	case PKCS11_FUNCTION_DERIVE:
	case PKCS11_FUNCTION_UNWRAP:
	case PKCS11_FUNCTION_ENCAPSULATE:
	case PKCS11_FUNCTION_DECAPSULATE:
	case PKCS11_FUNCTION_COPY:
		break;
	default:
		TEE_Panic(TEE_ERROR_NOT_SUPPORTED);
	}
#endif

	/*
	 * For PKCS11_FUNCTION_GENERATE, find the class and type
	 * based on the mechanism. These will be passed as hint
	 * sanitize_client_object() and added in temp if not
	 * already present
	 */
	if (function == PKCS11_FUNCTION_GENERATE) {
		switch (mecha) {
		case PKCS11_CKM_GENERIC_SECRET_KEY_GEN:
			class = PKCS11_CKO_SECRET_KEY;
			type = PKCS11_CKK_GENERIC_SECRET;
			break;
		case PKCS11_CKM_AES_KEY_GEN:
			class = PKCS11_CKO_SECRET_KEY;
			type = PKCS11_CKK_AES;
			break;
		case PKCS11_CKM_CHACHA20_KEY_GEN:
			class = PKCS11_CKO_SECRET_KEY;
			type = PKCS11_CKK_CHACHA20;
			break;
		case PKCS11_CKM_AES_XTS_KEY_GEN:
			class = PKCS11_CKO_SECRET_KEY;
			type = PKCS11_CKK_AES_XTS;
			break;
		case PKCS11_CKM_POLY1305_KEY_GEN:
			class = PKCS11_CKO_SECRET_KEY;
			type = PKCS11_CKK_POLY1305;
			break;
		case PKCS11_CKM_HKDF_KEY_GEN:
			class = PKCS11_CKO_SECRET_KEY;
			type = PKCS11_CKK_HKDF;
			break;
		case PKCS11_CKM_PKCS5_PBKD2:
			/* Any secret key, of the type the template gives */
			class = PKCS11_CKO_SECRET_KEY;
			break;
		default:
			TEE_Panic(TEE_ERROR_NOT_SUPPORTED);
		}
	}

	/*
	 * The derivation mechanisms create secret keys, a class the
	 * template need not give (PKCS#11 3.2 section 6.62.3 for HKDF)
	 */
	if (function == PKCS11_FUNCTION_DERIVE) {
		if (mecha == PKCS11_CKM_HKDF_DATA)
			class = PKCS11_CKO_DATA;
		else
			class = PKCS11_CKO_SECRET_KEY;
	}

	/*
	 * For PKCS11_FUNCTION_GENERATE_PAIR, find the class and type
	 * based on the mechanism. These will be passed as hint
	 * sanitize_client_object() and added in temp if not
	 * already present
	 */
	if (function == PKCS11_FUNCTION_GENERATE_PAIR) {
		switch (mecha) {
		case PKCS11_CKM_EC_EDWARDS_KEY_PAIR_GEN:
			class = template_class;
			type = PKCS11_CKK_EC_EDWARDS;
			break;
		case PKCS11_CKM_ML_DSA_KEY_PAIR_GEN:
			class = template_class;
			type = PKCS11_CKK_ML_DSA;
			break;
		case PKCS11_CKM_ML_KEM_KEY_PAIR_GEN:
			class = template_class;
			type = PKCS11_CKK_ML_KEM;
			break;
		case PKCS11_CKM_SLH_DSA_KEY_PAIR_GEN:
			class = template_class;
			type = PKCS11_CKK_SLH_DSA;
			break;
		case PKCS11_CKM_EC_KEY_PAIR_GEN:
			class = template_class;
			type = PKCS11_CKK_EC;
			break;
		case PKCS11_CKM_EC_MONTGOMERY_KEY_PAIR_GEN:
			class = template_class;
			type = PKCS11_CKK_EC_MONTGOMERY;
			break;
		case PKCS11_CKM_RSA_PKCS_KEY_PAIR_GEN:
			class = template_class;
			type = PKCS11_CKK_RSA;
			break;
		default:
			TEE_Panic(TEE_ERROR_NOT_SUPPORTED);
		}
	}

	/*
	 * Check and remove duplicates if any and create a new temporary
	 * template
	 */
	rc = sanitize_client_object(&temp, template, template_size, class,
				    type, 0);
	if (rc)
		goto out;

	/* PKCS#11 v3.2 section 4.4.1: the token assigns CKA_UNIQUE_ID */
	if (get_attribute_ptr(temp, PKCS11_CKA_UNIQUE_ID, NULL, NULL) !=
	    PKCS11_RV_NOT_FOUND) {
		rc = PKCS11_CKR_ATTRIBUTE_READ_ONLY;
		goto out;
	}

	/*
	 * ChaCha20 and Poly1305 keys are 256 bits: their generation needs no
	 * CKA_VALUE_LEN in the template, set it for the generic secret key
	 * handling. CKM_PKCS5_PBKD2 takes it from the key type the same way.
	 */
	if (function == PKCS11_FUNCTION_GENERATE &&
	    (mecha == PKCS11_CKM_CHACHA20_KEY_GEN ||
	     mecha == PKCS11_CKM_POLY1305_KEY_GEN ||
	     (mecha == PKCS11_CKM_PKCS5_PBKD2 &&
	      (get_key_type(temp) == PKCS11_CKK_CHACHA20 ||
	       get_key_type(temp) == PKCS11_CKK_POLY1305))) &&
	    get_attribute_ptr(temp, PKCS11_CKA_VALUE_LEN, NULL, NULL) ==
	    PKCS11_RV_NOT_FOUND) {
		uint32_t value_len = 32;

		rc = add_attribute(&temp, PKCS11_CKA_VALUE_LEN, &value_len,
				   sizeof(value_len));
		if (rc)
			goto out;
	}

	/*
	 * For function type modify and copy return the created template
	 * from here. Rest of the code below is for creating objects
	 * or generating keys.
	 */
	switch (function) {
	case PKCS11_FUNCTION_MODIFY:
	case PKCS11_FUNCTION_COPY:
		*out = temp;
		return rc;
	case PKCS11_FUNCTION_DERIVE:
	case PKCS11_FUNCTION_UNWRAP:
		if (function == PKCS11_FUNCTION_UNWRAP)
			indirect_template = PKCS11_CKA_UNWRAP_TEMPLATE;
		else
			indirect_template = PKCS11_CKA_DERIVE_TEMPLATE;

		rc = get_attribute_ptr(parent, indirect_template,
				       (void *)&req_attrs, &size);
		if (rc == PKCS11_CKR_OK && size != 0) {
			rc = attributes_match_add_reference(&temp, req_attrs);
			if (rc)
				goto out;
		}
		break;
	default:
		break;
	}

	/*
	 * Check if class and type in temp are consistent with the mechanism
	 */
	switch (mecha) {
	case PKCS11_CKM_GENERIC_SECRET_KEY_GEN:
		if (get_class(temp) != PKCS11_CKO_SECRET_KEY ||
		    get_key_type(temp) != PKCS11_CKK_GENERIC_SECRET) {
			rc = PKCS11_CKR_TEMPLATE_INCONSISTENT;
			goto out;
		}
		break;
	case PKCS11_CKM_AES_KEY_GEN:
		if (get_class(temp) != PKCS11_CKO_SECRET_KEY ||
		    get_key_type(temp) != PKCS11_CKK_AES) {
			rc = PKCS11_CKR_TEMPLATE_INCONSISTENT;
			goto out;
		}
		break;
	case PKCS11_CKM_CHACHA20_KEY_GEN:
		if (get_class(temp) != PKCS11_CKO_SECRET_KEY ||
		    get_key_type(temp) != PKCS11_CKK_CHACHA20) {
			rc = PKCS11_CKR_TEMPLATE_INCONSISTENT;
			goto out;
		}
		break;
	case PKCS11_CKM_AES_XTS_KEY_GEN:
		if (get_class(temp) != PKCS11_CKO_SECRET_KEY ||
		    get_key_type(temp) != PKCS11_CKK_AES_XTS) {
			rc = PKCS11_CKR_TEMPLATE_INCONSISTENT;
			goto out;
		}
		break;
	case PKCS11_CKM_POLY1305_KEY_GEN:
		if (get_class(temp) != PKCS11_CKO_SECRET_KEY ||
		    get_key_type(temp) != PKCS11_CKK_POLY1305) {
			rc = PKCS11_CKR_TEMPLATE_INCONSISTENT;
			goto out;
		}
		break;
	case PKCS11_CKM_HKDF_KEY_GEN:
		if (get_class(temp) != PKCS11_CKO_SECRET_KEY ||
		    get_key_type(temp) != PKCS11_CKK_HKDF) {
			rc = PKCS11_CKR_TEMPLATE_INCONSISTENT;
			goto out;
		}
		break;
	case PKCS11_CKM_PKCS5_PBKD2:
		/* PKCS#11 3.2 6.37.4: the template gives the key type */
		if (get_key_type(temp) == PKCS11_UNDEFINED_ID) {
			rc = PKCS11_CKR_TEMPLATE_INCOMPLETE;
			goto out;
		}
		if (get_class(temp) != PKCS11_CKO_SECRET_KEY ||
		    !key_type_is_symm_key(get_key_type(temp))) {
			rc = PKCS11_CKR_TEMPLATE_INCONSISTENT;
			goto out;
		}
		break;
	case PKCS11_CKM_EC_KEY_PAIR_GEN:
		if ((get_class(temp) != PKCS11_CKO_PUBLIC_KEY &&
		     get_class(temp) != PKCS11_CKO_PRIVATE_KEY) ||
		    get_key_type(temp) != PKCS11_CKK_EC) {
			rc = PKCS11_CKR_TEMPLATE_INCONSISTENT;
			goto out;
		}
		break;
	case PKCS11_CKM_EC_EDWARDS_KEY_PAIR_GEN:
		if ((get_class(temp) != PKCS11_CKO_PUBLIC_KEY &&
		     get_class(temp) != PKCS11_CKO_PRIVATE_KEY) ||
		    get_key_type(temp) != PKCS11_CKK_EC_EDWARDS) {
			rc = PKCS11_CKR_TEMPLATE_INCONSISTENT;
			goto out;
		}
		break;
	case PKCS11_CKM_EC_MONTGOMERY_KEY_PAIR_GEN:
		if ((get_class(temp) != PKCS11_CKO_PUBLIC_KEY &&
		     get_class(temp) != PKCS11_CKO_PRIVATE_KEY) ||
		    get_key_type(temp) != PKCS11_CKK_EC_MONTGOMERY) {
			rc = PKCS11_CKR_TEMPLATE_INCONSISTENT;
			goto out;
		}
		break;
	case PKCS11_CKM_ML_DSA_KEY_PAIR_GEN:
		if ((get_class(temp) != PKCS11_CKO_PUBLIC_KEY &&
		     get_class(temp) != PKCS11_CKO_PRIVATE_KEY) ||
		    get_key_type(temp) != PKCS11_CKK_ML_DSA) {
			rc = PKCS11_CKR_TEMPLATE_INCONSISTENT;
			goto out;
		}
		break;
	case PKCS11_CKM_ML_KEM_KEY_PAIR_GEN:
		if ((get_class(temp) != PKCS11_CKO_PUBLIC_KEY &&
		     get_class(temp) != PKCS11_CKO_PRIVATE_KEY) ||
		    get_key_type(temp) != PKCS11_CKK_ML_KEM) {
			rc = PKCS11_CKR_TEMPLATE_INCONSISTENT;
			goto out;
		}
		break;
	case PKCS11_CKM_SLH_DSA_KEY_PAIR_GEN:
		if ((get_class(temp) != PKCS11_CKO_PUBLIC_KEY &&
		     get_class(temp) != PKCS11_CKO_PRIVATE_KEY) ||
		    get_key_type(temp) != PKCS11_CKK_SLH_DSA) {
			rc = PKCS11_CKR_TEMPLATE_INCONSISTENT;
			goto out;
		}
		break;
	case PKCS11_CKM_RSA_PKCS_KEY_PAIR_GEN:
		if ((get_class(temp) != PKCS11_CKO_PUBLIC_KEY &&
		     get_class(temp) != PKCS11_CKO_PRIVATE_KEY) ||
		    get_key_type(temp) != PKCS11_CKK_RSA) {
			rc = PKCS11_CKR_TEMPLATE_INCONSISTENT;
			goto out;
		}
		break;
	default:
		break;
	}

	/*
	 * A derivation creates a secret key. A data object would hold the
	 * derived value with neither CKA_SENSITIVE nor CKA_EXTRACTABLE, out
	 * of what the base key and its CKA_DERIVE_TEMPLATE allow: only
	 * CKM_HKDF_DATA creates one, under its own conditions.
	 */
	if (function == PKCS11_FUNCTION_DERIVE &&
	    get_class(temp) != (mecha == PKCS11_CKM_HKDF_DATA ?
				PKCS11_CKO_DATA : PKCS11_CKO_SECRET_KEY)) {
		rc = PKCS11_CKR_TEMPLATE_INCONSISTENT;
		goto out;
	}

	/* C_UnwrapKey() creates a secret or a private key */
	if (function == PKCS11_FUNCTION_UNWRAP &&
	    get_class(temp) != PKCS11_CKO_SECRET_KEY &&
	    get_class(temp) != PKCS11_CKO_PRIVATE_KEY) {
		rc = PKCS11_CKR_TEMPLATE_INCONSISTENT;
		goto out;
	}

	if (!sanitize_consistent_class_and_type(temp)) {
		EMSG("Inconsistent class/type");
		rc = PKCS11_CKR_TEMPLATE_INCONSISTENT;
		goto out;
	}

	/*
	 * TBD - Add a check to see if temp contains any attribute which
	 * is not consistent with the object class or type and return error.
	 * In current implementation such attributes are ignored and not
	 * added to final object while PKCS#11 specification expects a
	 * failure and an error code be returned.
	 */

	switch (get_class(temp)) {
	case PKCS11_CKO_DATA:
		rc = create_data_attributes(&attrs, temp);
		/* CKM_HKDF_DATA: the derived length, removed once derived */
		if (!rc && mecha == PKCS11_CKM_HKDF_DATA) {
			void *len = NULL;
			uint32_t len_size = 0;

			if (!get_attribute_ptr(temp, PKCS11_CKA_VALUE_LEN, &len,
					       &len_size))
				rc = add_attribute(&attrs, PKCS11_CKA_VALUE_LEN,
						   len, len_size);
		}
		break;
	case PKCS11_CKO_CERTIFICATE:
		rc = create_certificate_attributes(&attrs, temp);
		break;
	case PKCS11_CKO_SECRET_KEY:
		rc = sanitize_symm_key_attributes(&temp, function);
		if (rc)
			goto out;
		rc = create_symm_key_attributes(&attrs, temp);
		break;
	case PKCS11_CKO_PUBLIC_KEY:
		rc = create_pub_key_attributes(&attrs, temp, function);
		if (rc)
			goto out;
		rc = create_pub_key_generated_attributes(&attrs, temp,
							 function);
		if (!rc && function == PKCS11_FUNCTION_IMPORT)
			rc = pqc_check_imported_attrs(attrs);
		break;
	case PKCS11_CKO_PRIVATE_KEY:
		rc = create_priv_key_attributes(&attrs, temp);
		if (rc)
			goto out;
		rc = create_priv_key_hidden_attributes(&attrs, temp, function);
		if (!rc && function == PKCS11_FUNCTION_IMPORT)
			rc = pqc_check_imported_attrs(attrs);
		break;
	default:
		DMSG("Invalid object class %#"PRIx32"/%s",
		     get_class(temp), id2str_class(get_class(temp)));

		rc = PKCS11_CKR_TEMPLATE_INCONSISTENT;
		break;
	}
	if (rc)
		goto out;

	if (get_attribute_ptr(temp, PKCS11_CKA_LOCAL, NULL, NULL) !=
	    PKCS11_RV_NOT_FOUND) {
		rc = PKCS11_CKR_TEMPLATE_INCONSISTENT;
		goto out;
	}

	if (get_attribute_ptr(temp, PKCS11_CKA_KEY_GEN_MECHANISM, NULL, NULL) !=
	    PKCS11_RV_NOT_FOUND) {
		rc = PKCS11_CKR_TEMPLATE_INCONSISTENT;
		goto out;
	}

	switch (function) {
	case PKCS11_FUNCTION_GENERATE:
	case PKCS11_FUNCTION_GENERATE_PAIR:
		local = PKCS11_TRUE;
		break;
	case PKCS11_FUNCTION_IMPORT:
	case PKCS11_FUNCTION_DERIVE:
	case PKCS11_FUNCTION_UNWRAP:
	default:
		local = PKCS11_FALSE;
		break;
	}
	rc = add_attribute(&attrs, PKCS11_CKA_LOCAL, &local, sizeof(local));
	if (rc)
		goto out;

	switch (get_class(attrs)) {
	case PKCS11_CKO_SECRET_KEY:
	case PKCS11_CKO_PRIVATE_KEY:
	case PKCS11_CKO_PUBLIC_KEY:
		always_sensitive = PKCS11_FALSE;
		never_extract = PKCS11_FALSE;

		switch (function) {
		case PKCS11_FUNCTION_DERIVE:
			always_sensitive =
				get_bool(parent, PKCS11_CKA_ALWAYS_SENSITIVE) &&
				get_bool(attrs, PKCS11_CKA_SENSITIVE);
			never_extract =
			       get_bool(parent, PKCS11_CKA_NEVER_EXTRACTABLE) &&
			       !get_bool(attrs, PKCS11_CKA_EXTRACTABLE);
			break;
		case PKCS11_FUNCTION_UNWRAP:
		/* PKCS#11 v3.2 C_EncapsulateKey(), C_DecapsulateKey() */
		case PKCS11_FUNCTION_ENCAPSULATE:
		case PKCS11_FUNCTION_DECAPSULATE:
			always_sensitive = PKCS11_FALSE;
			never_extract = PKCS11_FALSE;
			extractable = PKCS11_TRUE;

			/*
			 * Check if template passed by user has CKA_EXTRACTABLE.
			 * If not, by default value of CKA_EXTRACTABLE is set as
			 * TRUE.
			 */
			if (get_attribute_ptr(temp, PKCS11_CKA_EXTRACTABLE,
					      NULL,
					      NULL) == PKCS11_RV_NOT_FOUND) {
				rc = set_attribute(&attrs,
						   PKCS11_CKA_EXTRACTABLE,
						   &extractable,
						   sizeof(extractable));
				if (rc)
					goto out;
			}
			break;
		case PKCS11_FUNCTION_GENERATE:
		case PKCS11_FUNCTION_GENERATE_PAIR:
			always_sensitive = get_bool(attrs,
						    PKCS11_CKA_SENSITIVE);
			never_extract = !get_bool(attrs,
						  PKCS11_CKA_EXTRACTABLE);
			break;
		default:
			break;
		}

		rc = add_attribute(&attrs, PKCS11_CKA_ALWAYS_SENSITIVE,
				   &always_sensitive, sizeof(always_sensitive));
		if (rc)
			goto out;

		rc = add_attribute(&attrs, PKCS11_CKA_NEVER_EXTRACTABLE,
				   &never_extract, sizeof(never_extract));
		if (rc)
			goto out;

		/* Keys mandate attribute PKCS11_CKA_KEY_GEN_MECHANISM */
		if (local)
			mechanism_id = mecha;
		else
			mechanism_id = PKCS11_CK_UNAVAILABLE_INFORMATION;

		rc = add_attribute(&attrs, PKCS11_CKA_KEY_GEN_MECHANISM,
				   &mechanism_id, sizeof(mechanism_id));
		if (rc)
			goto out;
		break;

	default:
		break;
	}

	*out = attrs;

#ifdef DEBUG
	trace_attributes("object", attrs, 0);
#endif

out:
	TEE_Free(temp);
	if (rc)
		TEE_Free(attrs);

	return rc;
}

static enum pkcs11_rc check_attrs_misc_integrity(struct obj_attrs *head)
{
	if (get_bool(head, PKCS11_CKA_NEVER_EXTRACTABLE) &&
	    get_bool(head, PKCS11_CKA_EXTRACTABLE)) {
		DMSG("Never/Extractable attributes mismatch %d/%d",
		     get_bool(head, PKCS11_CKA_NEVER_EXTRACTABLE),
		     get_bool(head, PKCS11_CKA_EXTRACTABLE));

		return PKCS11_CKR_TEMPLATE_INCONSISTENT;
	}

	if (get_bool(head, PKCS11_CKA_ALWAYS_SENSITIVE) &&
	    !get_bool(head, PKCS11_CKA_SENSITIVE)) {
		DMSG("Sensitive/always attributes mismatch %d/%d",
		     get_bool(head, PKCS11_CKA_SENSITIVE),
		     get_bool(head, PKCS11_CKA_ALWAYS_SENSITIVE));

		return PKCS11_CKR_TEMPLATE_INCONSISTENT;
	}

	if (get_bool(head, PKCS11_CKA_ALWAYS_AUTHENTICATE) &&
	    !get_bool(head, PKCS11_CKA_PRIVATE)) {
		DMSG("Always-authenticate requires a private object");
		return PKCS11_CKR_TEMPLATE_INCONSISTENT;
	}

	if ((get_bool(head, PKCS11_CKA_WRAP) ||
	     get_bool(head, PKCS11_CKA_UNWRAP)) &&
	    (get_bool(head, PKCS11_CKA_DECRYPT) ||
	     get_bool(head, PKCS11_CKA_ENCRYPT))) {
		DMSG("A key must not be used for both Key and Data encryption");
		return PKCS11_CKR_TEMPLATE_INCONSISTENT;
	}

	return PKCS11_CKR_OK;
}

bool object_is_private(struct obj_attrs *head)
{
	return get_bool(head, PKCS11_CKA_PRIVATE);
}

bool object_is_token(struct obj_attrs *head)
{
	return get_bool(head, PKCS11_CKA_TOKEN);
}

bool object_is_modifiable(struct obj_attrs *head)
{
	return get_bool(head, PKCS11_CKA_MODIFIABLE);
}

bool object_is_copyable(struct obj_attrs *head)
{
	return get_bool(head, PKCS11_CKA_COPYABLE);
}

/*
 * Check access to object against authentication to token
 */
enum pkcs11_rc check_access_attrs_against_token(struct pkcs11_session *session,
						struct obj_attrs *head)
{
	bool private = true;

	switch (get_class(head)) {
	case PKCS11_CKO_SECRET_KEY:
	case PKCS11_CKO_PRIVATE_KEY:
	case PKCS11_CKO_PUBLIC_KEY:
	case PKCS11_CKO_DATA:
	case PKCS11_CKO_CERTIFICATE:
	case PKCS11_CKO_PROFILE:
		private = object_is_private(head);
		break;
	default:
		return PKCS11_CKR_KEY_FUNCTION_NOT_PERMITTED;
	}

	if (private && (pkcs11_session_is_public(session) ||
			pkcs11_session_is_so(session))) {
		DMSG("Private object access from a public or SO session");

		return PKCS11_CKR_USER_NOT_LOGGED_IN;
	}

	return PKCS11_CKR_OK;
}

/*
 * Check the attributes of a to-be-created object matches the token state
 */
enum pkcs11_rc check_created_attrs_against_token(struct pkcs11_session *session,
						 struct obj_attrs *head)
{
	enum pkcs11_rc rc = PKCS11_CKR_OK;

	rc = check_attrs_misc_integrity(head);
	if (rc)
		return rc;

	if (get_bool(head, PKCS11_CKA_TRUSTED) &&
	    !pkcs11_session_is_so(session)) {
		DMSG("Can't create trusted object");

		return PKCS11_CKR_KEY_FUNCTION_NOT_PERMITTED;
	}

	if (get_bool(head, PKCS11_CKA_TOKEN) &&
	    !pkcs11_session_is_read_write(session)) {
		DMSG("Can't create persistent object");

		return PKCS11_CKR_SESSION_READ_ONLY;
	}

	return PKCS11_CKR_OK;
}

#define DMSG_BAD_BBOOL(attr, proc, head)				\
	do {								\
		uint32_t __maybe_unused _attr = (attr);			\
		uint8_t __maybe_unused _bvalue = 0;			\
		enum pkcs11_rc __maybe_unused _rc = PKCS11_CKR_OK;	\
									\
		_rc = get_attribute((head), _attr, &_bvalue, NULL);	\
		DMSG("%s issue for %s: %sfound, value %"PRIu8,		\
		     id2str_attr(_attr), id2str_proc((proc)),		\
		     _rc ? "not " : "", _bvalue);			\
	} while (0)

static bool __maybe_unused check_attr_bval(uint32_t proc_id __maybe_unused,
					   struct obj_attrs *head,
					   uint32_t attribute, bool val)
{
	uint8_t bbool = 0;
	uint32_t sz = sizeof(bbool);

	if (!get_attribute(head, attribute, &bbool, &sz) && !!bbool == val)
		return true;

	DMSG_BAD_BBOOL(attribute, proc_id, head);
	return false;
}

/*
 * Check the attributes of a new secret match the processing/mechanism
 * used to create it.
 *
 * @proc_id - PKCS11_CKM_xxx
 * @head - head of the attributes of the to-be-created object.
 */
enum pkcs11_rc
check_created_attrs_against_processing(uint32_t proc_id,
				       struct obj_attrs *head __maybe_unused)
{
	/*
	 * Processings that do not create secrets are not expected to call
	 * this function which would panic.
	 */
	switch (proc_id) {
	case PKCS11_PROCESSING_IMPORT:
	case PKCS11_CKM_ECDH1_DERIVE:
	case PKCS11_CKM_HKDF_DERIVE:
	case PKCS11_CKM_HKDF_DATA:
	case PKCS11_CKM_AES_ECB:
	case PKCS11_CKM_AES_CBC:
	case PKCS11_CKM_AES_CBC_PAD:
	case PKCS11_CKM_AES_GCM:
	case PKCS11_CKM_AES_CCM:
	case PKCS11_CKM_CHACHA20:
	case PKCS11_CKM_AES_ECB_ENCRYPT_DATA:
	case PKCS11_CKM_AES_CBC_ENCRYPT_DATA:
	case PKCS11_CKM_AES_KEY_WRAP:
	case PKCS11_CKM_AES_KEY_WRAP_KWP:
	case PKCS11_CKM_AES_KEY_WRAP_PKCS7:
	case PKCS11_CKM_RSA_AES_KEY_WRAP:
	case PKCS11_CKM_ML_KEM:
		assert(check_attr_bval(proc_id, head, PKCS11_CKA_LOCAL, false));
		break;
	case PKCS11_CKM_GENERIC_SECRET_KEY_GEN:
	case PKCS11_CKM_AES_KEY_GEN:
	case PKCS11_CKM_AES_XTS_KEY_GEN:
	case PKCS11_CKM_CHACHA20_KEY_GEN:
	case PKCS11_CKM_POLY1305_KEY_GEN:
	case PKCS11_CKM_HKDF_KEY_GEN:
	case PKCS11_CKM_PKCS5_PBKD2:
	case PKCS11_CKM_EC_EDWARDS_KEY_PAIR_GEN:
	case PKCS11_CKM_EC_MONTGOMERY_KEY_PAIR_GEN:
	case PKCS11_CKM_EC_KEY_PAIR_GEN:
	case PKCS11_CKM_RSA_PKCS_KEY_PAIR_GEN:
	case PKCS11_CKM_ML_DSA_KEY_PAIR_GEN:
	case PKCS11_CKM_ML_KEM_KEY_PAIR_GEN:
	case PKCS11_CKM_SLH_DSA_KEY_PAIR_GEN:
		assert(check_attr_bval(proc_id, head, PKCS11_CKA_LOCAL, true));
		break;
	default:
		TEE_Panic(proc_id);
		break;
	}

	switch (proc_id) {
	case PKCS11_CKM_GENERIC_SECRET_KEY_GEN:
		assert(get_key_type(head) == PKCS11_CKK_GENERIC_SECRET);
		break;
	case PKCS11_CKM_AES_KEY_GEN:
		assert(get_key_type(head) == PKCS11_CKK_AES);
		break;
	case PKCS11_CKM_CHACHA20_KEY_GEN:
		assert(get_key_type(head) == PKCS11_CKK_CHACHA20);
		break;
	case PKCS11_CKM_AES_XTS_KEY_GEN:
		assert(get_key_type(head) == PKCS11_CKK_AES_XTS);
		break;
	case PKCS11_CKM_POLY1305_KEY_GEN:
		assert(get_key_type(head) == PKCS11_CKK_POLY1305);
		break;
	case PKCS11_CKM_HKDF_KEY_GEN:
		assert(get_key_type(head) == PKCS11_CKK_HKDF);
		break;
	case PKCS11_CKM_EC_EDWARDS_KEY_PAIR_GEN:
		assert(get_key_type(head) == PKCS11_CKK_EC_EDWARDS);
		break;
	case PKCS11_CKM_EC_MONTGOMERY_KEY_PAIR_GEN:
		assert(get_key_type(head) == PKCS11_CKK_EC_MONTGOMERY);
		break;
	case PKCS11_CKM_ML_DSA_KEY_PAIR_GEN:
		assert(get_key_type(head) == PKCS11_CKK_ML_DSA);
		break;
	case PKCS11_CKM_ML_KEM_KEY_PAIR_GEN:
		assert(get_key_type(head) == PKCS11_CKK_ML_KEM);
		break;
	case PKCS11_CKM_SLH_DSA_KEY_PAIR_GEN:
		assert(get_key_type(head) == PKCS11_CKK_SLH_DSA);
		break;
	case PKCS11_CKM_EC_KEY_PAIR_GEN:
		assert(get_key_type(head) == PKCS11_CKK_EC);
		break;
	case PKCS11_CKM_RSA_PKCS_KEY_PAIR_GEN:
		assert(get_key_type(head) == PKCS11_CKK_RSA);
		break;
	case PKCS11_PROCESSING_IMPORT:
	case PKCS11_CKM_ECDH1_DERIVE:
	default:
		break;
	}

	return PKCS11_CKR_OK;
}

/* Return min and max key size supported for a key_type in bytes */
static void get_key_min_max_sizes(enum pkcs11_key_type key_type,
				  uint32_t *min_key_size,
				  uint32_t *max_key_size)
{
	enum pkcs11_mechanism_id mechanism = PKCS11_CKM_UNDEFINED_ID;

	switch (key_type) {
	case PKCS11_CKK_GENERIC_SECRET:
		mechanism = PKCS11_CKM_GENERIC_SECRET_KEY_GEN;
		break;
	case PKCS11_CKK_AES:
		mechanism = PKCS11_CKM_AES_KEY_GEN;
		break;
	case PKCS11_CKK_CHACHA20:
		mechanism = PKCS11_CKM_CHACHA20_KEY_GEN;
		break;
	case PKCS11_CKK_AES_XTS:
		mechanism = PKCS11_CKM_AES_XTS_KEY_GEN;
		break;
	case PKCS11_CKK_POLY1305:
		mechanism = PKCS11_CKM_POLY1305_KEY_GEN;
		break;
	case PKCS11_CKK_HKDF:
		mechanism = PKCS11_CKM_HKDF_KEY_GEN;
		break;
	case PKCS11_CKK_MD5_HMAC:
		mechanism = PKCS11_CKM_MD5_HMAC;
		break;
	case PKCS11_CKK_SHA_1_HMAC:
		mechanism = PKCS11_CKM_SHA_1_HMAC;
		break;
	case PKCS11_CKK_SHA224_HMAC:
		mechanism = PKCS11_CKM_SHA224_HMAC;
		break;
	case PKCS11_CKK_SHA256_HMAC:
		mechanism = PKCS11_CKM_SHA256_HMAC;
		break;
	case PKCS11_CKK_SHA384_HMAC:
		mechanism = PKCS11_CKM_SHA384_HMAC;
		break;
	case PKCS11_CKK_SHA512_HMAC:
		mechanism = PKCS11_CKM_SHA512_HMAC;
		break;
	case PKCS11_CKK_SHA3_224_HMAC:
		mechanism = PKCS11_CKM_SHA3_224_HMAC;
		break;
	case PKCS11_CKK_SHA3_256_HMAC:
		mechanism = PKCS11_CKM_SHA3_256_HMAC;
		break;
	case PKCS11_CKK_SHA3_384_HMAC:
		mechanism = PKCS11_CKM_SHA3_384_HMAC;
		break;
	case PKCS11_CKK_SHA3_512_HMAC:
		mechanism = PKCS11_CKM_SHA3_512_HMAC;
		break;
	case PKCS11_CKK_EC:
		mechanism = PKCS11_CKM_EC_KEY_PAIR_GEN;
		break;
	case PKCS11_CKK_RSA:
		mechanism = PKCS11_CKM_RSA_PKCS_KEY_PAIR_GEN;
		break;
	default:
		TEE_Panic(key_type);
		break;
	}

	mechanism_supported_key_sizes_bytes(mechanism, min_key_size,
					    max_key_size);
}

enum pkcs11_rc check_created_attrs(struct obj_attrs *key1,
				   struct obj_attrs *key2)
{
	enum pkcs11_rc rc = PKCS11_CKR_OK;
	struct obj_attrs *secret = NULL;
	struct obj_attrs *private = NULL;
	struct obj_attrs *public = NULL;
	uint32_t max_key_size = 0;
	uint32_t min_key_size = 0;
	uint32_t key_length = 0;

	switch (get_class(key1)) {
	case PKCS11_CKO_SECRET_KEY:
		secret = key1;
		break;
	case PKCS11_CKO_PUBLIC_KEY:
		public = key1;
		break;
	case PKCS11_CKO_PRIVATE_KEY:
		private = key1;
		break;
	default:
		return PKCS11_CKR_ATTRIBUTE_VALUE_INVALID;
	}

	if (key2) {
		switch (get_class(key2)) {
		case PKCS11_CKO_PUBLIC_KEY:
			public = key2;
			if (private == key1)
				break;

			return PKCS11_CKR_TEMPLATE_INCONSISTENT;
		case PKCS11_CKO_PRIVATE_KEY:
			private = key2;
			if (public == key1)
				break;

			return PKCS11_CKR_TEMPLATE_INCONSISTENT;
		default:
			return PKCS11_CKR_ATTRIBUTE_VALUE_INVALID;
		}

		if (get_key_type(private) != get_key_type(public))
			return PKCS11_CKR_TEMPLATE_INCONSISTENT;
	}

	if (secret) {
		switch (get_key_type(secret)) {
		case PKCS11_CKK_AES:
		case PKCS11_CKK_CHACHA20:
		case PKCS11_CKK_AES_XTS:
		case PKCS11_CKK_POLY1305:
		case PKCS11_CKK_HKDF:
		case PKCS11_CKK_GENERIC_SECRET:
		case PKCS11_CKK_MD5_HMAC:
		case PKCS11_CKK_SHA_1_HMAC:
		case PKCS11_CKK_SHA224_HMAC:
		case PKCS11_CKK_SHA256_HMAC:
		case PKCS11_CKK_SHA384_HMAC:
		case PKCS11_CKK_SHA512_HMAC:
		case PKCS11_CKK_SHA3_224_HMAC:
		case PKCS11_CKK_SHA3_256_HMAC:
		case PKCS11_CKK_SHA3_384_HMAC:
		case PKCS11_CKK_SHA3_512_HMAC:
			break;
		default:
			return PKCS11_CKR_TEMPLATE_INCONSISTENT;
		}

		/* Get key size */
		rc = get_u32_attribute(secret, PKCS11_CKA_VALUE_LEN,
				       &key_length);
		if (rc)
			return PKCS11_CKR_TEMPLATE_INCOMPLETE;
	}
	if (public) {
		switch (get_key_type(public)) {
		case PKCS11_CKK_RSA:
			/* Get key size */
			rc = get_u32_attribute(public, PKCS11_CKA_MODULUS_BITS,
					       &key_length);
			if (rc)
				return PKCS11_CKR_TEMPLATE_INCONSISTENT;
			key_length = ROUNDUP_DIV(key_length, 8);
			break;
		case PKCS11_CKK_EC:
		case PKCS11_CKK_EC_EDWARDS:
		case PKCS11_CKK_EC_MONTGOMERY:
		case PKCS11_CKK_ML_DSA:
		case PKCS11_CKK_ML_KEM:
		case PKCS11_CKK_SLH_DSA:
			break;
		default:
			return PKCS11_CKR_TEMPLATE_INCONSISTENT;
		}
	}
	if (private) {
		switch (get_key_type(private)) {
		case PKCS11_CKK_RSA:
		case PKCS11_CKK_EC:
		case PKCS11_CKK_EC_EDWARDS:
		case PKCS11_CKK_EC_MONTGOMERY:
		case PKCS11_CKK_ML_DSA:
		case PKCS11_CKK_ML_KEM:
		case PKCS11_CKK_SLH_DSA:
			break;
		default:
			return PKCS11_CKR_TEMPLATE_INCONSISTENT;
		}
	}

	/*
	 * Check key size for symmetric keys and RSA keys
	 * EC is bound to domains, no need to check here.
	 */
	switch (get_key_type(key1)) {
	case PKCS11_CKK_EC:
	case PKCS11_CKK_EC_EDWARDS:
	case PKCS11_CKK_EC_MONTGOMERY:
	/* The parameter set defines the key size */
	case PKCS11_CKK_ML_DSA:
	case PKCS11_CKK_ML_KEM:
	case PKCS11_CKK_SLH_DSA:
		return PKCS11_CKR_OK;
	default:
		break;
	}

	get_key_min_max_sizes(get_key_type(key1), &min_key_size, &max_key_size);
	if (key_length < min_key_size || key_length > max_key_size) {
		EMSG("Length %"PRIu32" vs range [%"PRIu32" %"PRIu32"]",
		     key_length, min_key_size, max_key_size);

		return PKCS11_CKR_KEY_SIZE_RANGE;
	}

	if (secret && get_key_type(secret) == PKCS11_CKK_AES) {
		if (key_length != 16 && key_length != 24 && key_length != 32)
			return PKCS11_CKR_KEY_SIZE_RANGE;
	}

	/* Fixed at 256 bits by PKCS#11 */
	if (secret && (get_key_type(secret) == PKCS11_CKK_CHACHA20 ||
		       get_key_type(secret) == PKCS11_CKK_POLY1305) &&
	    key_length != 32)
		return PKCS11_CKR_KEY_SIZE_RANGE;

	/* Two AES-128 or two AES-256 keys */
	if (secret && get_key_type(secret) == PKCS11_CKK_AES_XTS &&
	    key_length != 32 && key_length != 64)
		return PKCS11_CKR_KEY_SIZE_RANGE;

	return PKCS11_CKR_OK;
}

/* Check processing ID against attribute ALLOWED_MECHANISMS if any */
static bool parent_key_complies_allowed_processings(uint32_t proc_id,
						    struct obj_attrs *head)
{
	char *attr = NULL;
	uint32_t size = 0;
	uint32_t proc = 0;
	size_t count = 0;
	enum pkcs11_rc rc = PKCS11_CKR_GENERAL_ERROR;

	rc = get_attribute_ptr(head, PKCS11_CKA_ALLOWED_MECHANISMS,
			       (void *)&attr, &size);
	if (rc == PKCS11_RV_NOT_FOUND)
		return true;
	if (rc) {
		EMSG("unexpected attributes state");
		TEE_Panic(TEE_ERROR_BAD_STATE);
	}

	for (count = size / sizeof(uint32_t); count; count--) {
		TEE_MemMove(&proc, attr, sizeof(uint32_t));
		attr += sizeof(uint32_t);

		if (proc == proc_id)
			return true;
	}

	DMSG("can't find %s in allowed list", id2str_proc(proc_id));
	return false;
}

static enum pkcs11_attr_id func_to_attr(enum processing_func func)
{
	switch (func) {
	case PKCS11_FUNCTION_ENCRYPT:
		return PKCS11_CKA_ENCRYPT;
	case PKCS11_FUNCTION_DECRYPT:
		return PKCS11_CKA_DECRYPT;
	case PKCS11_FUNCTION_SIGN:
		return PKCS11_CKA_SIGN;
	case PKCS11_FUNCTION_VERIFY:
		return PKCS11_CKA_VERIFY;
	case PKCS11_FUNCTION_WRAP:
		return PKCS11_CKA_WRAP;
	case PKCS11_FUNCTION_UNWRAP:
		return PKCS11_CKA_UNWRAP;
	case PKCS11_FUNCTION_DERIVE:
		return PKCS11_CKA_DERIVE;
	case PKCS11_FUNCTION_ENCAPSULATE:
		return PKCS11_CKA_ENCAPSULATE;
	case PKCS11_FUNCTION_DECAPSULATE:
		return PKCS11_CKA_DECAPSULATE;
	default:
		return PKCS11_CKA_UNDEFINED_ID;
	}
}

/* The key type that the symmetric key processing @proc_id needs */
static enum pkcs11_key_type symm_processing_key_type(uint32_t proc_id)
{
	switch (proc_id) {
	case PKCS11_CKM_CHACHA20:
	case PKCS11_CKM_CHACHA20_POLY1305:
		return PKCS11_CKK_CHACHA20;
	case PKCS11_CKM_POLY1305:
		return PKCS11_CKK_POLY1305;
	case PKCS11_CKM_AES_XTS:
		return PKCS11_CKK_AES_XTS;
	default:
		return PKCS11_CKK_AES;
	}
}

enum pkcs11_rc
check_parent_attrs_against_processing(enum pkcs11_mechanism_id proc_id,
				      enum processing_func function,
				      struct obj_attrs *head)
{
	enum pkcs11_class_id key_class = get_class(head);
	enum pkcs11_key_type key_type = get_key_type(head);
	enum pkcs11_attr_id attr = func_to_attr(function);

	if (!get_bool(head, attr)) {
		DMSG("%s not permitted", id2str_attr(attr));
		return PKCS11_CKR_KEY_FUNCTION_NOT_PERMITTED;
	}

	/* Check processing complies with parent key family */
	switch (proc_id) {
	case PKCS11_CKM_AES_ECB:
	case PKCS11_CKM_AES_CBC:
	case PKCS11_CKM_AES_CBC_PAD:
	case PKCS11_CKM_AES_CTS:
	case PKCS11_CKM_AES_CTR:
	case PKCS11_CKM_AES_GCM:
	case PKCS11_CKM_AES_CCM:
	case PKCS11_CKM_AES_CMAC:
	case PKCS11_CKM_AES_CMAC_GENERAL:
	case PKCS11_CKM_AES_MAC:
	case PKCS11_CKM_AES_MAC_GENERAL:
	case PKCS11_CKM_CHACHA20:
	case PKCS11_CKM_CHACHA20_POLY1305:
	case PKCS11_CKM_POLY1305:
	case PKCS11_CKM_AES_XTS:
	case PKCS11_CKM_AES_KEY_WRAP:
	case PKCS11_CKM_AES_KEY_WRAP_KWP:
	case PKCS11_CKM_AES_KEY_WRAP_PKCS7:
		if (key_class == PKCS11_CKO_SECRET_KEY &&
		    key_type == symm_processing_key_type(proc_id))
			break;

		DMSG("%s invalid key %s/%s", id2str_proc(proc_id),
		     id2str_class(key_class), id2str_key_type(key_type));

		if (function == PKCS11_FUNCTION_WRAP)
			return PKCS11_CKR_WRAPPING_KEY_TYPE_INCONSISTENT;
		else if (function == PKCS11_FUNCTION_UNWRAP)
			return PKCS11_CKR_UNWRAPPING_KEY_TYPE_INCONSISTENT;
		else
			return PKCS11_CKR_KEY_FUNCTION_NOT_PERMITTED;

	case PKCS11_CKM_HKDF_DERIVE:
	case PKCS11_CKM_HKDF_DATA:
		/* PKCS#11 3.2 6.62.3: a CKK_HKDF or CKK_GENERIC_SECRET key */
		if (key_class != PKCS11_CKO_SECRET_KEY ||
		    (key_type != PKCS11_CKK_GENERIC_SECRET &&
		     key_type != PKCS11_CKK_HKDF))
			return PKCS11_CKR_KEY_FUNCTION_NOT_PERMITTED;
		break;

	case PKCS11_CKM_AES_ECB_ENCRYPT_DATA:
	case PKCS11_CKM_AES_CBC_ENCRYPT_DATA:
		if (key_class != PKCS11_CKO_SECRET_KEY &&
		    key_type != PKCS11_CKK_AES)
			return PKCS11_CKR_KEY_FUNCTION_NOT_PERMITTED;

		if (get_bool(head, PKCS11_CKA_ENCRYPT)) {
			/*
			 * Intentionally refuse to proceed despite
			 * PKCS#11 specifications v2.40 and v3.0 not expecting
			 * this behavior to avoid potential security issue
			 * where keys derived by these mechanisms can be
			 * revealed by doing data encryption using parent key.
			 */
			return PKCS11_CKR_FUNCTION_FAILED;
		}

		break;
	case PKCS11_CKM_MD5_HMAC:
	case PKCS11_CKM_SHA_1_HMAC:
	case PKCS11_CKM_SHA224_HMAC:
	case PKCS11_CKM_SHA256_HMAC:
	case PKCS11_CKM_SHA384_HMAC:
	case PKCS11_CKM_SHA512_HMAC:
	case PKCS11_CKM_SHA3_224_HMAC:
	case PKCS11_CKM_SHA3_256_HMAC:
	case PKCS11_CKM_SHA3_384_HMAC:
	case PKCS11_CKM_SHA3_512_HMAC:
	case PKCS11_CKM_MD5_HMAC_GENERAL:
	case PKCS11_CKM_SHA_1_HMAC_GENERAL:
	case PKCS11_CKM_SHA224_HMAC_GENERAL:
	case PKCS11_CKM_SHA256_HMAC_GENERAL:
	case PKCS11_CKM_SHA384_HMAC_GENERAL:
	case PKCS11_CKM_SHA512_HMAC_GENERAL:
	case PKCS11_CKM_SHA3_224_HMAC_GENERAL:
	case PKCS11_CKM_SHA3_256_HMAC_GENERAL:
	case PKCS11_CKM_SHA3_384_HMAC_GENERAL:
	case PKCS11_CKM_SHA3_512_HMAC_GENERAL:
		if (key_class != PKCS11_CKO_SECRET_KEY)
			return PKCS11_CKR_KEY_FUNCTION_NOT_PERMITTED;

		if (key_type == PKCS11_CKK_GENERIC_SECRET)
			break;

		switch (proc_id) {
		case PKCS11_CKM_MD5_HMAC:
		case PKCS11_CKM_MD5_HMAC_GENERAL:
			if (key_type == PKCS11_CKK_MD5_HMAC)
				break;
			return PKCS11_CKR_KEY_FUNCTION_NOT_PERMITTED;
		case PKCS11_CKM_SHA_1_HMAC:
		case PKCS11_CKM_SHA_1_HMAC_GENERAL:
			if (key_type == PKCS11_CKK_SHA_1_HMAC)
				break;
			return PKCS11_CKR_KEY_FUNCTION_NOT_PERMITTED;
		case PKCS11_CKM_SHA224_HMAC:
		case PKCS11_CKM_SHA224_HMAC_GENERAL:
			if (key_type == PKCS11_CKK_SHA224_HMAC)
				break;
			return PKCS11_CKR_KEY_FUNCTION_NOT_PERMITTED;
		case PKCS11_CKM_SHA256_HMAC:
		case PKCS11_CKM_SHA256_HMAC_GENERAL:
			if (key_type == PKCS11_CKK_SHA256_HMAC)
				break;
			return PKCS11_CKR_KEY_FUNCTION_NOT_PERMITTED;
		case PKCS11_CKM_SHA384_HMAC:
		case PKCS11_CKM_SHA384_HMAC_GENERAL:
			if (key_type == PKCS11_CKK_SHA384_HMAC)
				break;
			return PKCS11_CKR_KEY_FUNCTION_NOT_PERMITTED;
		case PKCS11_CKM_SHA512_HMAC:
		case PKCS11_CKM_SHA512_HMAC_GENERAL:
			if (key_type == PKCS11_CKK_SHA512_HMAC)
				break;
			return PKCS11_CKR_KEY_FUNCTION_NOT_PERMITTED;
		case PKCS11_CKM_SHA3_224_HMAC:
		case PKCS11_CKM_SHA3_224_HMAC_GENERAL:
			if (key_type == PKCS11_CKK_SHA3_224_HMAC)
				break;
			return PKCS11_CKR_KEY_FUNCTION_NOT_PERMITTED;
		case PKCS11_CKM_SHA3_256_HMAC:
		case PKCS11_CKM_SHA3_256_HMAC_GENERAL:
			if (key_type == PKCS11_CKK_SHA3_256_HMAC)
				break;
			return PKCS11_CKR_KEY_FUNCTION_NOT_PERMITTED;
		case PKCS11_CKM_SHA3_384_HMAC:
		case PKCS11_CKM_SHA3_384_HMAC_GENERAL:
			if (key_type == PKCS11_CKK_SHA3_384_HMAC)
				break;
			return PKCS11_CKR_KEY_FUNCTION_NOT_PERMITTED;
		case PKCS11_CKM_SHA3_512_HMAC:
		case PKCS11_CKM_SHA3_512_HMAC_GENERAL:
			if (key_type == PKCS11_CKK_SHA3_512_HMAC)
				break;
			return PKCS11_CKR_KEY_FUNCTION_NOT_PERMITTED;
		default:
			return PKCS11_CKR_KEY_FUNCTION_NOT_PERMITTED;
		}
		break;

	case PKCS11_CKM_ML_KEM:
		if (key_type != PKCS11_CKK_ML_KEM) {
			EMSG("Invalid key %s for mechanism %s",
			     id2str_type(key_type, key_class),
			     id2str_proc(proc_id));
			return PKCS11_CKR_KEY_TYPE_INCONSISTENT;
		}
		if ((function == PKCS11_FUNCTION_ENCAPSULATE &&
		     key_class != PKCS11_CKO_PUBLIC_KEY) ||
		    (function == PKCS11_FUNCTION_DECAPSULATE &&
		     key_class != PKCS11_CKO_PRIVATE_KEY)) {
			EMSG("Invalid key class for mechanism %s",
			     id2str_proc(proc_id));

			return PKCS11_CKR_KEY_TYPE_INCONSISTENT;
		}
		break;

	case PKCS11_CKM_ML_DSA:
	case PKCS11_CKM_HASH_ML_DSA:
	case PKCS11_CKM_HASH_ML_DSA_SHA224:
	case PKCS11_CKM_HASH_ML_DSA_SHA256:
	case PKCS11_CKM_HASH_ML_DSA_SHA384:
	case PKCS11_CKM_HASH_ML_DSA_SHA512:
	case PKCS11_CKM_HASH_ML_DSA_SHA3_224:
	case PKCS11_CKM_HASH_ML_DSA_SHA3_256:
	case PKCS11_CKM_HASH_ML_DSA_SHA3_384:
	case PKCS11_CKM_HASH_ML_DSA_SHA3_512:
	case PKCS11_CKM_HASH_ML_DSA_SHAKE128:
	case PKCS11_CKM_HASH_ML_DSA_SHAKE256:
		if (key_type != PKCS11_CKK_ML_DSA) {
			EMSG("Invalid key %s for mechanism %s",
			     id2str_type(key_type, key_class),
			     id2str_proc(proc_id));
			return PKCS11_CKR_KEY_TYPE_INCONSISTENT;
		}
		if (key_class != PKCS11_CKO_PUBLIC_KEY &&
		    key_class != PKCS11_CKO_PRIVATE_KEY) {
			EMSG("Invalid key class for mechanism %s",
			     id2str_proc(proc_id));

			return PKCS11_CKR_KEY_FUNCTION_NOT_PERMITTED;
		}
		break;

	case PKCS11_CKM_SLH_DSA:
	case PKCS11_CKM_HASH_SLH_DSA:
	case PKCS11_CKM_HASH_SLH_DSA_SHA224:
	case PKCS11_CKM_HASH_SLH_DSA_SHA256:
	case PKCS11_CKM_HASH_SLH_DSA_SHA384:
	case PKCS11_CKM_HASH_SLH_DSA_SHA512:
	case PKCS11_CKM_HASH_SLH_DSA_SHA3_224:
	case PKCS11_CKM_HASH_SLH_DSA_SHA3_256:
	case PKCS11_CKM_HASH_SLH_DSA_SHA3_384:
	case PKCS11_CKM_HASH_SLH_DSA_SHA3_512:
	case PKCS11_CKM_HASH_SLH_DSA_SHAKE128:
	case PKCS11_CKM_HASH_SLH_DSA_SHAKE256:
		if (key_type != PKCS11_CKK_SLH_DSA) {
			EMSG("Invalid key %s for mechanism %s",
			     id2str_type(key_type, key_class),
			     id2str_proc(proc_id));
			return PKCS11_CKR_KEY_TYPE_INCONSISTENT;
		}
		if (key_class != PKCS11_CKO_PUBLIC_KEY &&
		    key_class != PKCS11_CKO_PRIVATE_KEY) {
			EMSG("Invalid key class for mechanism %s",
			     id2str_proc(proc_id));

			return PKCS11_CKR_KEY_FUNCTION_NOT_PERMITTED;
		}
		break;

	case PKCS11_CKM_EDDSA:
		if (key_type != PKCS11_CKK_EC_EDWARDS) {
			EMSG("Invalid key %s for mechanism %s",
			     id2str_type(key_type, key_class),
			     id2str_proc(proc_id));
			return PKCS11_CKR_KEY_TYPE_INCONSISTENT;
		}
		if (key_class != PKCS11_CKO_PUBLIC_KEY &&
		    key_class != PKCS11_CKO_PRIVATE_KEY) {
			EMSG("Invalid key class for mechanism %s",
			     id2str_proc(proc_id));

			return PKCS11_CKR_KEY_FUNCTION_NOT_PERMITTED;
		}
		break;

	case PKCS11_CKM_ECDSA:
	case PKCS11_CKM_ECDSA_SHA1:
	case PKCS11_CKM_ECDSA_SHA224:
	case PKCS11_CKM_ECDSA_SHA256:
	case PKCS11_CKM_ECDSA_SHA384:
	case PKCS11_CKM_ECDSA_SHA512:
	case PKCS11_CKM_ECDH1_DERIVE:
		if (key_type != PKCS11_CKK_EC &&
		    (proc_id != PKCS11_CKM_ECDH1_DERIVE ||
		     key_type != PKCS11_CKK_EC_MONTGOMERY)) {
			EMSG("Invalid key %s for mechanism %s",
			     id2str_type(key_type, key_class),
			     id2str_proc(proc_id));

			return PKCS11_CKR_KEY_TYPE_INCONSISTENT;
		}
		if (key_class != PKCS11_CKO_PUBLIC_KEY &&
		    key_class != PKCS11_CKO_PRIVATE_KEY) {
			EMSG("Invalid key class for mechanism %s",
			     id2str_proc(proc_id));

			return PKCS11_CKR_KEY_FUNCTION_NOT_PERMITTED;
		}
		break;
	case PKCS11_CKM_RSA_PKCS:
	case PKCS11_CKM_MD5_RSA_PKCS:
	case PKCS11_CKM_SHA1_RSA_PKCS:
	case PKCS11_CKM_SHA224_RSA_PKCS:
	case PKCS11_CKM_SHA256_RSA_PKCS:
	case PKCS11_CKM_SHA384_RSA_PKCS:
	case PKCS11_CKM_SHA512_RSA_PKCS:
	case PKCS11_CKM_RSA_AES_KEY_WRAP:
	case PKCS11_CKM_RSA_PKCS_OAEP:
	case PKCS11_CKM_RSA_PKCS_PSS:
	case PKCS11_CKM_RSA_X_509:
	case PKCS11_CKM_SHA1_RSA_PKCS_PSS:
	case PKCS11_CKM_SHA224_RSA_PKCS_PSS:
	case PKCS11_CKM_SHA256_RSA_PKCS_PSS:
	case PKCS11_CKM_SHA384_RSA_PKCS_PSS:
	case PKCS11_CKM_SHA512_RSA_PKCS_PSS:
		if (key_type != PKCS11_CKK_RSA) {
			EMSG("Invalid key %s for mechanism %s",
			     id2str_type(key_type, key_class),
			     id2str_proc(proc_id));

			return PKCS11_CKR_KEY_TYPE_INCONSISTENT;
		}
		if (key_class != PKCS11_CKO_PUBLIC_KEY &&
		    key_class != PKCS11_CKO_PRIVATE_KEY) {
			EMSG("Invalid key class for mechanism %s",
			     id2str_proc(proc_id));

			return PKCS11_CKR_KEY_FUNCTION_NOT_PERMITTED;
		}
		break;
	default:
		DMSG("Invalid processing %#"PRIx32"/%s", proc_id,
		     id2str_proc(proc_id));

		return PKCS11_CKR_MECHANISM_INVALID;
	}

	if (!parent_key_complies_allowed_processings(proc_id, head)) {
		DMSG("Allowed mechanism failed");
		return PKCS11_CKR_KEY_FUNCTION_NOT_PERMITTED;
	}

	if (function == PKCS11_FUNCTION_WRAP ||
	    function == PKCS11_FUNCTION_UNWRAP) {
		/* Enforce separation of Data and Key encryption */
		if (get_bool(head, PKCS11_CKA_DECRYPT) ||
		    get_bool(head, PKCS11_CKA_ENCRYPT)) {
			DMSG("Must not use data encryption keys for wrap/unwrap");
			return PKCS11_CKR_KEY_FUNCTION_NOT_PERMITTED;
		}
	}

	return PKCS11_CKR_OK;
}

bool attribute_is_exportable(struct pkcs11_attribute_head *req_attr,
			     struct pkcs11_object *obj)
{
	uint8_t boolval = 0;
	uint32_t boolsize = 0;
	enum pkcs11_rc rc = PKCS11_CKR_GENERAL_ERROR;
	enum pkcs11_class_id key_class = get_class(obj->attributes);

	if (attribute_is_hidden(req_attr))
		return false;

	if (key_class != PKCS11_CKO_SECRET_KEY &&
	    key_class != PKCS11_CKO_PRIVATE_KEY)
		return true;

	switch (req_attr->id) {
	case PKCS11_CKA_PRIVATE_EXPONENT:
	case PKCS11_CKA_PRIME_1:
	case PKCS11_CKA_PRIME_2:
	case PKCS11_CKA_EXPONENT_1:
	case PKCS11_CKA_EXPONENT_2:
	case PKCS11_CKA_COEFFICIENT:
	case PKCS11_CKA_VALUE:
	case PKCS11_CKA_SEED:
		boolsize = sizeof(boolval);
		rc = get_attribute(obj->attributes, PKCS11_CKA_EXTRACTABLE,
				   &boolval, &boolsize);
		if (rc || boolval == PKCS11_FALSE)
			return false;

		boolsize = sizeof(boolval);
		rc = get_attribute(obj->attributes, PKCS11_CKA_SENSITIVE,
				   &boolval, &boolsize);
		if (rc || boolval == PKCS11_TRUE)
			return false;
		break;
	default:
		break;
	}

	return true;
}

static bool attr_is_modifiable_any_key(struct pkcs11_attribute_head *attr)
{
	switch (attr->id) {
	case PKCS11_CKA_ID:
	case PKCS11_CKA_START_DATE:
	case PKCS11_CKA_END_DATE:
	case PKCS11_CKA_DERIVE:
		return true;
	default:
		return false;
	}
}

static bool attr_is_modifiable_secret_key(struct pkcs11_attribute_head *attr,
					  struct pkcs11_session *session,
					  struct pkcs11_object *obj)
{
	switch (attr->id) {
	case PKCS11_CKA_ENCRYPT:
	case PKCS11_CKA_DECRYPT:
	case PKCS11_CKA_SIGN:
	case PKCS11_CKA_VERIFY:
	case PKCS11_CKA_WRAP:
	case PKCS11_CKA_UNWRAP:
	case PKCS11_CKA_CHECK_VALUE:
		return true;
	/* Can't be modified once set to CK_FALSE - 12 in Table 10 */
	case PKCS11_CKA_EXTRACTABLE:
		return get_bool(obj->attributes, attr->id);
	/* Can't be modified once set to CK_TRUE - 11 in Table 10 */
	case PKCS11_CKA_SENSITIVE:
	case PKCS11_CKA_WRAP_WITH_TRUSTED:
		return !get_bool(obj->attributes, attr->id);
	/* Change in CKA_TRUSTED can only be done by SO */
	case PKCS11_CKA_TRUSTED:
		return pkcs11_session_is_so(session);
	case PKCS11_CKA_NEVER_EXTRACTABLE:
	case PKCS11_CKA_ALWAYS_SENSITIVE:
		return false;
	default:
		return false;
	}
}

static bool attr_is_modifiable_public_key(struct pkcs11_attribute_head *attr,
					  struct pkcs11_session *session,
					  struct pkcs11_object *obj __unused)
{
	switch (attr->id) {
	case PKCS11_CKA_SUBJECT:
	case PKCS11_CKA_ENCRYPT:
	case PKCS11_CKA_VERIFY:
	case PKCS11_CKA_VERIFY_RECOVER:
	case PKCS11_CKA_WRAP:
	case PKCS11_CKA_ENCAPSULATE:
		return true;
	case PKCS11_CKA_TRUSTED:
		/* Change in CKA_TRUSTED can only be done by SO */
		return pkcs11_session_is_so(session);
	default:
		return false;
	}
}

static bool attr_is_modifiable_private_key(struct pkcs11_attribute_head *attr,
					   struct pkcs11_session *sess __unused,
					   struct pkcs11_object *obj)
{
	switch (attr->id) {
	case PKCS11_CKA_SUBJECT:
	case PKCS11_CKA_DECRYPT:
	case PKCS11_CKA_SIGN:
	case PKCS11_CKA_SIGN_RECOVER:
	case PKCS11_CKA_UNWRAP:
	case PKCS11_CKA_DECAPSULATE:
	/*
	 * TBD: Revisit if we don't support PKCS11_CKA_PUBLIC_KEY_INFO
	 * Specification mentions that if this attribute is
	 * supplied as part of a template for C_CreateObject, C_CopyObject or
	 * C_SetAttributeValue for a private key, the token MUST verify
	 * correspondence between the private key data and the public key data
	 * as supplied in CKA_PUBLIC_KEY_INFO. This needs to be
	 * taken care of when this object type will be implemented
	 */
	case PKCS11_CKA_PUBLIC_KEY_INFO:
		return true;
	/* Can't be modified once set to CK_FALSE - 12 in Table 10 */
	case PKCS11_CKA_EXTRACTABLE:
		return get_bool(obj->attributes, attr->id);
	/* Can't be modified once set to CK_TRUE - 11 in Table 10 */
	case PKCS11_CKA_SENSITIVE:
	case PKCS11_CKA_WRAP_WITH_TRUSTED:
		return !get_bool(obj->attributes, attr->id);
	case PKCS11_CKA_NEVER_EXTRACTABLE:
	case PKCS11_CKA_ALWAYS_SENSITIVE:
		return false;
	default:
		return false;
	}
}

static bool attr_is_modifiable_certificate(struct pkcs11_attribute_head *attr,
					   struct pkcs11_session *session,
					   struct pkcs11_object *obj)
{
	uint8_t boolval = 0;
	uint32_t boolsize = 0;
	enum pkcs11_rc rc = PKCS11_CKR_GENERAL_ERROR;

	/* Trusted certificates cannot be modified. */
	rc = get_attribute(obj->attributes, PKCS11_CKA_TRUSTED,
			   &boolval, &boolsize);
	if (rc || boolval == PKCS11_TRUE)
		return false;

	/* Common certificate attributes */
	switch (attr->id) {
	case PKCS11_CKA_TRUSTED:
		/*
		 * The CKA_TRUSTED attribute cannot be set to CK_TRUE by an
		 * application. It MUST be set by a token initialization
		 * application or by the token’s SO.
		 */
		return pkcs11_session_is_so(session);
	case PKCS11_CKA_CERTIFICATE_TYPE:
	case PKCS11_CKA_CERTIFICATE_CATEGORY:
		return false;
	default:
		break;
	}

	/* Certificate type specific attributes */
	switch (get_certificate_type(obj->attributes)) {
	case PKCS11_CKC_X_509:
		/*
		 * Only the CKA_ID, CKA_ISSUER, and CKA_SERIAL_NUMBER
		 * attributes may be modified after the object is created.
		 */
		switch (attr->id) {
		case PKCS11_CKA_ID:
		case PKCS11_CKA_ISSUER:
		case PKCS11_CKA_SERIAL_NUMBER:
			return true;
		default:
			break;
		}
		break;
	default:
		/* Unsupported certificate type */
		break;
	}

	return false;
}

static bool attribute_is_modifiable(struct pkcs11_session *session,
				    struct pkcs11_attribute_head *req_attr,
				    struct pkcs11_object *obj,
				    enum pkcs11_class_id class,
				    enum processing_func function)
{
	/* Check modifiable attributes common to any object */
	switch (req_attr->id) {
	case PKCS11_CKA_LABEL:
		return true;
	case PKCS11_CKA_TOKEN:
	case PKCS11_CKA_MODIFIABLE:
	case PKCS11_CKA_DESTROYABLE:
	case PKCS11_CKA_PRIVATE:
		return function == PKCS11_FUNCTION_COPY;
	case PKCS11_CKA_COPYABLE:
		/*
		 * Specification mentions that if the attribute value is false
		 * it can't be set to true. Reading this we assume that it
		 * should be possible to modify this attribute even though this
		 * is not marked as modifiable in Table 10 if done in right
		 * direction i.e from TRUE -> FALSE.
		 */
		return get_bool(obj->attributes, req_attr->id);
	default:
		break;
	}

	/* Attribute checking based on class type */
	switch (class) {
	case PKCS11_CKO_SECRET_KEY:
	case PKCS11_CKO_PUBLIC_KEY:
	case PKCS11_CKO_PRIVATE_KEY:
		if (attr_is_modifiable_any_key(req_attr))
			return true;
		if (class == PKCS11_CKO_SECRET_KEY &&
		    attr_is_modifiable_secret_key(req_attr, session, obj))
			return true;
		if (class == PKCS11_CKO_PUBLIC_KEY &&
		    attr_is_modifiable_public_key(req_attr, session, obj))
			return true;
		if (class == PKCS11_CKO_PRIVATE_KEY &&
		    attr_is_modifiable_private_key(req_attr, session, obj))
			return true;
		break;
	case PKCS11_CKO_DATA:
		/* None of the data object attributes are modifiable */
		return false;
	case PKCS11_CKO_CERTIFICATE:
		return attr_is_modifiable_certificate(req_attr, session, obj);
	default:
		break;
	}

	return false;
}

enum pkcs11_rc check_attrs_against_modification(struct pkcs11_session *session,
						struct obj_attrs *head,
						struct pkcs11_object *obj,
						enum processing_func function)
{
	enum pkcs11_class_id class = PKCS11_CKO_UNDEFINED_ID;
	char *cur = NULL;
	char *end = NULL;
	size_t len = 0;

	class = get_class(obj->attributes);

	cur = (char *)head + sizeof(struct obj_attrs);
	end = cur + head->attrs_size;

	for (; cur < end; cur += len) {
		/* Structure aligned copy of the pkcs11_ref in the object */
		struct pkcs11_attribute_head cli_ref = { };

		TEE_MemMove(&cli_ref, cur, sizeof(cli_ref));
		len = sizeof(cli_ref) + cli_ref.size;

		/* Protect hidden attributes */
		if (attribute_is_hidden(&cli_ref))
			return PKCS11_CKR_ATTRIBUTE_TYPE_INVALID;

		/*
		 * Check 1 - Check if attribute belongs to the object
		 * The obj->attributes has all the attributes in
		 * it which are allowed for an object.
		 */
		if (get_attribute_ptr(obj->attributes, cli_ref.id, NULL,
				      NULL) == PKCS11_RV_NOT_FOUND)
			return PKCS11_CKR_ATTRIBUTE_TYPE_INVALID;

		/* Check 2 - Is attribute modifiable */
		if (!attribute_is_modifiable(session, &cli_ref, obj, class,
					     function))
			return PKCS11_CKR_ATTRIBUTE_READ_ONLY;

		/*
		 * Checks for modification in PKCS11_CKA_TOKEN and
		 * PKCS11_CKA_PRIVATE are required for PKCS11_FUNCTION_COPY
		 * only, so skip them for PKCS11_FUNCTION_MODIFY.
		 */
		if (function == PKCS11_FUNCTION_MODIFY)
			continue;

		/*
		 * An attempt to copy an object to a token will fail for
		 * RO session
		 */
		if (cli_ref.id == PKCS11_CKA_TOKEN &&
		    get_bool(head, PKCS11_CKA_TOKEN)) {
			if (!pkcs11_session_is_read_write(session)) {
				DMSG("Can't copy to token in a RO session");
				return PKCS11_CKR_SESSION_READ_ONLY;
			}
		}

		if (cli_ref.id == PKCS11_CKA_PRIVATE) {
			bool parent_priv =
				get_bool(obj->attributes, cli_ref.id);
			bool obj_priv = get_bool(head, cli_ref.id);

			/*
			 * If PKCS11_CKA_PRIVATE is being set to TRUE from
			 * FALSE, user has to be logged in
			 */
			if (!parent_priv && obj_priv) {
				if ((pkcs11_session_is_public(session) ||
				     pkcs11_session_is_so(session)))
					return PKCS11_CKR_USER_NOT_LOGGED_IN;
			}

			/*
			 * Restriction added - Even for Copy, do not allow
			 * modification of CKA_PRIVATE from TRUE to FALSE
			 */
			if (parent_priv && !obj_priv)
				return PKCS11_CKR_TEMPLATE_INCONSISTENT;
		}
	}

	return PKCS11_CKR_OK;
}

static enum pkcs11_rc set_secret_key_data(struct obj_attrs **head, void *data,
					  size_t key_size)
{
	uint32_t size = sizeof(uint32_t);
	uint32_t key_length = 0;
	enum pkcs11_rc rc = PKCS11_CKR_GENERAL_ERROR;

	/* Get key size if present in template */
	rc = get_attribute(*head, PKCS11_CKA_VALUE_LEN, &key_length, &size);
	if (rc && rc != PKCS11_RV_NOT_FOUND)
		return rc;

	if (key_length) {
		if (key_size < key_length)
			return PKCS11_CKR_DATA_LEN_RANGE;
	} else {
		key_length = key_size;
		rc = set_attribute(head, PKCS11_CKA_VALUE_LEN, &key_length,
				   sizeof(uint32_t));
		if (rc)
			return rc;
	}

	/* Now we can check the VALUE_LEN field */
	rc = check_created_attrs(*head, NULL);
	if (rc)
		return rc;

	/* Remove the default empty value attribute if found */
	rc = remove_empty_attribute(head, PKCS11_CKA_VALUE);
	if (rc != PKCS11_CKR_OK && rc != PKCS11_RV_NOT_FOUND)
		return PKCS11_CKR_GENERAL_ERROR;

	rc = add_attribute(head, PKCS11_CKA_VALUE, data, key_length);
	if (rc)
		return rc;

	return set_check_value_attr(head);
}

static enum pkcs11_rc set_private_key_data_rsa(struct obj_attrs **head,
					       void *data,
					       size_t key_size)
{
	enum pkcs11_rc rc = PKCS11_CKR_GENERAL_ERROR;
	int mbedtls_rc = 0;
	uint32_t key_bits = 0;
	uint32_t size = 0;
	uint32_t buffer_size = 0;
	void *buffer = NULL;
	mbedtls_pk_context pk = { };
	mbedtls_rsa_context *rsa = NULL;
	mbedtls_mpi n = { };
	mbedtls_mpi e = { };
	mbedtls_mpi d = { };
	mbedtls_mpi p = { };
	mbedtls_mpi q = { };

	rc = get_u32_attribute(*head, PKCS11_CKA_MODULUS_BITS, &key_bits);
	if (rc && rc != PKCS11_RV_NOT_FOUND)
		return rc;

	if (remove_empty_attribute(head, PKCS11_CKA_MODULUS) ||
	    remove_empty_attribute(head, PKCS11_CKA_PUBLIC_EXPONENT) ||
	    remove_empty_attribute(head, PKCS11_CKA_PRIVATE_EXPONENT) ||
	    remove_empty_attribute(head, PKCS11_CKA_PRIME_1) ||
	    remove_empty_attribute(head, PKCS11_CKA_PRIME_2))
		return PKCS11_CKR_GENERAL_ERROR;

	mbedtls_pk_init(&pk);
	mbedtls_mpi_init(&n);
	mbedtls_mpi_init(&e);
	mbedtls_mpi_init(&d);
	mbedtls_mpi_init(&p);
	mbedtls_mpi_init(&q);

	mbedtls_rc = mbedtls_pk_parse_key(&pk, data, key_size,
					  NULL, 0, mbd_rand, NULL);
	if (mbedtls_rc) {
		rc = PKCS11_CKR_ARGUMENTS_BAD;
		goto out;
	}

	rsa = mbedtls_pk_rsa(pk);
	if (!rsa) {
		rc = PKCS11_CKR_GENERAL_ERROR;
		goto out;
	}

	mbedtls_rc = mbedtls_rsa_export(rsa, &n, &p, &q, &d, &e);
	if (mbedtls_rc) {
		rc = PKCS11_CKR_ARGUMENTS_BAD;
		goto out;
	}

	if (key_bits && mbedtls_mpi_bitlen(&n) != key_bits) {
		rc = PKCS11_CKR_WRAPPED_KEY_LEN_RANGE;
		goto out;
	}

	size = ROUNDUP_DIV(mbedtls_mpi_bitlen(&n), 8);
	buffer_size = size;
	buffer = TEE_Malloc(buffer_size, TEE_USER_MEM_HINT_NO_FILL_ZERO);
	if (!buffer) {
		rc = PKCS11_CKR_DEVICE_MEMORY;
		goto out;
	}

	mbedtls_rc = mbedtls_mpi_write_binary(&n, buffer, size);
	if (mbedtls_rc) {
		rc = PKCS11_CKR_WRAPPED_KEY_INVALID;
		goto out;
	}

	rc = add_attribute(head, PKCS11_CKA_MODULUS, buffer, size);
	if (rc)
		goto out;

	size = ROUNDUP_DIV(mbedtls_mpi_bitlen(&e), 8);
	if (buffer_size < size) {
		rc = PKCS11_CKR_WRAPPED_KEY_LEN_RANGE;
		goto out;
	}

	mbedtls_rc = mbedtls_mpi_write_binary(&e, buffer, size);
	if (mbedtls_rc) {
		rc = PKCS11_CKR_WRAPPED_KEY_INVALID;
		goto out;
	}

	rc = add_attribute(head, PKCS11_CKA_PUBLIC_EXPONENT, buffer, size);
	if (rc)
		goto out;

	size = ROUNDUP_DIV(mbedtls_mpi_bitlen(&d), 8);
	if (buffer_size < size) {
		rc = PKCS11_CKR_WRAPPED_KEY_LEN_RANGE;
		goto out;
	}

	mbedtls_rc = mbedtls_mpi_write_binary(&d, buffer, size);
	if (mbedtls_rc) {
		rc = PKCS11_CKR_WRAPPED_KEY_INVALID;
		goto out;
	}

	rc = add_attribute(head, PKCS11_CKA_PRIVATE_EXPONENT, buffer, size);
	if (rc)
		goto out;

	size = ROUNDUP_DIV(mbedtls_mpi_bitlen(&p), 8);
	if (buffer_size < size) {
		rc = PKCS11_CKR_WRAPPED_KEY_LEN_RANGE;
		goto out;
	}

	mbedtls_rc = mbedtls_mpi_write_binary(&p, buffer, size);
	if (mbedtls_rc) {
		rc = PKCS11_CKR_WRAPPED_KEY_INVALID;
		goto out;
	}

	rc = add_attribute(head, PKCS11_CKA_PRIME_1, buffer, size);
	if (rc)
		goto out;

	size = ROUNDUP_DIV(mbedtls_mpi_bitlen(&q), 8);
	if (buffer_size < size) {
		rc = PKCS11_CKR_WRAPPED_KEY_LEN_RANGE;
		goto out;
	}

	mbedtls_rc = mbedtls_mpi_write_binary(&q, buffer, size);
	if (mbedtls_rc) {
		rc = PKCS11_CKR_WRAPPED_KEY_INVALID;
		goto out;
	}

	rc = add_attribute(head, PKCS11_CKA_PRIME_2, buffer, size);

out:
	mbedtls_pk_free(&pk);
	mbedtls_mpi_free(&n);
	mbedtls_mpi_free(&e);
	mbedtls_mpi_free(&d);
	mbedtls_mpi_free(&p);
	mbedtls_mpi_free(&q);
	TEE_Free(buffer);
	return rc;
}

enum pkcs11_rc set_key_data(struct obj_attrs **head, void *data,
			    size_t key_size)
{
	switch (get_class(*head)) {
	case PKCS11_CKO_SECRET_KEY:
		return set_secret_key_data(head, data, key_size);
	case PKCS11_CKO_PRIVATE_KEY:
		if (get_key_type(*head) == PKCS11_CKK_RSA)
			return set_private_key_data_rsa(head, data, key_size);
		break;
	default:
		return PKCS11_CKR_GENERAL_ERROR;
	}

	return PKCS11_CKR_GENERAL_ERROR;
}

static enum pkcs11_rc alloc_copy_attribute_value(struct obj_attrs *head,
						 void **data, uint32_t *sz)
{
	enum pkcs11_rc rc = PKCS11_CKR_GENERAL_ERROR;
	void *buffer = NULL;
	void *value = NULL;

	rc = get_attribute_ptr(head, PKCS11_CKA_VALUE, &value, sz);
	if (rc)
		return PKCS11_CKR_ARGUMENTS_BAD;

	buffer = TEE_Malloc(*sz, TEE_USER_MEM_HINT_NO_FILL_ZERO);
	if (!buffer)
		return PKCS11_CKR_DEVICE_MEMORY;

	TEE_MemMove(buffer, value, *sz);
	*data = buffer;

	return PKCS11_CKR_OK;
}

static enum pkcs11_rc
encode_rsa_private_key_der(struct obj_attrs *head, void **data, uint32_t *sz)
{
	enum pkcs11_rc rc = PKCS11_CKR_GENERAL_ERROR;
	int i = 0;
	int mbedtls_rc = 0;
	int start = 0;
	int der_size = 0;
	void *n = NULL;
	void *p = NULL;
	void *q = NULL;
	void *d = NULL;
	void *e = NULL;
	uint32_t n_len = 0;
	uint32_t p_len = 0;
	uint32_t q_len = 0;
	uint32_t d_len = 0;
	uint32_t e_len = 0;
	uint8_t *buffer = NULL;
	mbedtls_pk_context pk = { };
	mbedtls_rsa_context *rsa = NULL;
	const mbedtls_pk_info_t *pk_info = NULL;

	mbedtls_pk_init(&pk);
	pk_info = mbedtls_pk_info_from_type(MBEDTLS_PK_RSA);
	if (mbedtls_pk_setup(&pk, pk_info)) {
		rc = PKCS11_CKR_GENERAL_ERROR;
		goto out;
	}

	rc = get_attribute_ptr(head, PKCS11_CKA_MODULUS, &n, &n_len);
	if (rc)
		goto out;

	rc = get_attribute_ptr(head, PKCS11_CKA_PRIME_1, &p, &p_len);
	if (rc)
		goto out;

	rc = get_attribute_ptr(head, PKCS11_CKA_PRIME_2, &q, &q_len);
	if (rc)
		goto out;

	rc = get_attribute_ptr(head, PKCS11_CKA_PRIVATE_EXPONENT, &d, &d_len);
	if (rc)
		goto out;

	rc = get_attribute_ptr(head, PKCS11_CKA_PUBLIC_EXPONENT, &e, &e_len);
	if (rc)
		goto out;

	rsa = mbedtls_pk_rsa(pk);
	if (!rsa) {
		rc = PKCS11_CKR_GENERAL_ERROR;
		goto out;
	}

	mbedtls_rc = mbedtls_rsa_import_raw(rsa, n, n_len, p, p_len,
					    q, q_len, d, d_len, e, e_len);
	if (mbedtls_rc) {
		rc = PKCS11_CKR_ARGUMENTS_BAD;
		goto out;
	}

	if (mbedtls_rsa_complete(rsa)) {
		rc = PKCS11_CKR_ARGUMENTS_BAD;
		goto out;
	}

	if (mbedtls_rsa_check_privkey(rsa)) {
		rc = PKCS11_CKR_ARGUMENTS_BAD;
		goto out;
	}

	der_size = n_len * 8;
	buffer = TEE_Malloc(der_size, TEE_USER_MEM_HINT_NO_FILL_ZERO);
	if (!buffer) {
		rc = PKCS11_CKR_DEVICE_MEMORY;
		goto out;
	}

	mbedtls_rc = mbedtls_pk_write_key_der(&pk, buffer, der_size);
	if (mbedtls_rc < 0) {
		rc = PKCS11_CKR_ARGUMENTS_BAD;
		goto out;
	}

	start = der_size - mbedtls_rc;
	for (i = 0; i < mbedtls_rc; i++) {
		buffer[i] = buffer[i + start];
		buffer[i + start] = 0;
	}

	*data = buffer;
	*sz = mbedtls_rc;
out:
	mbedtls_pk_free(&pk);

	if (rc)
		TEE_Free(buffer);

	return rc;
}

enum pkcs11_rc alloc_key_data_to_wrap(struct obj_attrs *head, void **data,
				      uint32_t *sz)
{
	enum pkcs11_rc rc = PKCS11_CKR_GENERAL_ERROR;

	switch (get_class(head)) {
	case PKCS11_CKO_SECRET_KEY:
		rc = alloc_copy_attribute_value(head, data, sz);
		break;
	case PKCS11_CKO_PRIVATE_KEY:
		if (get_key_type(head) == PKCS11_CKK_RSA)
			rc = encode_rsa_private_key_der(head, data, sz);
		break;
	default:
		break;
	}

	return rc;
}

enum pkcs11_rc add_missing_attribute_id(struct obj_attrs **pub_head,
					struct obj_attrs **priv_head)
{
	enum pkcs11_rc rc = PKCS11_CKR_GENERAL_ERROR;
	void *id1 = NULL;
	uint32_t id1_size = 0;
	void *id2 = NULL;
	uint32_t id2_size = 0;

	assert(pub_head);
	assert(priv_head);

	rc = get_attribute_ptr(*pub_head, PKCS11_CKA_ID, &id1, &id1_size);
	if (rc) {
		if (rc != PKCS11_RV_NOT_FOUND)
			return rc;
		id1 = NULL;
	} else if (!id1_size) {
		id1 = NULL;
	}

	rc = get_attribute_ptr(*priv_head, PKCS11_CKA_ID, &id2, &id2_size);
	if (rc) {
		if (rc != PKCS11_RV_NOT_FOUND)
			return rc;
		id2 = NULL;
	} else if (!id2_size) {
		id2 = NULL;
	}

	/* Both have value -- let them be what caller has specified them */
	if (id1 && id2)
		return PKCS11_CKR_OK;

	/* Both are empty -- leave empty values */
	if (!id1 && !id2)
		return PKCS11_CKR_OK;

	/* Cross copy CKA_ID value */
	if (id1)
		return set_attribute(priv_head, PKCS11_CKA_ID, id1, id1_size);
	else
		return set_attribute(pub_head, PKCS11_CKA_ID, id2, id2_size);
}

/*
 * The key check value is derived from the object by taking the first
 * three bytes of the SHA-1 hash of the object's CKA_VALUE attribute.
 */
static enum pkcs11_rc compute_check_value_with_sha1(void *key,
						    uint32_t key_size,
						    void *kcv)
{
	enum pkcs11_rc rc = PKCS11_CKR_GENERAL_ERROR;
	TEE_Result res = TEE_ERROR_GENERIC;
	TEE_OperationHandle op = TEE_HANDLE_NULL;
	size_t buf_size = TEE_MAX_HASH_SIZE;
	uint8_t *buf = NULL;

	assert(key && kcv);

	res = TEE_AllocateOperation(&op, TEE_ALG_SHA1, TEE_MODE_DIGEST, 0);
	rc = tee2pkcs_error(res);
	if (rc != PKCS11_CKR_OK)
		goto out;

	buf = TEE_Malloc(buf_size, TEE_MALLOC_FILL_ZERO);
	if (!buf) {
		rc = PKCS11_CKR_DEVICE_MEMORY;
		goto out;
	}

	res = TEE_DigestDoFinal(op, key, key_size, buf, &buf_size);
	rc = tee2pkcs_error(res);
	if (rc != PKCS11_CKR_OK)
		goto out;

	TEE_MemMove(kcv, buf, PKCS11_CKA_CHECK_VALUE_SIZE);

out:
	TEE_Free(buf);
	TEE_FreeOperation(op);

	return rc;
}

/*
 * The key check value that is calculated as follows:
 * 1) Take a buffer of the cipher block size of binary zeros (0x00).
 * 2) Encrypt this block in ECB mode.
 * 3) Take the first three bytes of cipher text as the check value.
 */
static enum pkcs11_rc compute_check_value_with_ecb(void *key, uint32_t key_size,
						   void *kcv)
{
	enum pkcs11_rc rc = PKCS11_CKR_GENERAL_ERROR;
	TEE_Result res = TEE_ERROR_GENERIC;
	TEE_OperationHandle op = TEE_HANDLE_NULL;
	TEE_ObjectHandle hkey = TEE_HANDLE_NULL;
	TEE_Attribute attr = { };
	uint8_t buf[TEE_AES_BLOCK_SIZE] = { };
	size_t buf_size = sizeof(buf);

	assert(key && kcv);

	res = TEE_AllocateOperation(&op, TEE_ALG_AES_ECB_NOPAD,
				    TEE_MODE_ENCRYPT, key_size * 8);
	rc = tee2pkcs_error(res);
	if (rc != PKCS11_CKR_OK)
		goto out;

	res = TEE_AllocateTransientObject(TEE_TYPE_AES, key_size * 8, &hkey);
	rc = tee2pkcs_error(res);
	if (rc != PKCS11_CKR_OK)
		goto out;

	TEE_InitRefAttribute(&attr, TEE_ATTR_SECRET_VALUE, key, key_size);

	res = TEE_PopulateTransientObject(hkey, &attr, 1);
	rc = tee2pkcs_error(res);
	if (rc != PKCS11_CKR_OK)
		goto out;

	res = TEE_SetOperationKey(op, hkey);
	rc = tee2pkcs_error(res);
	if (rc != PKCS11_CKR_OK)
		goto out;

	TEE_CipherInit(op, NULL, 0);

	res = TEE_CipherDoFinal(op, buf, buf_size, buf, &buf_size);
	rc = tee2pkcs_error(res);
	if (rc != PKCS11_CKR_OK)
		goto out;

	TEE_MemMove(kcv, buf, PKCS11_CKA_CHECK_VALUE_SIZE);

out:
	TEE_FreeTransientObject(hkey);
	TEE_FreeOperation(op);

	return rc;
}

enum pkcs11_rc set_check_value_attr(struct obj_attrs **head)
{
	enum pkcs11_rc rc = PKCS11_CKR_GENERAL_ERROR;
	uint32_t val_len = 0;
	uint32_t kcv2_len = 0;
	void *val = NULL;
	uint8_t kcv[PKCS11_CKA_CHECK_VALUE_SIZE] = { };
	void *kcv2 = NULL;

	assert(head && *head);

	if (!IS_ENABLED(CFG_PKCS11_TA_CHECK_VALUE_ATTRIBUTE))
		return PKCS11_CKR_OK;

	switch (get_class(*head)) {
	case PKCS11_CKO_SECRET_KEY:
	case PKCS11_CKO_CERTIFICATE:
		break;
	default:
		/* Nothing to do */
		return PKCS11_CKR_OK;
	}

	/* Check whether CKA_CHECK_VALUE has been provided in the template */
	rc = get_attribute_ptr(*head, PKCS11_CKA_CHECK_VALUE, &kcv2, &kcv2_len);

	if (rc != PKCS11_CKR_OK && rc != PKCS11_RV_NOT_FOUND)
		return PKCS11_CKR_GENERAL_ERROR;

	/*
	 * The generation of the KCV may be prevented by the application
	 * supplying the attribute in the template as a no-value (0 length)
	 * entry.
	 */
	if (rc == PKCS11_CKR_OK && !kcv2_len)
		return PKCS11_CKR_OK;

	if (rc == PKCS11_CKR_OK && kcv2_len != PKCS11_CKA_CHECK_VALUE_SIZE)
		return PKCS11_CKR_ATTRIBUTE_VALUE_INVALID;

	/* Get key CKA_VALUE */
	rc = get_attribute_ptr(*head, PKCS11_CKA_VALUE, &val, &val_len);
	if (rc)
		return rc;

	if (get_class(*head) == PKCS11_CKO_SECRET_KEY) {
		switch (get_key_type(*head)) {
		case PKCS11_CKK_AES:
			rc = compute_check_value_with_ecb(val, val_len, kcv);
			break;
		/*
		 * PKCS#11 3.2 6.58.2: SHA-1 of CKA_VALUE for ChaCha20. No KCV
		 * algorithm is given for AES-XTS: as a generic secret.
		 */
		case PKCS11_CKK_CHACHA20:
		case PKCS11_CKK_AES_XTS:
		case PKCS11_CKK_POLY1305:
		case PKCS11_CKK_HKDF:
		case PKCS11_CKK_GENERIC_SECRET:
		case PKCS11_CKK_MD5_HMAC:
		case PKCS11_CKK_SHA_1_HMAC:
		case PKCS11_CKK_SHA256_HMAC:
		case PKCS11_CKK_SHA384_HMAC:
		case PKCS11_CKK_SHA512_HMAC:
		case PKCS11_CKK_SHA3_224_HMAC:
		case PKCS11_CKK_SHA3_256_HMAC:
		case PKCS11_CKK_SHA3_384_HMAC:
		case PKCS11_CKK_SHA3_512_HMAC:
		case PKCS11_CKK_SHA224_HMAC:
			rc = compute_check_value_with_sha1(val, val_len, kcv);
			break;
		default:
			rc = PKCS11_CKR_TEMPLATE_INCONSISTENT;
			break;
		}
	} else {
		rc = compute_check_value_with_sha1(val, val_len, kcv);
	}

	if (rc)
		return rc;

	/*
	 * If the computed KCV does not match the provided one
	 * then return CKR_ATTRIBUTE_VALUE_INVALID
	 */
	if (kcv2_len) {
		/* Provided KCV value shall match the computed one */
		if (TEE_MemCompare(kcv2, kcv, PKCS11_CKA_CHECK_VALUE_SIZE))
			rc = PKCS11_CKR_ATTRIBUTE_VALUE_INVALID;
	} else {
		rc = add_attribute(head, PKCS11_CKA_CHECK_VALUE, kcv,
				   PKCS11_CKA_CHECK_VALUE_SIZE);
	}

	return rc;
}
