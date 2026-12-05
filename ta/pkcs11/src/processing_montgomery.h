/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Copyright (c) 2026, Vaisala Oyj
 */

#ifndef PKCS11_TA_PROCESSING_MONTGOMERY_H
#define PKCS11_TA_PROCESSING_MONTGOMERY_H

#include <pkcs11_ta.h>
#include <stdbool.h>
#include <stddef.h>
#include <tee_internal_api.h>

#include "object.h"
#include "pkcs11_attributes.h"
#include "serializer.h"

/* Largest Montgomery key, X448, in bytes (RFC 7748) */
#define MONTGOMERY_MAX_KEY_SIZE	56

/*
 * montgomery_key_bits() - TEE key size of a Montgomery curve
 * @ec_params: the DER encoded CKA_EC_PARAMS
 * @size: its size in bytes
 *
 * Montgomery keys name their curve by the printable string "curve25519"
 * or "curve448" of RFC 7748, or by the id-X25519 or id-X448 object
 * identifier of RFC 8410. Return the TEE key size of the curve, 256 for
 * X25519 or 448 for X448, or 0 if the curve is not one of them or the
 * TEE does not support it.
 */
size_t montgomery_key_bits(const void *ec_params, size_t size);

/*
 * montgomery_max_field_bits() - Largest supported Montgomery field size
 *
 * The field size in bits of PKCS#11 mechanism information: 448 when the
 * TEE has X448, else 255.
 */
uint32_t montgomery_max_field_bits(void);

/*
 * check_montgomery_key_attrs() - Check an imported Montgomery key
 * @head: the attributes of a CKK_EC_MONTGOMERY key
 *
 * CKA_EC_POINT of a public key and CKA_VALUE of a private key must be of
 * the size of the curve. Add the public value of an imported private
 * key, which the TEE needs, as hidden attribute.
 */
enum pkcs11_rc check_montgomery_key_attrs(struct obj_attrs **head);

/*
 * generate_montgomery_keys() - CKM_EC_MONTGOMERY_KEY_PAIR_GEN
 * @proc_params: the mechanism, which takes no parameter
 * @pub_head: attributes of the public key, with CKA_EC_PARAMS
 * @priv_head: attributes of the private key
 */
enum pkcs11_rc
generate_montgomery_keys(struct pkcs11_attribute_head *proc_params,
			 struct obj_attrs **pub_head,
			 struct obj_attrs **priv_head);

/*
 * load_tee_montgomery_key_attrs() - TEE attributes of a private key
 * @tee_attrs: output allocated array of TEE attributes
 * @tee_count: output number of TEE attributes
 * @obj: the CKK_EC_MONTGOMERY private key
 */
enum pkcs11_rc load_tee_montgomery_key_attrs(TEE_Attribute **tee_attrs,
					     size_t *tee_count,
					     struct pkcs11_object *obj);

/*
 * montgomery_tee_type() - TEE key pair type of a Montgomery key
 * @obj: the CKK_EC_MONTGOMERY key
 * @tee_type: output TEE_TYPE_X25519_KEYPAIR or TEE_TYPE_X448_KEYPAIR
 * @tee_algo: output TEE_ALG_X25519 or TEE_ALG_X448, or NULL
 */
enum pkcs11_rc montgomery_tee_type(struct pkcs11_object *obj,
				   uint32_t *tee_type, uint32_t *tee_algo);

/*
 * pkcs2tee_param_montgomery() - The peer public value of CKM_ECDH1_DERIVE
 * @proc_params: the serialized CK_ECDH1_DERIVE_PARAMS
 * @tee_algo: TEE_ALG_X25519 or TEE_ALG_X448, of the operation
 * @pub_attr: output TEE attribute of the public value
 * @pub_data: output pointer to the public value in @proc_params
 * @pub_size: output size of the public value, the size of the curve
 */
enum pkcs11_rc
pkcs2tee_param_montgomery(struct pkcs11_attribute_head *proc_params,
			  uint32_t tee_algo, uint32_t *pub_attr,
			  void **pub_data, size_t *pub_size);

#endif /*PKCS11_TA_PROCESSING_MONTGOMERY_H*/
