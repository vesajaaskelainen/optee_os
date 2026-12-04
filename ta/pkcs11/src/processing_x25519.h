/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Copyright (c) 2026, Vaisala Oyj
 */

#ifndef PKCS11_TA_PROCESSING_X25519_H
#define PKCS11_TA_PROCESSING_X25519_H

#include <pkcs11_ta.h>
#include <stdbool.h>
#include <stddef.h>
#include <tee_internal_api.h>

#include "object.h"
#include "pkcs11_attributes.h"
#include "serializer.h"

/* Size of curve25519 keys and of the TEE X25519 key, in bytes and bits */
#define X25519_KEY_SIZE		32
#define X25519_KEY_BITS		256

/*
 * ec_params_is_curve25519() - Whether CKA_EC_PARAMS names curve25519
 * @ec_params: the DER encoded CKA_EC_PARAMS
 * @size: its size in bytes
 *
 * Montgomery keys name their curve by the printable string "curve25519"
 * of RFC 7748 or by the id-X25519 object identifier of RFC 8410.
 */
bool ec_params_is_curve25519(const void *ec_params, size_t size);

/*
 * check_x25519_key_attrs() - Check an imported Montgomery key
 * @head: the attributes of a CKK_EC_MONTGOMERY key
 *
 * The curve must be curve25519, CKA_EC_POINT of a public key and CKA_VALUE
 * of a private key 32 bytes. Add the public value of an imported private
 * key, which the TEE needs, as hidden attribute.
 */
enum pkcs11_rc check_x25519_key_attrs(struct obj_attrs **head);

/*
 * generate_x25519_keys() - CKM_EC_MONTGOMERY_KEY_PAIR_GEN
 * @proc_params: the mechanism, which takes no parameter
 * @pub_head: attributes of the public key, with CKA_EC_PARAMS
 * @priv_head: attributes of the private key
 */
enum pkcs11_rc generate_x25519_keys(struct pkcs11_attribute_head *proc_params,
				    struct obj_attrs **pub_head,
				    struct obj_attrs **priv_head);

/*
 * load_tee_x25519_key_attrs() - TEE attributes of a Montgomery private key
 * @tee_attrs: output allocated array of TEE attributes
 * @tee_count: output number of TEE attributes
 * @obj: the CKK_EC_MONTGOMERY private key
 */
enum pkcs11_rc load_tee_x25519_key_attrs(TEE_Attribute **tee_attrs,
					 size_t *tee_count,
					 struct pkcs11_object *obj);

/*
 * pkcs2tee_param_x25519() - The peer public value of CKM_ECDH1_DERIVE
 * @proc_params: the serialized CK_ECDH1_DERIVE_PARAMS
 * @pub_data: output pointer to the 32-byte public value in @proc_params
 */
enum pkcs11_rc pkcs2tee_param_x25519(struct pkcs11_attribute_head *proc_params,
				     void **pub_data);

#endif /*PKCS11_TA_PROCESSING_X25519_H*/
