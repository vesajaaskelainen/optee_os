/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Copyright (c) 2026, Vaisala Oyj
 */

#ifndef PKCS11_TA_PROCESSING_PBKDF2_H
#define PKCS11_TA_PROCESSING_PBKDF2_H

#include <pkcs11_ta.h>

#include "pkcs11_attributes.h"
#include "serializer.h"

/*
 * generate_pbkdf2_key_value() - CKM_PKCS5_PBKD2: set CKA_VALUE of @head
 * @proc_params: the serialized CK_PKCS5_PBKD2_PARAMS2
 * @head: attributes of the secret key, with its CKA_VALUE_LEN
 */
enum pkcs11_rc
generate_pbkdf2_key_value(struct pkcs11_attribute_head *proc_params,
			  struct obj_attrs **head);

#endif /*PKCS11_TA_PROCESSING_PBKDF2_H*/
