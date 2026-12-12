/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Copyright (c) 2017-2020, Linaro Limited
 */

#ifndef PKCS11_TA_PROCESSING_H
#define PKCS11_TA_PROCESSING_H

#include <pkcs11_attributes.h>
#include <pkcs11_ta.h>
#include <tee_internal_api.h>

/*
 * Run TEE Internal Core API call @call with panics masked: the core out of
 * memory, or a key the TEE refuses, is returned, not a panic of the TA,
 * which ends the sessions of all clients
 */
#define TEE_MASKED(call) \
	({ \
		TEE_Result __masked_res = TEE_SUCCESS; \
		\
		TEE_MaskPanics(true); \
		__masked_res = (call); \
		TEE_MaskPanics(false); \
		__masked_res; \
	})

struct pkcs11_client;
struct pkcs11_session;
struct pkcs11_object;
struct active_processing;

/**
 * RSA PSS processing context
 *
 * @hash_alg: Hash algorithm mechanism
 * @mgf_type: Mask generator function
 * @salt_len: Length of the salt in bytes
 */
struct rsa_pss_processing_ctx {
	enum pkcs11_mechanism_id hash_alg;
	enum pkcs11_mgf_id mgf_type;
	uint32_t salt_len;
};

/**
 * RSA OAEP processing context
 *
 * @hash_alg: Hash algorithm mechanism
 * @mgf_type: Mask generator function
 * @source_type: Type of source.
 * @source_data_len: Length of the source data.
 * @source_data: Source data.
 */
struct rsa_oaep_processing_ctx {
	enum pkcs11_mechanism_id hash_alg;
	enum pkcs11_mgf_id mgf_type;
	uint32_t source_type;
	uint32_t source_data_len;
	uint8_t source_data[];
};

/**
 * RSA AES key wrap processing context
 *
 * @hash_alg: Hash algorithm mechanism
 * @mgf_type: Mask generator function
 * @aes_key_bits: Length of AES key in bits
 * @source_type: Type of source.
 * @source_data_len: Length of the source data.
 * @source_data: Source data.
 */
struct rsa_aes_key_wrap_processing_ctx {
	enum pkcs11_mechanism_id hash_alg;
	enum pkcs11_mgf_id mgf_type;
	uint32_t aes_key_bits;
	uint32_t source_type;
	uint32_t source_data_len;
	uint8_t source_data[];
};

/**
 * EDDSA processing context
 *
 * @flag: Prehash flag
 * @ctx_len: Length of the context data
 * @ctx: Context data
 */
struct eddsa_processing_ctx {
	uint32_t flag;
	uint32_t ctx_len;
	uint8_t ctx[];
};

/**
 * ML-DSA processing context
 *
 * @hedge: Hedge variant, PKCS11_CKH_*
 * @prehash: TEE hash algorithm for HashML-DSA, 0 for pure ML-DSA
 * @sig_len: Signature length for the key's parameter set
 * @ctx_len: Length of the context string
 * @ctx: Context string
 */
/* FIPS 204: tr and mu are 64-byte SHAKE256 outputs */
#define MLDSA_TR_LEN		64
#define MLDSA_MU_LEN		64

/*
 * @tr, @mu_started: CKM_ML_DSA in parts. @tr is the hash of the public key
 * (FIPS 204), the message representative mu is absorbed in the SHAKE256
 * operation tee_op_handle2 once started.
 */
struct mldsa_processing_ctx {
	uint32_t hedge;
	uint32_t prehash;
	uint32_t sig_len;
	bool mu_started;
	uint8_t tr[MLDSA_TR_LEN];
	uint32_t ctx_len;
	uint8_t ctx[];
};

/*
 * Entry points from PKCS11 TA invocation commands
 */

enum pkcs11_rc entry_generate_secret(struct pkcs11_client *client,
				     uint32_t ptypes, TEE_Param *params);

enum pkcs11_rc entry_generate_key_pair(struct pkcs11_client *client,
				       uint32_t ptypes, TEE_Param *params);

enum pkcs11_rc entry_processing_init(struct pkcs11_client *client,
				     uint32_t ptypes, TEE_Param *params,
				     enum processing_func function);

enum pkcs11_rc entry_processing_step(struct pkcs11_client *client,
				     uint32_t ptypes, TEE_Param *params,
				     enum processing_func function,
				     enum processing_step step);

enum pkcs11_rc entry_kem_key(struct pkcs11_client *client,
			     uint32_t ptypes, TEE_Param *params,
			     enum processing_func function);

enum pkcs11_rc entry_verify_signature_init(struct pkcs11_client *client,
					   uint32_t ptypes, TEE_Param *params);

enum pkcs11_rc entry_verify_signature_step(struct pkcs11_client *client,
					   uint32_t ptypes, TEE_Param *params,
					   enum processing_step step);

enum pkcs11_rc entry_processing_key(struct pkcs11_client *client,
				    uint32_t ptypes, TEE_Param *params,
				    enum processing_func function);

enum pkcs11_rc entry_release_active_processing(struct pkcs11_client *client,
					       uint32_t ptypes,
					       TEE_Param *params);

enum pkcs11_rc entry_wrap_key(struct pkcs11_client *client,
			      uint32_t ptypes, TEE_Param *params);

/*
 * Util
 */
size_t get_object_key_bit_size(struct pkcs11_object *obj);

void release_active_processing(struct pkcs11_session *session);

enum pkcs11_rc alloc_get_tee_attribute_data(TEE_ObjectHandle tee_obj,
					    uint32_t attribute,
					    void **data, size_t *size);

enum pkcs11_rc tee2pkcs_add_attribute(struct obj_attrs **head,
				      uint32_t pkcs11_id,
				      TEE_ObjectHandle tee_obj,
				      uint32_t tee_id);

/* Asymmetric key operations util */
bool processing_is_tee_asymm(uint32_t proc_id);

enum pkcs11_rc init_asymm_operation(struct pkcs11_session *session,
				    enum processing_func function,
				    struct pkcs11_attribute_head *proc_params,
				    struct pkcs11_object *obj);

enum pkcs11_rc step_asymm_operation(struct pkcs11_session *session,
				    enum processing_func function,
				    enum processing_step step,
				    uint32_t ptypes, TEE_Param *params);

enum pkcs11_rc wrap_data_by_asymm_enc(struct pkcs11_session *session,
				      void *data, uint32_t data_sz,
				      void *out_buf, uint32_t *out_sz);

enum pkcs11_rc unwrap_key_by_asymm(struct pkcs11_session *session, void *data,
				   uint32_t data_sz, void **out_buf,
				   uint32_t *out_sz);

/*
 * Symmetric crypto algorithm specific functions
 */
bool processing_is_tee_symm(enum pkcs11_mechanism_id proc_id);

enum pkcs11_rc init_symm_operation(struct pkcs11_session *session,
				   enum processing_func function,
				   struct pkcs11_attribute_head *proc_params,
				   struct pkcs11_object *key);

enum pkcs11_rc step_symm_operation(struct pkcs11_session *session,
				   enum processing_func function,
				   enum processing_step step,
				   uint32_t ptypes, TEE_Param *params);

enum pkcs11_rc tee_init_ctr_operation(struct active_processing *processing,
				      void *proc_params, size_t params_size);

enum pkcs11_rc derive_key_by_symm_enc(struct pkcs11_session *session,
				      void **out_buf, uint32_t *out_sz);

enum pkcs11_rc wrap_data_by_symm_enc(struct pkcs11_session *session,
				     void *data, uint32_t data_sz,
				     void *out_buf, uint32_t *out_sz);

enum pkcs11_rc unwrap_key_by_symm(struct pkcs11_session *session, void *data,
				  uint32_t data_sz, void **out_buf,
				  uint32_t *out_sz);

enum pkcs11_rc tee_ae_decrypt_update(struct pkcs11_session *session,
				     void *in, size_t in_size);

enum pkcs11_rc tee_ae_decrypt_final(struct pkcs11_session *session,
				    void *out, size_t *out_size);

enum pkcs11_rc tee_ae_encrypt_final(struct pkcs11_session *session,
				    void *out, size_t *out_size);

size_t tee_ae_tag_size(struct pkcs11_session *session);

void tee_release_gcm_operation(struct pkcs11_session *session);

enum pkcs11_rc tee_init_gcm_operation(struct pkcs11_session *session,
				      void *proc_params, size_t params_size);

enum pkcs11_rc tee_init_ccm_operation(struct pkcs11_session *session,
				      enum processing_func function,
				      void *proc_params, size_t params_size);

enum pkcs11_rc tee_ae_check_input(struct pkcs11_session *session,
				  enum processing_func function, size_t size);

void tee_ae_count_input(struct pkcs11_session *session, size_t size);

enum pkcs11_rc
tee_init_chacha20_operation(struct active_processing *processing,
			    void *proc_params, size_t params_size);

enum pkcs11_rc
tee_init_chacha20_poly1305_operation(struct pkcs11_session *session,
				     void *proc_params, size_t params_size);

enum pkcs11_rc tee_ae_reinit_gcm_operation(struct pkcs11_session *session);

/* AES key wrap specific functions */
bool processing_is_aes_kw(enum pkcs11_mechanism_id proc_id);

enum pkcs11_rc tee_init_aes_kw_operation(struct active_processing *proc,
					 enum pkcs11_mechanism_id proc_id,
					 const void *params, size_t size);

enum pkcs11_rc step_aes_kw_operation(struct active_processing *proc,
				     enum processing_func function,
				     const void *in, size_t in_size,
				     void *out, size_t *out_size);

enum pkcs11_rc wrap_data_by_aes_kw(struct active_processing *proc,
				   const void *data, uint32_t data_sz,
				   void *out_buf, uint32_t *out_sz);

enum pkcs11_rc unwrap_key_by_aes_kw(struct active_processing *proc,
				    const void *data, uint32_t data_sz,
				    void **out_buf, uint32_t *out_sz);

enum pkcs11_rc aes_kw_unwrapped_key_size(struct obj_attrs *head,
					 const void *data, uint32_t *size);

/* Digest specific functions */
bool processing_is_tee_digest(enum pkcs11_mechanism_id mecha_id);

enum pkcs11_rc
init_digest_operation(struct pkcs11_session *session,
		      struct pkcs11_attribute_head *proc_params);

enum pkcs11_rc step_digest_operation(struct pkcs11_session *session,
				     enum processing_step step,
				     struct pkcs11_object *obj,
				     uint32_t ptypes, TEE_Param *params);

/*
 * HKDF specific functions
 */

bool processing_is_tee_hkdf(enum pkcs11_mechanism_id proc_id);

enum pkcs11_rc derive_key_by_hkdf(struct pkcs11_session *session,
				  struct pkcs11_attribute_head *proc_params,
				  struct pkcs11_object *parent,
				  struct obj_attrs **head);

/*
 * Elliptic curve crypto algorithm specific functions
 */
enum pkcs11_rc load_tee_ec_key_attrs(TEE_Attribute **tee_attrs,
				     size_t *tee_count,
				     struct pkcs11_object *obj);

enum pkcs11_rc load_tee_eddsa_key_attrs(TEE_Attribute **tee_attrs,
					size_t *tee_count,
					struct pkcs11_object *obj);

size_t ec_params2tee_keysize(void *attr, size_t size);

uint32_t ec_params2tee_curve(void *attr, size_t size);

enum pkcs11_rc pkcs2tee_algo_ecdsa(uint32_t *tee_id,
				   struct pkcs11_attribute_head *proc_params,
				   struct pkcs11_object *obj);

enum pkcs11_rc generate_ec_keys(struct pkcs11_attribute_head *proc_params,
				struct obj_attrs **pub_head,
				struct obj_attrs **priv_head);

/*
 * check_edwards_key_attrs() - Check the sizes of an Edwards key's values
 * @head: the CKK_EC_EDWARDS key
 *
 * CKA_VALUE and CKA_EC_POINT, when present, have the size of the curve:
 * 32 bytes for Ed25519, 57 for Ed448.
 */
enum pkcs11_rc check_edwards_key_attrs(struct obj_attrs *head);

/*
 * eddsa_tee_type() - TEE key type of an Edwards key
 * @obj: the CKK_EC_EDWARDS key
 * @tee_type: output TEE_TYPE_ED25519_* or TEE_TYPE_ED448_*
 */
enum pkcs11_rc eddsa_tee_type(struct pkcs11_object *obj, uint32_t *tee_type);

/*
 * pkcs2tee_algo_eddsa() - TEE algorithm of CKM_EDDSA with a key
 * @tee_id: output TEE_ALG_ED25519 or TEE_ALG_ED448
 * @proc_params: the serialized CK_EDDSA_PARAMS
 * @obj: the CKK_EC_EDWARDS key
 */
enum pkcs11_rc pkcs2tee_algo_eddsa(uint32_t *tee_id,
				   struct pkcs11_attribute_head *proc_params,
				   struct pkcs11_object *obj);

enum pkcs11_rc generate_eddsa_keys(struct pkcs11_attribute_head *proc_params,
				   struct obj_attrs **pub_head,
				   struct obj_attrs **priv_head);

/*
 * ML-DSA crypto algorithm specific functions
 */
size_t mldsa_get_tee_key_size(struct obj_attrs *attrs);

enum pkcs11_rc mldsa_check_imported_attrs(struct obj_attrs *attrs);

/* ML-KEM: the size of the shared secret, the CKA_VALUE of the new key */
#define PKCS11_MLKEM_SS_LEN	32

size_t mlkem_get_tee_key_size(struct obj_attrs *attrs);

size_t mlkem_ciphertext_size(struct obj_attrs *attrs);

enum pkcs11_rc mlkem_check_imported_attrs(struct obj_attrs *attrs);

enum pkcs11_rc load_tee_mlkem_key_attrs(TEE_Attribute **tee_attrs,
					size_t *tee_count,
					struct pkcs11_object *obj);

enum pkcs11_rc generate_mlkem_keys(struct pkcs11_attribute_head *proc_params,
				   struct obj_attrs **pub_head,
				   struct obj_attrs **priv_head);

enum pkcs11_rc
pkcs2tee_proc_params_mlkem(struct pkcs11_attribute_head *proc_params);

enum pkcs11_rc mlkem_kem(struct pkcs11_session *session, enum processing_func
			 function, const void *in, size_t in_size, void *out,
			 size_t *out_size, uint8_t ss[PKCS11_MLKEM_SS_LEN]);

enum pkcs11_rc load_tee_mldsa_key_attrs(TEE_Attribute **tee_attrs,
					size_t *tee_count,
					struct pkcs11_object *obj);

enum pkcs11_rc generate_mldsa_keys(struct pkcs11_attribute_head *proc_params,
				   struct obj_attrs **pub_head,
				   struct obj_attrs **priv_head);

enum pkcs11_rc
pkcs2tee_proc_params_mldsa(struct active_processing *proc,
			   struct pkcs11_attribute_head *proc_params,
			   struct pkcs11_object *obj);

enum pkcs11_rc mldsa_tee_attrs(struct active_processing *proc,
			       TEE_Attribute **tee_attrs, size_t *count);

size_t mldsa_prehash_size(uint32_t tee_hash_algo);

enum pkcs11_rc mldsa_mu_update(struct active_processing *proc,
			       const void *data, size_t size);

enum pkcs11_rc mldsa_mu_final(struct active_processing *proc,
			      uint8_t mu[MLDSA_MU_LEN]);

enum pkcs11_rc mldsa_mu_tee_attrs(struct active_processing *proc,
				  TEE_Attribute **tee_attrs, size_t *count);

/*
 * SLH-DSA crypto algorithm specific functions. The signature parameters
 * are the ML-DSA ones: pkcs2tee_proc_params_mldsa(), mldsa_tee_attrs().
 */
size_t slhdsa_get_tee_key_size(struct obj_attrs *attrs);

uint32_t slhdsa_get_sig_len(struct obj_attrs *attrs);

enum pkcs11_rc slhdsa_check_imported_attrs(struct obj_attrs *attrs);

enum pkcs11_rc load_tee_slhdsa_key_attrs(TEE_Attribute **tee_attrs,
					 size_t *tee_count,
					 struct pkcs11_object *obj);

enum pkcs11_rc generate_slhdsa_keys(struct pkcs11_attribute_head *proc_params,
				    struct obj_attrs **pub_head,
				    struct obj_attrs **priv_head);

size_t ecdsa_get_input_max_byte_size(TEE_OperationHandle op);

/*
 * RSA crypto algorithm specific functions
 */
enum pkcs11_rc load_tee_rsa_key_attrs(TEE_Attribute **tee_attrs,
				      size_t *tee_count,
				      struct pkcs11_object *obj);

enum pkcs11_rc
pkcs2tee_proc_params_rsa_pss(struct active_processing *proc,
			     struct pkcs11_attribute_head *proc_params);

enum pkcs11_rc pkcs2tee_validate_rsa_pss(struct active_processing *proc,
					 struct pkcs11_object *obj);

enum pkcs11_rc pkcs2tee_algo_rsa_pss(uint32_t *tee_id,
				     struct pkcs11_attribute_head *params);

enum pkcs11_rc
pkcs2tee_proc_params_rsa_oaep(struct active_processing *proc,
			      struct pkcs11_attribute_head *proc_params);

enum pkcs11_rc
pkcs2tee_proc_params_rsa_aes_wrap(struct active_processing *proc,
				  struct pkcs11_attribute_head *proc_params);

enum pkcs11_rc
pkcs2tee_proc_params_eddsa(struct active_processing *proc,
			   struct pkcs11_attribute_head *proc_params);

enum pkcs11_rc pkcs2tee_algo_rsa_oaep(uint32_t *tee_id, uint32_t *tee_hash_id,
				      struct pkcs11_attribute_head *params);

/*
 * Return the TEE hash algorithm of a PKCS#11 MGF1 identifier, or 0 when
 * the MGF is not supported
 */
uint32_t pkcs2tee_mgf1_hash(uint32_t mgf);

/*
 * Fill @attrs, room for 2, with the TEE attributes of an RSA OAEP
 * operation: the label if any, and the MGF1 hash when it is not
 * @tee_hash, the OAEP hash. Return the attribute count.
 */
size_t pkcs2tee_rsa_oaep_attrs(TEE_Attribute *attrs, uint32_t tee_hash,
			       uint32_t mgf_type, void *label,
			       uint32_t label_len);

enum pkcs11_rc
pkcs2tee_algo_rsa_aes_wrap(uint32_t *tee_id, uint32_t *tee_hash_id,
			   struct pkcs11_attribute_head *params);

enum pkcs11_rc generate_rsa_keys(struct pkcs11_attribute_head *proc_params,
				 struct obj_attrs **pub_head,
				 struct obj_attrs **priv_head);

size_t rsa_get_input_max_byte_size(TEE_OperationHandle op);

/* Size in bytes of the RSA modulus of the operation key */
size_t rsa_get_modulus_byte_size(struct active_processing *proc);

enum pkcs11_rc do_asymm_derivation(struct pkcs11_session *session,
				   struct pkcs11_attribute_head *proc_params,
				   struct obj_attrs **head);

enum pkcs11_rc pkcs2tee_param_ecdh(struct pkcs11_attribute_head *proc_params,
				   void **pub_data, size_t *pub_size);

enum pkcs11_rc pkcs2tee_algo_ecdh(uint32_t *tee_id,
				  struct pkcs11_attribute_head *proc_params,
				  struct pkcs11_object *obj);

enum pkcs11_rc pkcs2tee_rsa_nopad_context(struct active_processing *proc);

#endif /*PKCS11_TA_PROCESSING_H*/
