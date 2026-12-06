// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2014, STMicroelectronics International N.V.
 * Copyright (c) 2021, SumUp Services GmbH
 */
#include <assert.h>
#include <config.h>
#include <stdlib.h>
#include <string.h>
#include <string_ext.h>
#include <tee_api.h>
#include <tee_api_defines_extensions.h>
#include <tee_internal_api_extensions.h>
#include <utee_syscalls.h>
#include <utee_defines.h>
#include <util.h>
#include "tee_api_private.h"

/*
 * Used for a stack based temporary buffer when discarding the output from
 * cipher/authenc updates. Must be a multiple of the largest cipher block
 * size
 */
#define MAX_BLOCK_SIZE		TEE_AES_BLOCK_SIZE
#define DISCARD_BUF_SIZE	MAX_BLOCK_SIZE

struct __TEE_OperationHandle {
	TEE_OperationInfo info;
	TEE_ObjectHandle key1;
	TEE_ObjectHandle key2;
	uint32_t operationState;/* Operation state : INITIAL or ACTIVE */

	/*
	 * buffer to collect complete blocks or to keep a complete digest
	 * for TEE_DigestExtract().
	 */
	uint8_t *buffer;
	bool buffer_two_blocks;	/* True if two blocks need to be buffered */
	size_t block_size;	/* Block size of cipher */
	size_t buffer_offs;	/* Offset in buffer */
	uint32_t state;		/* Handle to state in TEE Core */
	/* AE: the lengths given to TEE_AEInit() and the data given since */
	size_t ae_aad_len;
	size_t ae_aad_done;
	size_t ae_payload_len;
	size_t ae_payload_done;
};

/*
 * The cipher modes with PKCS5 padding: libutee adds and removes the
 * padding, the core runs the mode without padding.
 */
static uint32_t cipher_unpadded_alg(uint32_t algorithm)
{
	switch (algorithm) {
	case TEE_ALG_AES_CBC_PKCS5:
		return TEE_ALG_AES_CBC_NOPAD;
	case TEE_ALG_DES_CBC_PKCS5:
		return TEE_ALG_DES_CBC_NOPAD;
	case TEE_ALG_DES3_CBC_PKCS5:
		return TEE_ALG_DES3_CBC_NOPAD;
	case TEE_ALG_SM4_ECB_PKCS5:
		return TEE_ALG_SM4_ECB_NOPAD;
	case TEE_ALG_SM4_CBC_PKCS5:
		return TEE_ALG_SM4_CBC_NOPAD;
	default:
		return algorithm;
	}
}

static bool cipher_is_padded(uint32_t algorithm)
{
	return cipher_unpadded_alg(algorithm) != algorithm;
}

/* Cryptographic Operations API - Generic Operation Functions */

TEE_Result TEE_AllocateOperation(TEE_OperationHandle *operation,
				 uint32_t algorithm, uint32_t mode,
				 uint32_t maxKeySize)
{
	TEE_Result res;
	TEE_OperationHandle op = TEE_HANDLE_NULL;
	uint32_t handle_state = 0;
	size_t block_size = 1;
	uint32_t req_key_usage;
	bool with_private_key = false;
	bool buffer_two_blocks = false;

	if (!operation)
		TEE_Panic(0);

	if (algorithm == TEE_ALG_AES_XTS || algorithm == TEE_ALG_SM2_KEP ||
	    algorithm == TEE_ALG_SM4_XTS)
		handle_state = TEE_HANDLE_FLAG_EXPECT_TWO_KEYS;

	/* Check algorithm max key size */
	switch (algorithm) {
	case TEE_ALG_DSA_SHA1:
		if (maxKeySize < 512)
			return TEE_ERROR_NOT_SUPPORTED;
		if (maxKeySize > 1024)
			return TEE_ERROR_NOT_SUPPORTED;
		if (maxKeySize % 64 != 0)
			return TEE_ERROR_NOT_SUPPORTED;
		break;

	case TEE_ALG_DSA_SHA224:
		if (maxKeySize != 2048)
			return TEE_ERROR_NOT_SUPPORTED;
		break;

	case TEE_ALG_DSA_SHA256:
		if (maxKeySize != 2048 && maxKeySize != 3072)
			return TEE_ERROR_NOT_SUPPORTED;
		break;

	case __OPTEE_ALG_ECDSA_P192:
	case __OPTEE_ALG_ECDH_P192:
		if (maxKeySize != 192)
			return TEE_ERROR_NOT_SUPPORTED;
		break;

	case __OPTEE_ALG_ECDSA_P224:
	case __OPTEE_ALG_ECDH_P224:
		if (maxKeySize != 224)
			return TEE_ERROR_NOT_SUPPORTED;
		break;

	case __OPTEE_ALG_ECDSA_P256:
	case __OPTEE_ALG_ECDH_P256:
	case TEE_ALG_SM2_PKE:
	case TEE_ALG_SM2_DSA_SM3:
		if (maxKeySize != 256)
			return TEE_ERROR_NOT_SUPPORTED;
		break;

	case TEE_ALG_SM2_KEP:
		/* Two 256-bit keys */
		if (maxKeySize != 512)
			return TEE_ERROR_NOT_SUPPORTED;
		break;

	case __OPTEE_ALG_ECDSA_P384:
	case __OPTEE_ALG_ECDH_P384:
		if (maxKeySize != 384)
			return TEE_ERROR_NOT_SUPPORTED;
		break;

	case __OPTEE_ALG_ECDSA_P521:
	case __OPTEE_ALG_ECDH_P521:
		if (maxKeySize != 521)
			return TEE_ERROR_NOT_SUPPORTED;
		break;

	/* Not tied to a curve: the key gives it (GP v1.4 table B-2) */
	case TEE_ALG_ECDSA_SHA1:
	case TEE_ALG_ECDSA_SHA224:
	case TEE_ALG_ECDSA_SHA256:
	case TEE_ALG_ECDSA_SHA384:
	case TEE_ALG_ECDSA_SHA512:
	case TEE_ALG_ECDH_DERIVE_SHARED_SECRET:
		if (maxKeySize > 521)
			return TEE_ERROR_NOT_SUPPORTED;
		break;

	case TEE_ALG_ED25519:
	case TEE_ALG_X25519:
		if (maxKeySize != 256)
			return TEE_ERROR_NOT_SUPPORTED;
		break;

	case TEE_ALG_ED448:
	case TEE_ALG_X448:
		if (maxKeySize != 448)
			return TEE_ERROR_NOT_SUPPORTED;
		break;

	case TEE_ALG_MLDSA:
		if (maxKeySize != 44 && maxKeySize != 65 && maxKeySize != 87)
			return TEE_ERROR_NOT_SUPPORTED;
		break;

	case TEE_ALG_SLHDSA:
		if (maxKeySize != 128 && maxKeySize != 192 &&
		    maxKeySize != 256)
			return TEE_ERROR_NOT_SUPPORTED;
		break;

	case TEE_ALG_MLKEM:
		if (maxKeySize != 512 && maxKeySize != 768 &&
		    maxKeySize != 1024)
			return TEE_ERROR_NOT_SUPPORTED;
		break;
	default:
		break;
	}

	/* Check algorithm mode */
	switch (algorithm) {
	case TEE_ALG_AES_CTS:
	case TEE_ALG_AES_XTS:
	case TEE_ALG_SM4_XTS:
		buffer_two_blocks = true;
		fallthrough;
	case TEE_ALG_AES_CBC_PKCS5:
	case TEE_ALG_DES_CBC_PKCS5:
	case TEE_ALG_DES3_CBC_PKCS5:
	case TEE_ALG_SM4_ECB_PKCS5:
	case TEE_ALG_SM4_CBC_PKCS5:
		/* Decryption holds back the last block, it has the padding */
		if (mode == TEE_MODE_DECRYPT)
			buffer_two_blocks = true;
		fallthrough;
	case TEE_ALG_AES_ECB_NOPAD:
	case TEE_ALG_AES_CBC_NOPAD:
	case TEE_ALG_AES_CCM:
	case TEE_ALG_DES_ECB_NOPAD:
	case TEE_ALG_DES_CBC_NOPAD:
	case TEE_ALG_DES3_ECB_NOPAD:
	case TEE_ALG_DES3_CBC_NOPAD:
	case TEE_ALG_SM4_ECB_NOPAD:
	case TEE_ALG_SM4_CBC_NOPAD:
	case TEE_ALG_SM4_CTR:
		if (TEE_ALG_GET_MAIN_ALG(algorithm) == TEE_MAIN_ALGO_AES)
			block_size = TEE_AES_BLOCK_SIZE;
		else if (TEE_ALG_GET_MAIN_ALG(algorithm) == TEE_MAIN_ALGO_SM4)
			block_size = TEE_SM4_BLOCK_SIZE;
		else
			block_size = TEE_DES_BLOCK_SIZE;
		fallthrough;
	case TEE_ALG_AES_CTR:
	case TEE_ALG_AES_GCM:
	case TEE_ALG_CHACHA20:
	case TEE_ALG_CHACHA20_POLY1305:
		if (mode == TEE_MODE_ENCRYPT)
			req_key_usage = TEE_USAGE_ENCRYPT;
		else if (mode == TEE_MODE_DECRYPT)
			req_key_usage = TEE_USAGE_DECRYPT;
		else
			return TEE_ERROR_NOT_SUPPORTED;
		break;

#if defined(CFG_CRYPTO_RSASSA_NA1)
	case TEE_ALG_RSASSA_PKCS1_V1_5:
#endif
	case TEE_ALG_RSASSA_PKCS1_V1_5_MD5:
	case TEE_ALG_RSASSA_PKCS1_V1_5_SHA1:
	case TEE_ALG_RSASSA_PKCS1_V1_5_SHA224:
	case TEE_ALG_RSASSA_PKCS1_V1_5_SHA256:
	case TEE_ALG_RSASSA_PKCS1_V1_5_SHA384:
	case TEE_ALG_RSASSA_PKCS1_V1_5_SHA512:
	case TEE_ALG_RSASSA_PKCS1_PSS_MGF1_MD5:
	case TEE_ALG_RSASSA_PKCS1_PSS_MGF1_SHA1:
	case TEE_ALG_RSASSA_PKCS1_PSS_MGF1_SHA224:
	case TEE_ALG_RSASSA_PKCS1_PSS_MGF1_SHA256:
	case TEE_ALG_RSASSA_PKCS1_PSS_MGF1_SHA384:
	case TEE_ALG_RSASSA_PKCS1_PSS_MGF1_SHA512:
	case TEE_ALG_DSA_SHA1:
	case TEE_ALG_DSA_SHA224:
	case TEE_ALG_DSA_SHA256:
	case TEE_ALG_ECDSA_SHA1:
	case TEE_ALG_ECDSA_SHA224:
	case TEE_ALG_ECDSA_SHA256:
	case TEE_ALG_ECDSA_SHA384:
	case TEE_ALG_ECDSA_SHA512:
	case __OPTEE_ALG_ECDSA_P192:
	case __OPTEE_ALG_ECDSA_P224:
	case __OPTEE_ALG_ECDSA_P256:
	case __OPTEE_ALG_ECDSA_P384:
	case __OPTEE_ALG_ECDSA_P521:
	case TEE_ALG_SM2_DSA_SM3:
	case TEE_ALG_ED25519:
	case TEE_ALG_ED448:
	case TEE_ALG_MLDSA:
	case TEE_ALG_SLHDSA:
		if (mode == TEE_MODE_SIGN) {
			with_private_key = true;
			req_key_usage = TEE_USAGE_SIGN;
		} else if (mode == TEE_MODE_VERIFY) {
			req_key_usage = TEE_USAGE_VERIFY;
		} else {
			return TEE_ERROR_NOT_SUPPORTED;
		}
		break;

	case TEE_ALG_RSAES_PKCS1_V1_5:
	case TEE_ALG_RSAES_PKCS1_OAEP_MGF1_MD5:
	case TEE_ALG_RSAES_PKCS1_OAEP_MGF1_SHA1:
	case TEE_ALG_RSAES_PKCS1_OAEP_MGF1_SHA224:
	case TEE_ALG_RSAES_PKCS1_OAEP_MGF1_SHA256:
	case TEE_ALG_RSAES_PKCS1_OAEP_MGF1_SHA384:
	case TEE_ALG_RSAES_PKCS1_OAEP_MGF1_SHA512:
	case TEE_ALG_SM2_PKE:
		if (mode == TEE_MODE_ENCRYPT) {
			req_key_usage = TEE_USAGE_ENCRYPT;
		} else if (mode == TEE_MODE_DECRYPT) {
			with_private_key = true;
			req_key_usage = TEE_USAGE_DECRYPT;
		} else {
			return TEE_ERROR_NOT_SUPPORTED;
		}
		break;

	case TEE_ALG_RSA_NOPAD:
		if (mode == TEE_MODE_ENCRYPT) {
			req_key_usage = TEE_USAGE_ENCRYPT | TEE_USAGE_VERIFY;
		} else if (mode == TEE_MODE_DECRYPT) {
			with_private_key = true;
			req_key_usage = TEE_USAGE_DECRYPT | TEE_USAGE_SIGN;
		} else {
			return TEE_ERROR_NOT_SUPPORTED;
		}
		break;

	case TEE_ALG_DH_DERIVE_SHARED_SECRET:
	case TEE_ALG_ECDH_DERIVE_SHARED_SECRET:
	case __OPTEE_ALG_ECDH_P192:
	case __OPTEE_ALG_ECDH_P224:
	case __OPTEE_ALG_ECDH_P256:
	case __OPTEE_ALG_ECDH_P384:
	case __OPTEE_ALG_ECDH_P521:
	case TEE_ALG_HKDF:
	case TEE_ALG_HKDF_MD5_DERIVE_KEY:
	case TEE_ALG_HKDF_SHA1_DERIVE_KEY:
	case TEE_ALG_HKDF_SHA224_DERIVE_KEY:
	case TEE_ALG_HKDF_SHA256_DERIVE_KEY:
	case TEE_ALG_HKDF_SHA384_DERIVE_KEY:
	case TEE_ALG_HKDF_SHA512_DERIVE_KEY:
	case TEE_ALG_CONCAT_KDF_SHA1_DERIVE_KEY:
	case TEE_ALG_CONCAT_KDF_SHA224_DERIVE_KEY:
	case TEE_ALG_CONCAT_KDF_SHA256_DERIVE_KEY:
	case TEE_ALG_CONCAT_KDF_SHA384_DERIVE_KEY:
	case TEE_ALG_CONCAT_KDF_SHA512_DERIVE_KEY:
	case TEE_ALG_PBKDF2_HMAC_SHA1_DERIVE_KEY:
	case TEE_ALG_PBKDF2_HMAC_SHA224_DERIVE_KEY:
	case TEE_ALG_PBKDF2_HMAC_SHA256_DERIVE_KEY:
	case TEE_ALG_PBKDF2_HMAC_SHA384_DERIVE_KEY:
	case TEE_ALG_PBKDF2_HMAC_SHA512_DERIVE_KEY:
	case TEE_ALG_PBKDF2_HMAC_SM3_DERIVE_KEY:
	case TEE_ALG_SM2_KEP:
	case TEE_ALG_X25519:
	case TEE_ALG_X448:
		if (mode != TEE_MODE_DERIVE)
			return TEE_ERROR_NOT_SUPPORTED;
		with_private_key = true;
		req_key_usage = TEE_USAGE_DERIVE;
		break;

	case TEE_ALG_MLKEM:
		if (mode == TEE_MODE_ENCAPSULATE) {
			req_key_usage = TEE_USAGE_ENCAPSULATE;
		} else if (mode == TEE_MODE_DECAPSULATE) {
			with_private_key = true;
			req_key_usage = TEE_USAGE_DECAPSULATE;
		} else {
			return TEE_ERROR_NOT_SUPPORTED;
		}
		break;

	case TEE_ALG_MD5:
	case TEE_ALG_SHA1:
	case TEE_ALG_SHA224:
	case TEE_ALG_SHA256:
	case TEE_ALG_SHA384:
	case TEE_ALG_SHA512:
	case TEE_ALG_SHA3_224:
	case TEE_ALG_SHA3_256:
	case TEE_ALG_SHA3_384:
	case TEE_ALG_SHA3_512:
	case TEE_ALG_SHAKE128:
	case TEE_ALG_SHAKE256:
	case TEE_ALG_SM3:
		if (mode != TEE_MODE_DIGEST)
			return TEE_ERROR_NOT_SUPPORTED;
		/* v1.1: flags always set for digest operations */
		handle_state |= TEE_HANDLE_FLAG_KEY_SET;
		req_key_usage = 0;
		break;

	case TEE_ALG_DES_CBC_MAC_NOPAD:
	case TEE_ALG_AES_CBC_MAC_NOPAD:
	case TEE_ALG_AES_CBC_MAC_PKCS5:
	case TEE_ALG_AES_CMAC:
	case TEE_ALG_DES_CBC_MAC_PKCS5:
	case TEE_ALG_DES3_CBC_MAC_NOPAD:
	case TEE_ALG_DES3_CBC_MAC_PKCS5:
	case TEE_ALG_DES3_CMAC:
	case TEE_ALG_HMAC_MD5:
	case TEE_ALG_HMAC_SHA1:
	case TEE_ALG_HMAC_SHA224:
	case TEE_ALG_HMAC_SHA256:
	case TEE_ALG_HMAC_SHA384:
	case TEE_ALG_HMAC_SHA512:
	case TEE_ALG_HMAC_SHA3_224:
	case TEE_ALG_HMAC_SHA3_256:
	case TEE_ALG_HMAC_SHA3_384:
	case TEE_ALG_HMAC_SHA3_512:
	case TEE_ALG_HMAC_SM3:
	case TEE_ALG_POLY1305:
		if (mode != TEE_MODE_MAC)
			return TEE_ERROR_NOT_SUPPORTED;
		req_key_usage = TEE_USAGE_MAC;
		break;

	default:
		return TEE_ERROR_NOT_SUPPORTED;
	}

	op = TEE_Malloc(sizeof(*op), TEE_MALLOC_FILL_ZERO);
	if (!op)
		return TEE_ERROR_OUT_OF_MEMORY;

	op->info.algorithm = algorithm;
	op->info.operationClass = TEE_ALG_GET_CLASS(algorithm);
#ifdef CFG_CRYPTO_RSASSA_NA1
	if (algorithm == TEE_ALG_RSASSA_PKCS1_V1_5)
		op->info.operationClass = TEE_OPERATION_ASYMMETRIC_SIGNATURE;
#endif
	/* One algorithm, the class follows the mode */
	if (algorithm == TEE_ALG_MLKEM && mode == TEE_MODE_DECAPSULATE)
		op->info.operationClass = TEE_OPERATION_DECAPSULATE;
	op->info.mode = mode;
	op->info.digestLength = TEE_ALG_GET_DIGEST_SIZE(algorithm);
	op->info.maxKeySize = maxKeySize;
	op->info.requiredKeyUsage = req_key_usage;
	op->info.handleState = handle_state;

	/*
	 * Needed to buffer the digest if TEE_DigestExtract() doesn't
	 * retrieve the entire digest in one go.
	 */
	if (op->info.operationClass == TEE_OPERATION_DIGEST)
		block_size = op->info.digestLength;

	if (block_size > 1) {
		size_t buffer_size = block_size;

		if (buffer_two_blocks)
			buffer_size *= 2;

		op->buffer = TEE_Malloc(buffer_size,
					TEE_USER_MEM_HINT_NO_FILL_ZERO);
		if (op->buffer == NULL) {
			res = TEE_ERROR_OUT_OF_MEMORY;
			goto out;
		}
	}
	op->block_size = block_size;
	op->buffer_two_blocks = buffer_two_blocks;

	if (TEE_ALG_GET_CLASS(algorithm) != TEE_OPERATION_DIGEST) {
		uint32_t mks = maxKeySize;
		TEE_ObjectType key_type = TEE_ALG_GET_KEY_TYPE(algorithm,
						       with_private_key);

		/*
		 * If two keys are expected the max key size is the sum of
		 * the size of both keys.
		 */
		if (op->info.handleState & TEE_HANDLE_FLAG_EXPECT_TWO_KEYS)
			mks /= 2;

		res = TEE_AllocateTransientObject(key_type, mks, &op->key1);
		if (res != TEE_SUCCESS)
			goto out;

		if (op->info.handleState & TEE_HANDLE_FLAG_EXPECT_TWO_KEYS) {
			res = TEE_AllocateTransientObject(key_type, mks,
							  &op->key2);
			if (res != TEE_SUCCESS)
				goto out;
		}
	}

	res = _utee_cryp_state_alloc(cipher_unpadded_alg(algorithm), mode,
				     (unsigned long)op->key1,
				     (unsigned long)op->key2, &op->state);
	if (res != TEE_SUCCESS)
		goto out;

	/*
	 * Initialize digest operations
	 * Other multi-stage operations initialized w/ TEE_xxxInit functions
	 * Non-applicable on asymmetric operations
	 */
	if (TEE_ALG_GET_CLASS(algorithm) == TEE_OPERATION_DIGEST) {
		res = _utee_hash_init(op->state, NULL, 0);
		if (res != TEE_SUCCESS)
			goto out;
		/* v1.1: flags always set for digest operations */
		op->info.handleState |= TEE_HANDLE_FLAG_INITIALIZED;
	}

	op->operationState = TEE_OPERATION_STATE_INITIAL;

	*operation = op;

out:
	if (res != TEE_SUCCESS) {
		if (res != TEE_ERROR_OUT_OF_MEMORY &&
		    res != TEE_ERROR_NOT_SUPPORTED)
			TEE_Panic(res);
		if (op) {
			if (op->state) {
				TEE_FreeOperation(op);
			} else {
				TEE_Free(op->buffer);
				TEE_FreeTransientObject(op->key1);
				TEE_FreeTransientObject(op->key2);
				TEE_Free(op);
			}
		}
	}

	return res;
}

void TEE_FreeOperation(TEE_OperationHandle operation)
{
	TEE_Result res;

	if (operation == TEE_HANDLE_NULL)
		return;

	/*
	 * Note that keys should not be freed here, since they are
	 * claimed by the operation they will be freed by
	 * utee_cryp_state_free().
	 */
	res = _utee_cryp_state_free(operation->state);
	if (res != TEE_SUCCESS)
		TEE_Panic(res);

	TEE_Free(operation->buffer);
	TEE_Free(operation);
}

void __GP11_TEE_FreeOperation(TEE_OperationHandle operation)
{
	if (operation == TEE_HANDLE_NULL)
		TEE_Panic(0);
	TEE_FreeOperation(operation);
}

void TEE_GetOperationInfo(TEE_OperationHandle operation,
			  TEE_OperationInfo *operationInfo)
{
	if (operation == TEE_HANDLE_NULL)
		TEE_Panic(0);

	__utee_check_out_annotation(operationInfo, sizeof(*operationInfo));

	*operationInfo = operation->info;
	if (operationInfo->handleState & TEE_HANDLE_FLAG_EXPECT_TWO_KEYS) {
		operationInfo->keySize = 0;
		operationInfo->requiredKeyUsage = 0;
	}
}

TEE_Result TEE_GetOperationInfoMultiple(TEE_OperationHandle op,
					TEE_OperationInfoMultiple *op_info,
					size_t *size)
{
	TEE_Result res = TEE_SUCCESS;
	TEE_ObjectInfo kinfo = { };
	size_t max_key_count = 0;
	bool two_keys = false;

	if (op == TEE_HANDLE_NULL) {
		res = TEE_ERROR_BAD_PARAMETERS;
		goto out;
	}

	__utee_check_outbuf_annotation(op_info, size);

	if (*size < sizeof(*op_info)) {
		res = TEE_ERROR_BAD_PARAMETERS;
		goto out;
	}
	max_key_count = (*size - sizeof(*op_info)) /
			sizeof(TEE_OperationInfoKey);

	TEE_MemFill(op_info, 0, *size);

	/* Two keys flag (TEE_ALG_AES_XTS only) */
	two_keys = op->info.handleState & TEE_HANDLE_FLAG_EXPECT_TWO_KEYS;

	if (op->info.mode == TEE_MODE_DIGEST) {
		op_info->numberOfKeys = 0;
	} else if (!two_keys) {
		if (max_key_count < 1) {
			res = TEE_ERROR_SHORT_BUFFER;
			goto out;
		}

		res = TEE_GetObjectInfo1(op->key1, &kinfo);
		/* Key1 is not a valid handle, "can't happen". */
		if (res)
			goto out;

		op_info->keyInformation[0].keySize = kinfo.objectSize;
		op_info->keyInformation[0].requiredKeyUsage =
			op->info.requiredKeyUsage;
		op_info->numberOfKeys = 1;
	} else {
		if (max_key_count < 2) {
			res = TEE_ERROR_SHORT_BUFFER;
			goto out;
		}

		res = TEE_GetObjectInfo1(op->key1, &kinfo);
		/* Key1 is not a valid handle, "can't happen". */
		if (res)
			goto out;

		op_info->keyInformation[0].keySize = kinfo.objectSize;
		op_info->keyInformation[0].requiredKeyUsage =
			op->info.requiredKeyUsage;

		res = TEE_GetObjectInfo1(op->key2, &kinfo);
		/* Key2 is not a valid handle, "can't happen". */
		if (res)
			goto out;

		op_info->keyInformation[1].keySize = kinfo.objectSize;
		op_info->keyInformation[1].requiredKeyUsage =
			op->info.requiredKeyUsage;

		op_info->numberOfKeys = 2;
	}

	op_info->algorithm = op->info.algorithm;
	op_info->operationClass = op->info.operationClass;
	op_info->mode = op->info.mode;
	op_info->digestLength = op->info.digestLength;
	op_info->maxKeySize = op->info.maxKeySize;
	op_info->handleState = op->info.handleState;
	op_info->operationState = op->operationState;

out:
	if (res != TEE_SUCCESS &&
	    res != TEE_ERROR_SHORT_BUFFER)
		TEE_Panic(res);

	return res;
}

TEE_Result
__GP11_TEE_GetOperationInfoMultiple(TEE_OperationHandle operation,
				    TEE_OperationInfoMultiple *info,
				    uint32_t *operationSize)
{
	TEE_Result res = TEE_SUCCESS;
	size_t s = 0;

	__utee_check_gp11_outbuf_annotation(info, operationSize);
	s = *operationSize;
	res = TEE_GetOperationInfoMultiple(operation, info, &s);
	*operationSize = s;
	return res;
}

/*
 * Result of a system call of a cryptographic operation once libutee has
 * checked the arguments: TEE_ERROR_GENERIC, how the cryptographic back
 * ends report a failure, is TEE_PANIC_CRYPTO_FAILURE for the _PS
 * functions; any other error is a Panic.
 */
static TEE_Result ps_crypto_result(TEE_Result res)
{
	if (res == TEE_ERROR_GENERIC)
		return TEE_PANIC_CRYPTO_FAILURE;
	if (res)
		TEE_Panic(res);

	return TEE_SUCCESS;
}

/*
 * The end of a digest, cipher, MAC or AE function that returns a
 * TEE_Result, for an error that is not one of its return codes. GP v1.4
 * lists conditions with a TEE_PANIC_* code to return when Panics are
 * masked: libutee has put the code of the condition in res, and
 * TEE_ERROR_GENERIC, how the cryptographic back ends report a failure,
 * is TEE_PANIC_CRYPTO_FAILURE. Any other error, and any error when Panics
 * are not masked, is a Panic.
 */
static TEE_Result crypto_panic(TEE_Result res)
{
	if (__utee_panics_masked) {
		if (res == TEE_ERROR_GENERIC)
			return TEE_PANIC_CRYPTO_FAILURE;
		if (res >= TEE_PANIC_ALREADY_OPEN &&
		    res <= TEE_PANIC_NULL_SOURCE)
			return res;
	}

	TEE_Panic(res);
	/* Not reached */
	return res;
}

/*
 * The input tee_buffer_update() copies into the operation buffer before it
 * writes any output: up to the end of the block it is filling.
 */
static size_t retained_room(TEE_OperationHandle op)
{
	size_t buffer_size = op->block_size;

	if (op->buffer_two_blocks)
		buffer_size *= 2;
	if (op->buffer_offs < op->block_size)
		return op->block_size - op->buffer_offs;
	/*
	 * Two blocks buffered and one held: the block written first, the
	 * one held, covers the block of input read to fill the buffer, so
	 * the input may be up to two blocks.
	 */
	if (op->buffer_two_blocks && op->buffer_offs == op->block_size)
		return buffer_size;
	return buffer_size - op->buffer_offs;
}

/*
 * Checks the buffers of a step of a cipher or AE operation that reads
 * src_len bytes from src and writes out_len bytes to dst, of dst_size
 * bytes. GP v1.4: the input and output buffers are completely disjoint
 * or start at the same position, but with retained data to write the
 * operation returns TEE_ERROR_DATA_TO_WRITE when it cannot be performed
 * in place "without corrupting the input": the output, which starts with
 * the retained data, would overwrite input not read yet. Input that fits
 * in the operation buffer is all read before the first output, so that
 * case works in place as before v1.4.
 *
 * Buffers that partly overlap are TEE_PANIC_NOT_DISJOINT when Panics are
 * masked; not masked, libutee goes on as it always has.
 */
static TEE_Result check_buffers(TEE_OperationHandle op, const void *src,
				size_t src_len, const void *dst,
				size_t dst_size, size_t out_len)
{
	vaddr_t s = (vaddr_t)src;
	vaddr_t d = (vaddr_t)dst;

	if (src && src == dst && op->buffer_offs && out_len &&
	    src_len > retained_room(op))
		return TEE_ERROR_DATA_TO_WRITE;

	if (__utee_panics_masked && src_len && dst_size && s != d &&
	    (s < d ? d - s < src_len : s - d < dst_size))
		return TEE_PANIC_NOT_DISJOINT;

	return TEE_SUCCESS;
}

/*
 * AES-CCM takes the AAD and payload lengths in TEE_AEInit(). With Panics
 * masked, a final step that would end with less of either is
 * TEE_PANIC_BAD_AAD_LENGTH, with more payload TEE_PANIC_BAD_INPUT_LENGTH
 * (GP v1.4), before the operation changes; not masked, the core refuses
 * it as it always has.
 */
static TEE_Result ae_final_check_lengths(TEE_OperationHandle op,
					 size_t src_len)
{
	size_t total = 0;

	if (!__utee_panics_masked || op->info.algorithm != TEE_ALG_AES_CCM)
		return TEE_SUCCESS;

	if (ADD_OVERFLOW(op->ae_payload_done, src_len, &total) ||
	    total > op->ae_payload_len)
		return TEE_PANIC_BAD_INPUT_LENGTH;
	if (total < op->ae_payload_len || op->ae_aad_done < op->ae_aad_len)
		return TEE_PANIC_BAD_AAD_LENGTH;

	return TEE_SUCCESS;
}

/* Adds len to the count of AAD or payload, saturated */
static void ae_count(size_t *done, size_t len)
{
	if (ADD_OVERFLOW(*done, len, done))
		*done = SIZE_MAX;
}

static TEE_Result reset_operation_state_res(TEE_OperationHandle op)
{
	op->operationState = TEE_OPERATION_STATE_INITIAL;

	if (op->info.operationClass == TEE_OPERATION_DIGEST) {
		TEE_Result res = _utee_hash_init(op->state, NULL, 0);

		if (res != TEE_SUCCESS)
			return ps_crypto_result(res);
		op->info.handleState |= TEE_HANDLE_FLAG_INITIALIZED;
	} else {
		op->info.handleState &= ~TEE_HANDLE_FLAG_INITIALIZED;
	}

	return TEE_SUCCESS;
}

static void reset_operation_state(TEE_OperationHandle op)
{
	TEE_Result res = reset_operation_state_res(op);

	if (res)
		TEE_Panic(res);
}

void TEE_ResetOperation(TEE_OperationHandle operation)
{
	if (operation == TEE_HANDLE_NULL)
		TEE_Panic(0);

	if (!(operation->info.handleState & TEE_HANDLE_FLAG_KEY_SET))
		TEE_Panic(0);

	reset_operation_state(operation);
}

TEE_Result TEE_ResetOperation_PS(TEE_OperationHandle operation)
{
	/*
	 * The only error of TEE_ResetOperation_PS() is a hardware failure,
	 * which OP-TEE does not tell apart from other failures
	 */
	TEE_ResetOperation(operation);

	return TEE_SUCCESS;
}

static TEE_Result set_operation_key(TEE_OperationHandle operation,
				    TEE_ObjectHandle key)
{
	TEE_Result res;
	uint32_t key_size = 0;
	TEE_ObjectInfo key_info;

	assert(operation);

	if (key == TEE_HANDLE_NULL) {
		/* Operation key cleared */
		TEE_ResetTransientObject(operation->key1);
		operation->info.handleState &= ~TEE_HANDLE_FLAG_KEY_SET;
		if (operation->operationState != TEE_OPERATION_STATE_INITIAL)
			reset_operation_state(operation);
		return TEE_SUCCESS;
	}

	/* No key for digest operation */
	if (operation->info.operationClass == TEE_OPERATION_DIGEST) {
		res = TEE_ERROR_BAD_PARAMETERS;
		goto out;
	}

	/* Two keys flag not expected (TEE_ALG_AES_XTS excluded) */
	if ((operation->info.handleState & TEE_HANDLE_FLAG_EXPECT_TWO_KEYS) !=
	    0) {
		res = TEE_ERROR_BAD_PARAMETERS;
		goto out;
	}

	res = TEE_GetObjectInfo1(key, &key_info);
	/* Key is not a valid handle */
	if (res != TEE_SUCCESS)
		goto out;

	/* Supplied key has to meet required usage */
	if ((key_info.objectUsage & operation->info.requiredKeyUsage) !=
	    operation->info.requiredKeyUsage) {
		res = TEE_ERROR_BAD_PARAMETERS;
		goto out;
	}

	if (operation->info.maxKeySize < key_info.objectSize) {
		res = TEE_ERROR_BAD_PARAMETERS;
		goto out;
	}

	key_size = key_info.objectSize;

	TEE_ResetTransientObject(operation->key1);
	operation->info.handleState &= ~TEE_HANDLE_FLAG_KEY_SET;

	res = TEE_CopyObjectAttributes1(operation->key1, key);
	if (res != TEE_SUCCESS)
		goto out;

	operation->info.handleState |= TEE_HANDLE_FLAG_KEY_SET;

	operation->info.keySize = key_size;

	if (operation->operationState != TEE_OPERATION_STATE_INITIAL)
		reset_operation_state(operation);

out:
	if (res != TEE_SUCCESS  &&
	    res != TEE_ERROR_CORRUPT_OBJECT &&
	    res != TEE_ERROR_STORAGE_NOT_AVAILABLE)
		TEE_Panic(res);

	return res;
}

TEE_Result TEE_SetOperationKey(TEE_OperationHandle operation,
			       TEE_ObjectHandle key)
{
	if (operation == TEE_HANDLE_NULL ||
	    operation->info.handleState & TEE_HANDLE_FLAG_INITIALIZED)
		TEE_Panic(0);

	return set_operation_key(operation, key);
}

TEE_Result __GP11_TEE_SetOperationKey(TEE_OperationHandle operation,
				      TEE_ObjectHandle key)
{
	if (operation == TEE_HANDLE_NULL ||
	    operation->operationState != TEE_OPERATION_STATE_INITIAL)
		TEE_Panic(0);

	return set_operation_key(operation, key);
}

static TEE_Result set_operation_key2(TEE_OperationHandle operation,
				     TEE_ObjectHandle key1,
				     TEE_ObjectHandle key2)
{
	TEE_Result res;
	uint32_t key_size = 0;
	TEE_ObjectInfo key_info1;
	TEE_ObjectInfo key_info2;

	assert(operation);

	/*
	 * Key1/Key2 and/or are not initialized and
	 * Either both keys are NULL or both are not NULL
	 */
	if (!key1 && !key2) {
		/* Clear the keys */
		TEE_ResetTransientObject(operation->key1);
		TEE_ResetTransientObject(operation->key2);
		operation->info.handleState &= ~TEE_HANDLE_FLAG_KEY_SET;
		if (operation->operationState != TEE_OPERATION_STATE_INITIAL)
			reset_operation_state(operation);
		return TEE_SUCCESS;
	} else if (!key1 || !key2) {
		/* Both keys are obviously not valid. */
		res = TEE_ERROR_BAD_PARAMETERS;
		goto out;
	}

	/* No key for digest operation */
	if (operation->info.operationClass == TEE_OPERATION_DIGEST) {
		res = TEE_ERROR_BAD_PARAMETERS;
		goto out;
	}

	/* Two keys flag expected (TEE_ALG_AES_XTS and TEE_ALG_SM2_KEP only) */
	if ((operation->info.handleState & TEE_HANDLE_FLAG_EXPECT_TWO_KEYS) ==
	    0) {
		res = TEE_ERROR_BAD_PARAMETERS;
		goto out;
	}

	res = TEE_GetObjectInfo1(key1, &key_info1);
	/* Key1 is not a valid handle */
	if (res != TEE_SUCCESS)
		goto out;

	/* Supplied key has to meet required usage */
	if ((key_info1.objectUsage & operation->info.
	     requiredKeyUsage) != operation->info.requiredKeyUsage) {
		res = TEE_ERROR_BAD_PARAMETERS;
		goto out;
	}

	res = TEE_GetObjectInfo1(key2, &key_info2);
	/* Key2 is not a valid handle */
	if (res != TEE_SUCCESS) {
		if (res == TEE_ERROR_CORRUPT_OBJECT)
			res = TEE_ERROR_CORRUPT_OBJECT_2;
		goto out;
	}

	/* Supplied key has to meet required usage */
	if ((key_info2.objectUsage & operation->info.
	     requiredKeyUsage) != operation->info.requiredKeyUsage) {
		res = TEE_ERROR_BAD_PARAMETERS;
		goto out;
	}

	/*
	 * All the multi key algorithm currently supported requires the keys to
	 * be of equal size.
	 */
	if (key_info1.objectSize != key_info2.objectSize) {
		res = TEE_ERROR_BAD_PARAMETERS;
		goto out;

	}

	if (operation->info.maxKeySize < key_info1.objectSize) {
		res = TEE_ERROR_BAD_PARAMETERS;
		goto out;
	}

	/*
	 * Odd that only the size of one key should be reported while
	 * size of two key are used when allocating the operation.
	 */
	key_size = key_info1.objectSize;

	TEE_ResetTransientObject(operation->key1);
	TEE_ResetTransientObject(operation->key2);
	operation->info.handleState &= ~TEE_HANDLE_FLAG_KEY_SET;

	res = TEE_CopyObjectAttributes1(operation->key1, key1);
	if (res != TEE_SUCCESS)
		goto out;
	res = TEE_CopyObjectAttributes1(operation->key2, key2);
	if (res != TEE_SUCCESS) {
		if (res == TEE_ERROR_CORRUPT_OBJECT)
			res = TEE_ERROR_CORRUPT_OBJECT_2;
		goto out;
	}

	operation->info.handleState |= TEE_HANDLE_FLAG_KEY_SET;

	operation->info.keySize = key_size;

	if (operation->operationState != TEE_OPERATION_STATE_INITIAL)
		reset_operation_state(operation);
out:
	if (res != TEE_SUCCESS  &&
	    res != TEE_ERROR_CORRUPT_OBJECT &&
	    res != TEE_ERROR_CORRUPT_OBJECT_2 &&
	    res != TEE_ERROR_STORAGE_NOT_AVAILABLE &&
	    res != TEE_ERROR_STORAGE_NOT_AVAILABLE_2)
		TEE_Panic(res);

	return res;
}

TEE_Result __GP11_TEE_SetOperationKey2(TEE_OperationHandle operation,
				       TEE_ObjectHandle key1,
				       TEE_ObjectHandle key2)
{
	if (operation == TEE_HANDLE_NULL ||
	    operation->operationState != TEE_OPERATION_STATE_INITIAL)
		TEE_Panic(0);

	return set_operation_key2(operation, key1, key2);
}

TEE_Result TEE_SetOperationKey2(TEE_OperationHandle operation,
				TEE_ObjectHandle key1, TEE_ObjectHandle key2)
{
	if (operation != TEE_HANDLE_NULL && key1 && key1 == key2)
		return TEE_ERROR_SECURITY;

	return __GP11_TEE_SetOperationKey2(operation, key1, key2);
}

static TEE_Result copy_operation(TEE_OperationHandle dst_op,
				 TEE_OperationHandle src_op)
{
	TEE_Result res;

	if (dst_op == TEE_HANDLE_NULL || src_op == TEE_HANDLE_NULL)
		TEE_Panic(0);
	/* dst_op remains unchanged on these errors */
	if (dst_op->info.algorithm != src_op->info.algorithm)
		return TEE_PANIC_INVALID_ALG;
	if (dst_op->info.mode != src_op->info.mode)
		return TEE_PANIC_INVALID_MODE;
	if ((src_op->info.handleState & TEE_HANDLE_FLAG_KEY_SET) &&
	    src_op->info.keySize > dst_op->info.maxKeySize)
		return TEE_PANIC_INVALID_SIZE;
	if (src_op->info.operationClass != TEE_OPERATION_DIGEST) {
		TEE_ObjectHandle key1 = TEE_HANDLE_NULL;
		TEE_ObjectHandle key2 = TEE_HANDLE_NULL;

		if (src_op->info.handleState & TEE_HANDLE_FLAG_KEY_SET) {
			key1 = src_op->key1;
			key2 = src_op->key2;
		}

		if ((src_op->info.handleState &
		     TEE_HANDLE_FLAG_EXPECT_TWO_KEYS) == 0) {
			/*
			 * TEE_SetOperationKey() cannot operate on an operation
			 * that has TEE_HANDLE_FLAG_INITIALIZED. Use the
			 * internal function.
			 */
			set_operation_key(dst_op, key1);
		} else {
			TEE_SetOperationKey2(dst_op, key1, key2);
		}
	}
	dst_op->info.handleState = src_op->info.handleState;
	dst_op->info.keySize = src_op->info.keySize;
	dst_op->info.digestLength = src_op->info.digestLength;
	dst_op->operationState = src_op->operationState;
	dst_op->ae_aad_len = src_op->ae_aad_len;
	dst_op->ae_aad_done = src_op->ae_aad_done;
	dst_op->ae_payload_len = src_op->ae_payload_len;
	dst_op->ae_payload_done = src_op->ae_payload_done;

	if (dst_op->buffer_two_blocks != src_op->buffer_two_blocks ||
	    dst_op->block_size != src_op->block_size)
		TEE_Panic(0);

	if (dst_op->buffer != NULL) {
		size_t sz = src_op->block_size;

		if (src_op->buffer == NULL)
			TEE_Panic(0);

		if (src_op->buffer_two_blocks)
			sz *= 2;
		memcpy(dst_op->buffer, src_op->buffer, sz);
		dst_op->buffer_offs = src_op->buffer_offs;
	} else if (src_op->buffer != NULL) {
		TEE_Panic(0);
	}

	res = _utee_cryp_state_copy(dst_op->state, src_op->state);
	return ps_crypto_result(res);
}

void TEE_CopyOperation(TEE_OperationHandle dst_op, TEE_OperationHandle src_op)
{
	TEE_Result res = copy_operation(dst_op, src_op);

	if (res)
		TEE_Panic(res);
}

TEE_Result TEE_CopyOperation_PS(TEE_OperationHandle dst_op,
				TEE_OperationHandle src_op)
{
	return __utee_ps_result(copy_operation(dst_op, src_op));
}

/* Cryptographic Operations API - Message Digest Functions */

static TEE_Result init_hash_operation_res(TEE_OperationHandle operation,
					  const void *IV, uint32_t IVLen)
{
	TEE_Result res;

	/*
	 * Note : IV and IVLen are never used in current implementation
	 * This is why coherent values of IV and IVLen are not checked
	 */
	res = _utee_hash_init(operation->state, IV, IVLen);
	if (res != TEE_SUCCESS)
		return ps_crypto_result(res);
	operation->buffer_offs = 0;
	operation->info.handleState |= TEE_HANDLE_FLAG_INITIALIZED;

	return TEE_SUCCESS;
}

static void init_hash_operation(TEE_OperationHandle operation, const void *IV,
				uint32_t IVLen)
{
	TEE_Result res = init_hash_operation_res(operation, IV, IVLen);

	if (res)
		TEE_Panic(res);
}

static TEE_Result digest_update(TEE_OperationHandle operation,
				const void *chunk, size_t chunkSize)
{
	TEE_Result res = TEE_ERROR_GENERIC;

	if (operation == TEE_HANDLE_NULL ||
	    operation->info.operationClass != TEE_OPERATION_DIGEST)
		TEE_Panic(0);

	operation->operationState = TEE_OPERATION_STATE_ACTIVE;

	res = _utee_hash_update(operation->state, chunk, chunkSize);
	return ps_crypto_result(res);
}

void TEE_DigestUpdate(TEE_OperationHandle operation,
		      const void *chunk, size_t chunkSize)
{
	TEE_Result res = digest_update(operation, chunk, chunkSize);

	if (res)
		TEE_Panic(res);
}

TEE_Result TEE_DigestUpdate_PS(TEE_OperationHandle operation,
			       const void *chunk, size_t chunkSize)
{
	return __utee_ps_result(digest_update(operation, chunk, chunkSize));
}

void __GP11_TEE_DigestUpdate(TEE_OperationHandle operation,
			     const void *chunk, uint32_t chunkSize)
{
	return TEE_DigestUpdate(operation, chunk, chunkSize);
}

TEE_Result TEE_DigestDoFinal(TEE_OperationHandle operation, const void *chunk,
			     size_t chunkLen, void *hash, size_t *hashLen)
{
	TEE_Result res = TEE_SUCCESS;
	uint64_t hl = 0;
	size_t len = 0;

	if ((operation == TEE_HANDLE_NULL) ||
	    (!chunk && chunkLen) ||
	    (operation->info.operationClass != TEE_OPERATION_DIGEST)) {
		res = TEE_ERROR_BAD_PARAMETERS;
		goto out;
	}
	if (operation->operationState == TEE_OPERATION_STATE_EXTRACTING &&
	    chunkLen) {
		res = TEE_ERROR_BAD_PARAMETERS;
		goto out;
	}
	__utee_check_inout_annotation(hashLen, sizeof(*hashLen));

	if (operation->operationState == TEE_OPERATION_STATE_EXTRACTING &&
	    operation->buffer) {
		/*
		 * This is not an Extendable-Output Function and we have
		 * already started extracting
		 */
		len = operation->block_size - operation->buffer_offs;
		if (*hashLen < len) {
			*hashLen = len;
			res = TEE_ERROR_SHORT_BUFFER;
			goto out;
		}

		memcpy(hash, operation->buffer + operation->buffer_offs, len);
		*hashLen = len;
	} else {
		hl = *hashLen;
		res = _utee_hash_final(operation->state, chunk, chunkLen, hash,
				       &hl);
		*hashLen = hl;
		if (res)
			goto out;
	}

	/* Reset operation state */
	init_hash_operation(operation, NULL, 0);

	operation->operationState = TEE_OPERATION_STATE_INITIAL;

out:
	if (res != TEE_SUCCESS &&
	    res != TEE_ERROR_SHORT_BUFFER)
		return crypto_panic(res);

	return res;
}

TEE_Result __GP11_TEE_DigestDoFinal(TEE_OperationHandle operation,
				    const void *chunk, uint32_t chunkLen,
				    void *hash, uint32_t *hashLen)
{
	TEE_Result res = TEE_SUCCESS;
	size_t l = 0;

	__utee_check_inout_annotation(hashLen, sizeof(*hashLen));
	l = *hashLen;
	res = TEE_DigestDoFinal(operation, chunk, chunkLen, hash, &l);
	*hashLen = l;
	return res;
}

TEE_Result TEE_DigestExtract(TEE_OperationHandle operation, void *hash,
			     size_t *hashLen)
{
	TEE_Result res = TEE_SUCCESS;
	uint64_t hl = 0;
	size_t len = 0;

	if (operation == TEE_HANDLE_NULL ||
	    operation->info.operationClass != TEE_OPERATION_DIGEST)
		TEE_Panic(0);
	__utee_check_inout_annotation(hashLen, sizeof(*hashLen));

	if (!operation->buffer) {
		/* This is an Extendable-Output Function */
		operation->info.handleState |= TEE_HANDLE_FLAG_EXTRACTING;
		operation->operationState = TEE_OPERATION_STATE_EXTRACTING;
		hl = *hashLen;
		res = _utee_hash_final(operation->state, NULL, 0, hash, &hl);
		if (res)
			return crypto_panic(res);
		*hashLen = hl;

		return TEE_SUCCESS;
	}

	if (operation->operationState != TEE_OPERATION_STATE_EXTRACTING) {
		hl = operation->block_size;
		res = _utee_hash_final(operation->state, NULL, 0,
				       operation->buffer, &hl);
		if (res)
			return crypto_panic(res);
		if (hl != operation->block_size)
			TEE_Panic(0);
		assert(!operation->buffer_offs);
		operation->info.handleState |= TEE_HANDLE_FLAG_EXTRACTING;
		operation->operationState = TEE_OPERATION_STATE_EXTRACTING;
	}

	len = MIN(operation->block_size - operation->buffer_offs, *hashLen);
	memcpy(hash, operation->buffer + operation->buffer_offs, len);
	*hashLen = len;
	operation->buffer_offs += len;

	return TEE_SUCCESS;
}

/* Cryptographic Operations API - Symmetric Cipher Functions */

static TEE_Result cipher_init(TEE_OperationHandle operation, const void *IV,
			      size_t IVLen)
{
	TEE_Result res;

	if (operation == TEE_HANDLE_NULL)
		TEE_Panic(0);

	if (operation->info.operationClass != TEE_OPERATION_CIPHER)
		TEE_Panic(0);

	if (!(operation->info.handleState & TEE_HANDLE_FLAG_KEY_SET) ||
	    !(operation->key1))
		TEE_Panic(0);

	/* The ECB modes take no IV */
	if (IV && IVLen) {
		if (operation->info.algorithm == TEE_ALG_AES_ECB_NOPAD ||
		    operation->info.algorithm == TEE_ALG_DES_ECB_NOPAD ||
		    operation->info.algorithm == TEE_ALG_DES3_ECB_NOPAD ||
		    operation->info.algorithm == TEE_ALG_SM4_ECB_NOPAD ||
		    operation->info.algorithm == TEE_ALG_SM4_ECB_PKCS5)
			return TEE_PANIC_BAD_IV;
	}

	/*
	 * Initialize the cipher before updating the operation state, so
	 * that the operation remains unchanged if the IV is refused. Once
	 * libutee has checked the operation, an IV of the wrong length is
	 * the reason for TEE_ERROR_BAD_PARAMETERS.
	 */
	res = _utee_cipher_init(operation->state, IV, IVLen);
	if (res == TEE_ERROR_BAD_PARAMETERS)
		return TEE_PANIC_BAD_IV;
	if (res != TEE_SUCCESS)
		return ps_crypto_result(res);

	if (operation->operationState != TEE_OPERATION_STATE_INITIAL)
		reset_operation_state(operation);

	operation->operationState = TEE_OPERATION_STATE_ACTIVE;
	operation->buffer_offs = 0;
	operation->info.handleState |= TEE_HANDLE_FLAG_INITIALIZED;

	return TEE_SUCCESS;
}

void TEE_CipherInit(TEE_OperationHandle operation, const void *IV,
		    size_t IVLen)
{
	TEE_Result res = cipher_init(operation, IV, IVLen);

	if (res)
		TEE_Panic(res);
}

TEE_Result TEE_CipherInit_PS(TEE_OperationHandle operation, const void *IV,
			     size_t IVLen)
{
	return __utee_ps_result(cipher_init(operation, IV, IVLen));
}

void __GP11_TEE_CipherInit(TEE_OperationHandle operation, const void *IV,
			   uint32_t IVLen)
{
	return TEE_CipherInit(operation, IV, IVLen);
}

static TEE_Result tee_buffer_update(
		TEE_OperationHandle op,
		TEE_Result(*update_func)(unsigned long state, const void *src,
				size_t slen, void *dst, uint64_t *dlen),
		const void *src_data, size_t src_len,
		void *dest_data, uint64_t *dest_len)
{
	TEE_Result res;
	const uint8_t *src = src_data;
	size_t slen = src_len;
	uint8_t *dst = dest_data;
	size_t dlen = *dest_len;
	size_t acc_dlen = 0;
	uint64_t tmp_dlen;
	size_t l;
	size_t buffer_size;
	size_t buffer_left;

	if (!src) {
		if (slen)
			TEE_Panic(0);
		goto out;
	}

	if (op->buffer_two_blocks) {
		buffer_size = op->block_size * 2;
		buffer_left = 1;
	} else {
		buffer_size = op->block_size;
		buffer_left = 0;
	}

	if (op->buffer_offs > 0) {
		/* Fill up complete block */
		if (op->buffer_offs < op->block_size)
			l = MIN(slen, op->block_size - op->buffer_offs);
		else
			l = MIN(slen, buffer_size - op->buffer_offs);
		memcpy(op->buffer + op->buffer_offs, src, l);
		op->buffer_offs += l;
		src += l;
		slen -= l;
		if ((op->buffer_offs % op->block_size) != 0)
			goto out;	/* Nothing left to do */
	}

	/* If we can feed from buffer */
	if ((op->buffer_offs > 0) &&
	    ((op->buffer_offs + slen) >= (buffer_size + buffer_left))) {
		l = ROUNDUP2(op->buffer_offs + slen - buffer_size,
			     op->block_size);
		l = MIN(op->buffer_offs, l);
		/*
		 * If we're buffering only a single block, process it
		 * immediately.
		 */
		if (!op->buffer_two_blocks)
			l = op->block_size;
		tmp_dlen = dlen;
		res = update_func(op->state, op->buffer, l, dst, &tmp_dlen);
		if (res != TEE_SUCCESS)
			return res;
		dst += tmp_dlen;
		dlen -= tmp_dlen;
		acc_dlen += tmp_dlen;
		op->buffer_offs -= l;
		if (op->buffer_offs > 0) {
			/*
			 * Slen is small enough to be contained in rest buffer.
			 */
			memcpy(op->buffer, op->buffer + l, buffer_size - l);
			memcpy(op->buffer + op->buffer_offs, src, slen);
			op->buffer_offs += slen;
			goto out;	/* Nothing left to do */
		}
	}

	if (slen >= (buffer_size + buffer_left)) {
		/* Buffer is empty, feed as much as possible from src */
		if (op->buffer_two_blocks)
			l = ROUNDUP2(slen - buffer_size, op->block_size);
		else
			l = ROUNDUP2(slen - buffer_size + 1, op->block_size);

		tmp_dlen = dlen;
		res = update_func(op->state, src, l, dst, &tmp_dlen);
		if (res != TEE_SUCCESS)
			return res;
		src += l;
		slen -= l;
		dst += tmp_dlen;
		dlen -= tmp_dlen;
		acc_dlen += tmp_dlen;
	}

	/* Slen is small enough to be contained in buffer. */
	memcpy(op->buffer + op->buffer_offs, src, slen);
	op->buffer_offs += slen;

out:
	*dest_len = acc_dlen;
	return TEE_SUCCESS;
}

TEE_Result TEE_CipherUpdate(TEE_OperationHandle operation, const void *srcData,
			    size_t srcLen, void *destData, size_t *destLen)
{
	TEE_Result res;
	size_t req_dlen;
	uint64_t dl;

	if (operation == TEE_HANDLE_NULL || (!srcData && srcLen)) {
		res = TEE_ERROR_BAD_PARAMETERS;
		goto out;
	}
	__utee_check_inout_annotation(destLen, sizeof(*destLen));

	if (operation->info.operationClass != TEE_OPERATION_CIPHER) {
		res = TEE_ERROR_BAD_PARAMETERS;
		goto out;
	}

	if ((operation->info.handleState & TEE_HANDLE_FLAG_INITIALIZED) == 0) {
		res = TEE_ERROR_BAD_PARAMETERS;
		goto out;
	}

	if (operation->operationState != TEE_OPERATION_STATE_ACTIVE) {
		res = TEE_ERROR_BAD_PARAMETERS;
		goto out;
	}

	if (!srcData && !srcLen) {
		*destLen = 0;
		res = TEE_SUCCESS;
		goto out;
	}

	/* Calculate required dlen */
	if (operation->block_size > 1) {
		req_dlen = ((operation->buffer_offs + srcLen) /
			    operation->block_size) * operation->block_size;
	} else {
		req_dlen = srcLen;
	}
	if (operation->buffer_two_blocks) {
		if (operation->buffer_offs + srcLen >
		    operation->block_size * 2) {
			req_dlen = operation->buffer_offs + srcLen -
				   operation->block_size * 2;
			req_dlen = ROUNDUP2(req_dlen, operation->block_size);
		} else {
			req_dlen = 0;
		}
	}
	/*
	 * Check that required destLen is big enough before starting to feed
	 * data to the algorithm. Errors during feeding of data are fatal as we
	 * can't restore sync with this API.
	 */
	if (*destLen < req_dlen) {
		*destLen = req_dlen;
		res = TEE_ERROR_SHORT_BUFFER;
		goto out;
	}

	res = check_buffers(operation, srcData, srcLen, destData, *destLen,
			    req_dlen);
	if (res)
		goto out;

	dl = *destLen;
	if (operation->block_size > 1) {
		res = tee_buffer_update(operation, _utee_cipher_update, srcData,
					srcLen, destData, &dl);
	} else {
		if (srcLen > 0) {
			res = _utee_cipher_update(operation->state, srcData,
						  srcLen, destData, &dl);
		} else {
			res = TEE_SUCCESS;
			dl = 0;
		}
	}
	*destLen = dl;

out:
	if (res != TEE_SUCCESS &&
	    res != TEE_ERROR_SHORT_BUFFER &&
	    res != TEE_ERROR_DATA_TO_WRITE)
		return crypto_panic(res);

	return res;
}

TEE_Result __GP11_TEE_CipherUpdate(TEE_OperationHandle operation,
				   const void *srcData, uint32_t srcLen,
				   void *destData, uint32_t *destLen)
{
	TEE_Result res = TEE_SUCCESS;
	size_t dl = 0;

	__utee_check_inout_annotation(destLen, sizeof(*destLen));
	dl = *destLen;
	res = TEE_CipherUpdate(operation, srcData, srcLen, destData, &dl);
	*destLen = dl;
	return res;
}

/*
 * Feeds src_data through update_func via tee_buffer_update(), in bounded
 * chunks, discarding the output. Used to perform a cipher/authenc update
 * when the caller asked for the output to be discarded ([outbufopt] with
 * destLen == NULL).
 */
static TEE_Result
buffer_update_discard(TEE_OperationHandle op,
		      TEE_Result (*update_func)(unsigned long state,
						const void *src, size_t slen,
						void *dst, uint64_t *dlen),
		      const void *src_data, size_t src_len)
{
	uint8_t discard_buf[DISCARD_BUF_SIZE] = { };
	TEE_Result res = TEE_SUCCESS;
	const uint8_t *src = src_data;
	size_t slen = src_len;

	assert(sizeof(discard_buf) % op->block_size == 0);

	while (slen) {
		uint64_t dlen = sizeof(discard_buf);
		size_t l = MIN(slen, dlen);

		res = tee_buffer_update(op, update_func, src, l, discard_buf,
					&dlen);
		if (res)
			return res;
		src += l;
		slen -= l;
	}

	return TEE_SUCCESS;
}

/*
 * Cipher variant of the block_size == 1 (stream-cipher) finalize call: the
 * original single call takes the whole srcData/srcLen directly, so it is
 * chunked into repeated _utee_cipher_update() calls, keeping the last
 * (possibly zero-length) chunk for _utee_cipher_final().
 */
static TEE_Result cipher_stream_final_discard(unsigned long state,
					      const void *src_data,
					      size_t src_len)
{
	uint8_t discard_buf[DISCARD_BUF_SIZE] = { };
	const uint8_t *src = src_data;
	TEE_Result res = TEE_SUCCESS;
	size_t slen = src_len;
	uint64_t dlen = 0;

	while (slen > sizeof(discard_buf)) {
		dlen = sizeof(discard_buf);
		res = _utee_cipher_update(state, src, sizeof(discard_buf),
					  discard_buf, &dlen);
		if (res)
			return res;
		src += sizeof(discard_buf);
		slen -= sizeof(discard_buf);
	}

	dlen = sizeof(discard_buf);
	return _utee_cipher_final(state, src, slen, discard_buf, &dlen);
}

/*
 * Performs a TEE_CipherDoFinal() with the output discarded, as required by
 * the [outbufopt] destLen == NULL case.
 */
static TEE_Result cipher_do_final_discard(TEE_OperationHandle op,
					  const void *src_data,
					  size_t src_len)
{
	/*
	 * Add an extra block needed for Ciphertext Stealing modes, that
	 * is, XTS and CTS.
	 */
	uint8_t discard_buf[DISCARD_BUF_SIZE + MAX_BLOCK_SIZE] = { };
	TEE_Result res = TEE_SUCCESS;
	uint64_t dlen = 0;

	if (op->block_size == 1)
		return cipher_stream_final_discard(op->state, src_data,
						   src_len);

	if (src_len) {
		res = buffer_update_discard(op, _utee_cipher_update, src_data,
					    src_len);
		if (res)
			return res;
	}

	dlen = sizeof(discard_buf);
	return _utee_cipher_final(op->state, op->buffer, op->buffer_offs,
				   discard_buf, &dlen);
}

/*
 * Checks the PKCS5 padding of the last plaintext block: pad bytes of
 * value pad, 1 <= pad <= block size (RFC 5652 section 6.3; PKCS #5
 * padding is its 8 byte block case). Does not branch on the plaintext.
 */
static bool pkcs5_padding_ok(const uint8_t *blk, size_t bs)
{
	uint8_t pad = blk[bs - 1];
	unsigned int bad = 0;
	size_t i = 0;

	for (i = 0; i < bs; i++) {
		/* All ones for the bytes covered by the padding */
		unsigned int in_pad = -(unsigned int)(bs - i <= pad);

		bad |= in_pad & (blk[i] ^ pad);
	}
	bad |= -(unsigned int)(pad == 0 || pad > bs);

	return !bad;
}

/*
 * TEE_CipherDoFinal() of a PKCS5 padded mode. Encryption pads to the
 * next block boundary, adding a whole block when already on one.
 * Decryption removes the padding; the ciphertext is invalid if its
 * length is not a non-zero multiple of the block size or the padding
 * is wrong. As the plaintext length is known only once decrypted,
 * decryption asks for the largest possible, the ciphertext length
 * minus one, so that TEE_ERROR_SHORT_BUFFER leaves the operation
 * unchanged.
 *
 * With dlen NULL the output is discarded.
 */
static TEE_Result cipher_do_final_padded(TEE_OperationHandle op,
					 const void *src, size_t slen,
					 void *dst, size_t *dlen)
{
	uint8_t last[2 * MAX_BLOCK_SIZE] = { };
	uint8_t out[2 * MAX_BLOCK_SIZE] = { };
	TEE_Result res = TEE_SUCCESS;
	size_t bs = op->block_size;
	size_t total = 0;
	size_t req = 0;
	size_t pad = 0;
	size_t acc = 0;
	size_t n = 0;
	uint64_t l = 0;

	assert(bs <= MAX_BLOCK_SIZE);

	if (ADD_OVERFLOW(op->buffer_offs, slen, &total))
		return TEE_ERROR_BAD_PARAMETERS;

	if (op->info.mode == TEE_MODE_ENCRYPT) {
		if (ADD_OVERFLOW(ROUNDDOWN(total, bs), bs, &req))
			return TEE_ERROR_BAD_PARAMETERS;
	} else {
		if (!total || total % bs)
			return TEE_PANIC_BAD_CIPHERTEXT;
		req = total - 1;
	}

	if (dlen && *dlen < req) {
		*dlen = req;
		return TEE_ERROR_SHORT_BUFFER;
	}

	if (slen && dlen) {
		l = *dlen;
		res = tee_buffer_update(op, _utee_cipher_update, src, slen,
					dst, &l);
		acc = l;
	} else if (slen) {
		res = buffer_update_discard(op, _utee_cipher_update, src,
					    slen);
	}
	if (res)
		return res;

	/*
	 * Left in the buffer: at most one block when encrypting, one or
	 * two whole blocks when decrypting (buffer_two_blocks).
	 */
	n = op->buffer_offs;
	assert(n <= sizeof(last));
	memcpy(last, op->buffer, n);
	if (op->info.mode == TEE_MODE_ENCRYPT) {
		assert(n <= bs);
		pad = bs - n % bs;
		memset(last + n, pad, pad);
		n += pad;
	}

	l = sizeof(out);
	res = _utee_cipher_final(op->state, last, n, out, &l);
	if (res)
		goto out;
	if (l != n) {
		res = TEE_ERROR_GENERIC;
		goto out;
	}

	if (op->info.mode == TEE_MODE_DECRYPT) {
		if (!pkcs5_padding_ok(out + n - bs, bs)) {
			res = TEE_PANIC_BAD_CIPHERTEXT;
			goto out;
		}
		n -= out[n - 1];
	}

	if (dlen) {
		memcpy((uint8_t *)dst + acc, out, n);
		*dlen = acc + n;
	}
out:
	memzero_explicit(last, sizeof(last));
	memzero_explicit(out, sizeof(out));
	return res;
}

TEE_Result TEE_CipherDoFinal(TEE_OperationHandle operation,
			     const void *srcData, size_t srcLen,
			     void *destData, size_t *destLen)
{
	TEE_Result res = TEE_SUCCESS;
	uint8_t *dst = destData;
	size_t acc_dlen = 0;
	uint64_t tmp_dlen = 0;
	size_t req_dlen = 0;
	size_t dlen = 0;

	if (operation == TEE_HANDLE_NULL || (!srcData && srcLen)) {
		res = TEE_ERROR_BAD_PARAMETERS;
		goto out;
	}
	if (destLen)
		__utee_check_outbuf_annotation(destData, destLen);

	if (operation->info.operationClass != TEE_OPERATION_CIPHER) {
		res = TEE_ERROR_BAD_PARAMETERS;
		goto out;
	}

	if ((operation->info.handleState & TEE_HANDLE_FLAG_INITIALIZED) == 0) {
		res = TEE_ERROR_BAD_PARAMETERS;
		goto out;
	}

	if (operation->operationState != TEE_OPERATION_STATE_ACTIVE) {
		res = TEE_ERROR_BAD_PARAMETERS;
		goto out;
	}

	if (destLen) {
		res = check_buffers(operation, srcData, srcLen, destData,
				    *destLen, operation->buffer_offs + srcLen);
		if (res)
			goto out;
	}

	if (cipher_is_padded(operation->info.algorithm)) {
		res = cipher_do_final_padded(operation, srcData, srcLen,
					     destData, destLen);
		/*
		 * An invalid ciphertext ends the operation. With Panics
		 * masked it is reported as TEE_PANIC_BAD_CIPHERTEXT.
		 */
		if (res == TEE_SUCCESS ||
		    (res == TEE_PANIC_BAD_CIPHERTEXT && __utee_panics_masked))
			goto finish;
		goto out;
	}

	/*
	 * Check that the final block doesn't require padding for those
	 * algorithms that requires client to supply padding.
	 */
	if (operation->info.algorithm == TEE_ALG_AES_ECB_NOPAD ||
	    operation->info.algorithm == TEE_ALG_AES_CBC_NOPAD ||
	    operation->info.algorithm == TEE_ALG_DES_ECB_NOPAD ||
	    operation->info.algorithm == TEE_ALG_DES_CBC_NOPAD ||
	    operation->info.algorithm == TEE_ALG_DES3_ECB_NOPAD ||
	    operation->info.algorithm == TEE_ALG_DES3_CBC_NOPAD ||
	    operation->info.algorithm == TEE_ALG_SM4_ECB_NOPAD ||
	    operation->info.algorithm == TEE_ALG_SM4_CBC_NOPAD) {
		if (((operation->buffer_offs + srcLen) % operation->block_size)
		    != 0) {
			res = TEE_PANIC_BAD_INPUT_LENGTH;
			goto out;
		}
	}

	/*
	 * Check that required destLen is big enough before starting to feed
	 * data to the algorithm. Errors during feeding of data are fatal as we
	 * can't restore sync with this API.
	 */
	if (operation->block_size > 1) {
		req_dlen = operation->buffer_offs + srcLen;
	} else {
		req_dlen = srcLen;
	}
	if (destLen) {
		dlen = *destLen;
		if (dlen < req_dlen) {
			*destLen = req_dlen;
			res = TEE_ERROR_SHORT_BUFFER;
			goto out;
		}
	}

	if (!destLen) {
		/*
		 * [outbufopt]: destLen == NULL means the output SHALL be
		 * discarded, but the operation still has to be performed.
		 */
		res = cipher_do_final_discard(operation, srcData, srcLen);
		if (res != TEE_SUCCESS)
			goto out;
	} else {
		tmp_dlen = dlen;

		if (operation->block_size > 1) {
			if (srcLen) {
				res = tee_buffer_update(operation,
							_utee_cipher_update,
							srcData, srcLen, dst,
							&tmp_dlen);
				if (res != TEE_SUCCESS)
					goto out;

				dst += tmp_dlen;
				acc_dlen += tmp_dlen;

				tmp_dlen = dlen - acc_dlen;
			}
			res = _utee_cipher_final(operation->state,
						 operation->buffer,
						 operation->buffer_offs, dst,
						 &tmp_dlen);
		} else {
			res = _utee_cipher_final(operation->state, srcData,
						 srcLen, dst, &tmp_dlen);
		}
		if (res != TEE_SUCCESS)
			goto out;

		acc_dlen += tmp_dlen;
		*destLen = acc_dlen;
	}

finish:
	operation->info.handleState &= ~TEE_HANDLE_FLAG_INITIALIZED;

	operation->operationState = TEE_OPERATION_STATE_INITIAL;

	return res;

out:
	if (res != TEE_SUCCESS &&
	    res != TEE_ERROR_SHORT_BUFFER &&
	    res != TEE_ERROR_DATA_TO_WRITE)
		return crypto_panic(res);

	return res;
}

TEE_Result __GP11_TEE_CipherDoFinal(TEE_OperationHandle operation,
				    const void *srcData, uint32_t srcLen,
				    void *destData, uint32_t *destLen)
{
	TEE_Result res = TEE_SUCCESS;
	size_t dl = 0;

	if (!destLen)
		return TEE_CipherDoFinal(operation, srcData, srcLen, destData,
					 NULL);

	__utee_check_inout_annotation(destLen, sizeof(*destLen));
	dl = *destLen;
	res = TEE_CipherDoFinal(operation, srcData, srcLen, destData, &dl);
	*destLen = dl;

	return res;
}

/* Cryptographic Operations API - MAC Functions */

static TEE_Result mac_init(TEE_OperationHandle operation, const void *IV,
			   size_t IVLen)
{
	TEE_Result res = TEE_ERROR_GENERIC;

	if (operation == TEE_HANDLE_NULL)
		TEE_Panic(0);

	if (operation->info.operationClass != TEE_OPERATION_MAC)
		TEE_Panic(0);

	if (!(operation->info.handleState & TEE_HANDLE_FLAG_KEY_SET) ||
	    !(operation->key1))
		TEE_Panic(0);

	if (operation->operationState != TEE_OPERATION_STATE_INITIAL)
		reset_operation_state(operation);

	/* Active only once initialized: a masked failure leaves it initial */
	res = init_hash_operation_res(operation, IV, IVLen);
	if (!res)
		operation->operationState = TEE_OPERATION_STATE_ACTIVE;

	return res;
}

void TEE_MACInit(TEE_OperationHandle operation, const void *IV, size_t IVLen)
{
	TEE_Result res = mac_init(operation, IV, IVLen);

	if (res)
		TEE_Panic(res);
}

TEE_Result TEE_MACInit_PS(TEE_OperationHandle operation, const void *IV,
			  size_t IVLen)
{
	return __utee_ps_result(mac_init(operation, IV, IVLen));
}

void __GP11_TEE_MACInit(TEE_OperationHandle operation, const void *IV,
			uint32_t IVLen)
{
	return TEE_MACInit(operation, IV, IVLen);
}

static TEE_Result mac_update(TEE_OperationHandle operation, const void *chunk,
			     size_t chunkSize)
{
	TEE_Result res;

	if (operation == TEE_HANDLE_NULL || (chunk == NULL && chunkSize != 0))
		TEE_Panic(0);

	if (operation->info.operationClass != TEE_OPERATION_MAC)
		TEE_Panic(0);

	if ((operation->info.handleState & TEE_HANDLE_FLAG_INITIALIZED) == 0)
		TEE_Panic(0);

	if (operation->operationState != TEE_OPERATION_STATE_ACTIVE)
		TEE_Panic(0);

	res = _utee_hash_update(operation->state, chunk, chunkSize);
	return ps_crypto_result(res);
}

void TEE_MACUpdate(TEE_OperationHandle operation, const void *chunk,
		   size_t chunkSize)
{
	TEE_Result res = mac_update(operation, chunk, chunkSize);

	if (res)
		TEE_Panic(res);
}

TEE_Result TEE_MACUpdate_PS(TEE_OperationHandle operation, const void *chunk,
			    size_t chunkSize)
{
	return __utee_ps_result(mac_update(operation, chunk, chunkSize));
}

void __GP11_TEE_MACUpdate(TEE_OperationHandle operation, const void *chunk,
			  uint32_t chunkSize)
{
	return TEE_MACUpdate(operation, chunk, chunkSize);
}

TEE_Result TEE_MACComputeFinal(TEE_OperationHandle operation,
			       const void *message, size_t messageLen,
			       void *mac, size_t *macLen)
{
	TEE_Result res;
	uint64_t ml;

	if (operation == TEE_HANDLE_NULL || (!message && messageLen)) {
		res = TEE_ERROR_BAD_PARAMETERS;
		goto out;
	}
	__utee_check_inout_annotation(macLen, sizeof(*macLen));

	if (operation->info.operationClass != TEE_OPERATION_MAC) {
		res = TEE_ERROR_BAD_PARAMETERS;
		goto out;
	}

	if ((operation->info.handleState & TEE_HANDLE_FLAG_INITIALIZED) == 0) {
		res = TEE_ERROR_BAD_PARAMETERS;
		goto out;
	}

	if (operation->operationState != TEE_OPERATION_STATE_ACTIVE) {
		res = TEE_ERROR_BAD_PARAMETERS;
		goto out;
	}

	ml = *macLen;
	res = _utee_hash_final(operation->state, message, messageLen, mac, &ml);
	*macLen = ml;
	if (res != TEE_SUCCESS)
		goto out;

	operation->info.handleState &= ~TEE_HANDLE_FLAG_INITIALIZED;

	operation->operationState = TEE_OPERATION_STATE_INITIAL;

out:
	if (res != TEE_SUCCESS &&
	    res != TEE_ERROR_SHORT_BUFFER)
		return crypto_panic(res);

	return res;
}

TEE_Result __GP11_TEE_MACComputeFinal(TEE_OperationHandle operation,
				      const void *message, uint32_t messageLen,
				      void *mac, uint32_t *macLen)
{
	TEE_Result res = TEE_SUCCESS;
	size_t ml = 0;

	__utee_check_inout_annotation(macLen, sizeof(*macLen));
	ml = *macLen;
	res = TEE_MACComputeFinal(operation, message, messageLen, mac, &ml);
	*macLen = ml;
	return res;
}

TEE_Result TEE_MACCompareFinal(TEE_OperationHandle operation,
			       const void *message, size_t messageLen,
			       const void *mac, size_t macLen)
{
	TEE_Result res;
	uint8_t computed_mac[TEE_MAX_HASH_SIZE] = { 0 };
	size_t computed_mac_size = TEE_MAX_HASH_SIZE;

	if (operation->info.operationClass != TEE_OPERATION_MAC) {
		res = TEE_ERROR_BAD_PARAMETERS;
		goto out;
	}

	if ((operation->info.handleState & TEE_HANDLE_FLAG_INITIALIZED) == 0) {
		res = TEE_ERROR_BAD_PARAMETERS;
		goto out;
	}

	if (operation->operationState != TEE_OPERATION_STATE_ACTIVE) {
		res = TEE_ERROR_BAD_PARAMETERS;
		goto out;
	}

	res = TEE_MACComputeFinal(operation, message, messageLen, computed_mac,
				  &computed_mac_size);
	if (res != TEE_SUCCESS)
		goto out;

	if (computed_mac_size != macLen) {
		res = TEE_ERROR_MAC_INVALID;
		goto out;
	}

	if (consttime_memcmp(mac, computed_mac, computed_mac_size) != 0) {
		res = TEE_ERROR_MAC_INVALID;
		goto out;
	}

	operation->operationState = TEE_OPERATION_STATE_INITIAL;

out:
	if (res != TEE_SUCCESS &&
	    res != TEE_ERROR_MAC_INVALID)
		return crypto_panic(res);

	return res;
}

TEE_Result __GP11_TEE_MACCompareFinal(TEE_OperationHandle operation,
				      const void *message, uint32_t messageLen,
				      const void *mac, uint32_t macLen)
{
	return TEE_MACCompareFinal(operation, message, messageLen, mac, macLen);
}

/* Cryptographic Operations API - Authenticated Encryption Functions */

/*
 * AES-CCM (RFC 3610): the nonce has 15 - L bytes, where the L bytes hold
 * the payload length, 2 <= L <= 8. The core refuses other nonces too.
 */
static bool ccm_nonce_fits(size_t nonce_len, size_t payload_len)
{
	size_t l = 15 - nonce_len;

	if (nonce_len < 7 || nonce_len > 13)
		return false;
	if (l >= sizeof(uint64_t))
		return true;

	return !((uint64_t)payload_len >> (8 * l));
}

TEE_Result TEE_AEInit(TEE_OperationHandle operation, const void *nonce,
		      size_t nonceLen, uint32_t tagLen, size_t AADLen,
		      size_t payloadLen)
{
	TEE_Result res;

	if (operation == TEE_HANDLE_NULL || nonce == NULL) {
		res = TEE_ERROR_BAD_PARAMETERS;
		goto out;
	}

	if (operation->info.operationClass != TEE_OPERATION_AE) {
		res = TEE_ERROR_BAD_PARAMETERS;
		goto out;
	}

	if (operation->operationState != TEE_OPERATION_STATE_INITIAL) {
		res = TEE_ERROR_BAD_PARAMETERS;
		goto out;
	}

	/*
	 * AES-CCM tag len is specified by AES-CCM spec and handled in TEE Core
	 * in the implementation. But AES-GCM spec doesn't specify the tag len
	 * according to the same principle so we have to check here instead to
	 * be GP compliant.
	 */
	if (operation->info.algorithm == TEE_ALG_AES_GCM) {
		/*
		 * From GP spec: For AES-GCM, can be 128, 120, 112, 104, or 96
		 */
		if (tagLen < 96 || tagLen > 128 || (tagLen % 8 != 0)) {
			res = TEE_ERROR_NOT_SUPPORTED;
			goto out;
		}
	}

	/* From GP spec: for ChaCha20-Poly1305, SHALL be 128 */
	if (operation->info.algorithm == TEE_ALG_CHACHA20_POLY1305 &&
	    tagLen != 128) {
		res = TEE_ERROR_NOT_SUPPORTED;
		goto out;
	}

	/*
	 * GP v1.4: a nonce length not compatible with the one the algorithm
	 * requires is TEE_PANIC_BAD_IV when panics are masked
	 */
	if ((operation->info.algorithm == TEE_ALG_AES_CCM &&
	     !ccm_nonce_fits(nonceLen, payloadLen)) ||
	    (operation->info.algorithm == TEE_ALG_AES_GCM && !nonceLen) ||
	    (operation->info.algorithm == TEE_ALG_CHACHA20_POLY1305 &&
	     nonceLen != 12)) {
		if (__utee_panics_masked)
			return TEE_PANIC_BAD_IV;
		TEE_Panic(TEE_ERROR_BAD_PARAMETERS);
	}

	res = _utee_authenc_init(operation->state, nonce, nonceLen, tagLen / 8,
				 AADLen, payloadLen);
	if (res != TEE_SUCCESS)
		goto out;

	operation->info.digestLength = tagLen / 8;
	operation->buffer_offs = 0;
	operation->ae_aad_len = AADLen;
	operation->ae_aad_done = 0;
	operation->ae_payload_len = payloadLen;
	operation->ae_payload_done = 0;
	operation->info.handleState |= TEE_HANDLE_FLAG_INITIALIZED;

out:
	if (res != TEE_SUCCESS &&
	    res != TEE_ERROR_NOT_SUPPORTED)
			TEE_Panic(res);

	return res;
}

TEE_Result __GP11_TEE_AEInit(TEE_OperationHandle operation, const void *nonce,
			     uint32_t nonceLen, uint32_t tagLen,
			     uint32_t AADLen, uint32_t payloadLen)
{
	return TEE_AEInit(operation, nonce, nonceLen, tagLen, AADLen,
			  payloadLen);
}

static TEE_Result ae_update_aad(TEE_OperationHandle operation,
				const void *AADdata, size_t AADdataLen)
{
	TEE_Result res = TEE_SUCCESS;

	if (operation == TEE_HANDLE_NULL || (!AADdata && AADdataLen))
		TEE_Panic(0);

	if (operation->info.operationClass != TEE_OPERATION_AE)
		TEE_Panic(0);

	if (operation->operationState != TEE_OPERATION_STATE_INITIAL)
		TEE_Panic(0);

	if ((operation->info.handleState & TEE_HANDLE_FLAG_INITIALIZED) == 0)
		TEE_Panic(0);

	res = _utee_authenc_update_aad(operation->state, AADdata, AADdataLen);
	if (!res)
		ae_count(&operation->ae_aad_done, AADdataLen);
	/*
	 * CCM takes the AAD length in TEE_AEInit(). Once libutee has checked
	 * the operation state, TEE_ERROR_BAD_STATE means more AAD than that.
	 */
	if (res == TEE_ERROR_BAD_STATE &&
	    operation->info.algorithm == TEE_ALG_AES_CCM)
		return TEE_PANIC_BAD_AAD_LENGTH;

	return ps_crypto_result(res);
}

void TEE_AEUpdateAAD(TEE_OperationHandle operation, const void *AADdata,
		     size_t AADdataLen)
{
	TEE_Result res = ae_update_aad(operation, AADdata, AADdataLen);

	if (res)
		TEE_Panic(res);
}

TEE_Result TEE_AEUpdateAAD_PS(TEE_OperationHandle operation,
			      const void *AADdata, size_t AADdataLen)
{
	return __utee_ps_result(ae_update_aad(operation, AADdata, AADdataLen));
}

void __GP11_TEE_AEUpdateAAD(TEE_OperationHandle operation, const void *AADdata,
			    uint32_t AADdataLen)
{
	TEE_Result res = TEE_SUCCESS;

	if (operation == TEE_HANDLE_NULL ||
	    (AADdata == NULL && AADdataLen != 0))
		TEE_Panic(0);

	if (operation->info.operationClass != TEE_OPERATION_AE)
		TEE_Panic(0);

	if ((operation->info.handleState & TEE_HANDLE_FLAG_INITIALIZED) == 0)
		TEE_Panic(0);

	res = _utee_authenc_update_aad(operation->state, AADdata, AADdataLen);
	if (!res)
		ae_count(&operation->ae_aad_done, AADdataLen);

	operation->operationState = TEE_OPERATION_STATE_ACTIVE;

	if (res != TEE_SUCCESS)
		TEE_Panic(res);
}

static TEE_Result ae_update_helper(TEE_OperationHandle operation,
				   const void *src, size_t slen, void *dst,
				   size_t *dlen)
{
	TEE_Result res = TEE_SUCCESS;
	size_t req_dlen = 0;
	uint64_t dl = 0;

	if (!src && !slen) {
		*dlen = 0;
		return TEE_SUCCESS;
	}

	/*
	 * Check that required destLen is big enough before starting to feed
	 * data to the algorithm. Errors during feeding of data are fatal as we
	 * can't restore sync with this API.
	 */
	if (operation->block_size > 1) {
		req_dlen = ROUNDDOWN2(operation->buffer_offs + slen,
				      operation->block_size);
	} else {
		req_dlen = slen;
	}

	dl = *dlen;
	if (dl < req_dlen) {
		*dlen = req_dlen;
		return TEE_ERROR_SHORT_BUFFER;
	}

	res = check_buffers(operation, src, slen, dst, dl, req_dlen);
	if (res)
		return res;

	if (operation->block_size > 1) {
		res = tee_buffer_update(operation, _utee_authenc_update_payload,
					src, slen, dst, &dl);
	} else {
		if (slen > 0) {
			res = _utee_authenc_update_payload(operation->state,
							   src, slen, dst, &dl);
		} else {
			dl = 0;
			res = TEE_SUCCESS;
		}
	}

	if (!res) {
		*dlen = dl;
		ae_count(&operation->ae_payload_done, slen);
	}

	return res;
}

TEE_Result TEE_AEUpdate(TEE_OperationHandle operation, const void *srcData,
			size_t srcLen, void *destData, size_t *destLen)
{
	TEE_Result res = TEE_SUCCESS;

	if (operation == TEE_HANDLE_NULL || (!srcData && srcLen)) {
		res = TEE_ERROR_BAD_PARAMETERS;
		goto out;
	}
	__utee_check_outbuf_annotation(destData, destLen);

	if (operation->info.operationClass != TEE_OPERATION_AE) {
		res = TEE_ERROR_BAD_PARAMETERS;
		goto out;
	}

	if ((operation->info.handleState & TEE_HANDLE_FLAG_INITIALIZED) == 0) {
		res = TEE_ERROR_BAD_PARAMETERS;
		goto out;
	}

	res = ae_update_helper(operation, srcData, srcLen, destData, destLen);
	if (!res && srcLen)
		operation->operationState = TEE_OPERATION_STATE_ACTIVE;

out:
	if (res != TEE_SUCCESS &&
	    res != TEE_ERROR_SHORT_BUFFER &&
	    res != TEE_ERROR_DATA_TO_WRITE)
		return crypto_panic(res);

	return res;
}

TEE_Result __GP11_TEE_AEUpdate(TEE_OperationHandle operation,
			       const void *srcData, uint32_t srcLen,
			       void *destData, uint32_t *destLen)
{
	TEE_Result res = TEE_SUCCESS;
	size_t dl = 0;

	if (operation == TEE_HANDLE_NULL || (!srcData && srcLen)) {
		res = TEE_ERROR_BAD_PARAMETERS;
		goto out;
	}
	__utee_check_gp11_outbuf_annotation(destData, destLen);

	if (operation->info.operationClass != TEE_OPERATION_AE) {
		res = TEE_ERROR_BAD_PARAMETERS;
		goto out;
	}

	if ((operation->info.handleState & TEE_HANDLE_FLAG_INITIALIZED) == 0) {
		res = TEE_ERROR_BAD_PARAMETERS;
		goto out;
	}

	dl = *destLen;
	res = ae_update_helper(operation, srcData, srcLen, destData, &dl);
	*destLen = dl;

	if (res != TEE_SUCCESS)
		goto out;

	operation->operationState = TEE_OPERATION_STATE_ACTIVE;

out:
	if (res != TEE_SUCCESS &&
	    res != TEE_ERROR_SHORT_BUFFER &&
	    res != TEE_ERROR_DATA_TO_WRITE)
			TEE_Panic(res);

	return res;
}

/*
 * AE variant of the block_size == 1 (stream-cipher) finalize call: the
 * original single call takes the whole srcData/srcLen directly, so it is
 * chunked into repeated _utee_authenc_update_payload() calls, keeping the
 * last (possibly zero-length) chunk for _utee_authenc_enc_final(), which
 * still produces the real tag/tagLen.
 */
static TEE_Result ae_stream_enc_final_discard(unsigned long state,
					      const void *src_data,
					      size_t src_len, void *tag,
					      uint64_t *tag_len)
{
	uint8_t discard_buf[DISCARD_BUF_SIZE] = { };
	const uint8_t *src = src_data;
	TEE_Result res = TEE_SUCCESS;
	size_t slen = src_len;
	uint64_t dlen = 0;

	while (slen > sizeof(discard_buf)) {
		dlen = sizeof(discard_buf);
		res = _utee_authenc_update_payload(state, src,
						   sizeof(discard_buf),
						   discard_buf, &dlen);
		if (res)
			return res;
		src += sizeof(discard_buf);
		slen -= sizeof(discard_buf);
	}

	dlen = sizeof(discard_buf);
	return _utee_authenc_enc_final(state, src, slen, discard_buf, &dlen,
					tag, tag_len);
}

/*
 * Performs a TEE_AEEncryptFinal() with the output discarded, as required by
 * the [outbufopt] destLen == NULL case, without allocating a buffer sized
 * for the whole output.
 */
static TEE_Result ae_encrypt_final_discard(TEE_OperationHandle op,
					   const void *src_data,
					   size_t src_len, void *tag,
					   uint64_t *tag_len)
{
	uint8_t discard_buf[DISCARD_BUF_SIZE] = { };
	TEE_Result res = TEE_SUCCESS;
	uint64_t dlen = 0;

	if (op->block_size == 1)
		return ae_stream_enc_final_discard(op->state, src_data,
						   src_len, tag, tag_len);

	res = buffer_update_discard(op, _utee_authenc_update_payload,
				    src_data, src_len);
	if (res)
		return res;

	dlen = sizeof(discard_buf);
	return _utee_authenc_enc_final(op->state, op->buffer, op->buffer_offs,
				       discard_buf, &dlen, tag, tag_len);
}

TEE_Result TEE_AEEncryptFinal(TEE_OperationHandle operation,
			      const void *srcData, size_t srcLen,
			      void *destData, size_t *destLen, void *tag,
			      size_t *tagLen)
{
	TEE_Result res = TEE_SUCCESS;
	uint8_t *dst = destData;
	size_t acc_dlen = 0;
	uint64_t tmp_dlen = 0;
	size_t req_dlen = 0;
	size_t dlen = 0;
	uint64_t tl = 0;

	if (operation == TEE_HANDLE_NULL || (!srcData && srcLen)) {
		res = TEE_ERROR_BAD_PARAMETERS;
		goto out;
	}
	__utee_check_inout_annotation(tagLen, sizeof(*tagLen));
	if (destLen)
		__utee_check_outbuf_annotation(destData, destLen);

	if (operation->info.operationClass != TEE_OPERATION_AE) {
		res = TEE_ERROR_BAD_PARAMETERS;
		goto out;
	}

	if ((operation->info.handleState & TEE_HANDLE_FLAG_INITIALIZED) == 0) {
		res = TEE_ERROR_BAD_PARAMETERS;
		goto out;
	}

	/*
	 * Check that required destLen is big enough before starting to feed
	 * data to the algorithm. Errors during feeding of data are fatal as we
	 * can't restore sync with this API.
	 *
	 * Need to check this before update_payload since sync would be lost if
	 * we return short buffer after that.
	 */
	res = TEE_ERROR_GENERIC;

	req_dlen = operation->buffer_offs + srcLen;
	if (destLen) {
		dlen = *destLen;
		if (dlen < req_dlen) {
			*destLen = req_dlen;
			res = TEE_ERROR_SHORT_BUFFER;
		}
	}

	if (*tagLen < operation->info.digestLength) {
		*tagLen = operation->info.digestLength;
		res = TEE_ERROR_SHORT_BUFFER;
	}

	if (res == TEE_ERROR_SHORT_BUFFER)
		goto out;

	if (destLen) {
		res = check_buffers(operation, srcData, srcLen, destData, dlen,
				    req_dlen);
		if (res)
			goto out;
	}

	res = ae_final_check_lengths(operation, srcLen);
	if (res)
		goto out;

	tl = *tagLen;

	if (!destLen) {
		/*
		 * [outbufopt]: destLen == NULL means the output SHALL be
		 * discarded, but the operation still has to be performed.
		 */
		res = ae_encrypt_final_discard(operation, srcData, srcLen,
					       tag, &tl);
		*tagLen = tl;
		if (res != TEE_SUCCESS)
			goto out;
	} else {
		tmp_dlen = dlen - acc_dlen;
		if (operation->block_size > 1) {
			res = tee_buffer_update(operation,
						_utee_authenc_update_payload,
						srcData, srcLen, dst,
						&tmp_dlen);
			if (res != TEE_SUCCESS)
				goto out;

			dst += tmp_dlen;
			acc_dlen += tmp_dlen;

			tmp_dlen = dlen - acc_dlen;
			res = _utee_authenc_enc_final(operation->state,
						      operation->buffer,
						      operation->buffer_offs,
						      dst, &tmp_dlen, tag,
						      &tl);
		} else {
			res = _utee_authenc_enc_final(operation->state, srcData,
						      srcLen, dst, &tmp_dlen,
						      tag, &tl);
		}
		*tagLen = tl;
		if (res != TEE_SUCCESS)
			goto out;

		acc_dlen += tmp_dlen;
		*destLen = acc_dlen;
	}

	operation->info.handleState &= ~TEE_HANDLE_FLAG_INITIALIZED;

	operation->operationState = TEE_OPERATION_STATE_INITIAL;

out:
	if (res != TEE_SUCCESS &&
	    res != TEE_ERROR_SHORT_BUFFER &&
	    res != TEE_ERROR_DATA_TO_WRITE)
		return crypto_panic(res);

	return res;
}

TEE_Result __GP11_TEE_AEEncryptFinal(TEE_OperationHandle operation,
				     const void *srcData, uint32_t srcLen,
				     void *destData, uint32_t *destLen,
				     void *tag, uint32_t *tagLen)
{
	TEE_Result res = TEE_SUCCESS;
	size_t dl = 0;
	size_t tl = 0;

	__utee_check_inout_annotation(destLen, sizeof(*destLen));
	__utee_check_inout_annotation(tagLen, sizeof(*tagLen));
	dl = *destLen;
	tl = *tagLen;
	res = TEE_AEEncryptFinal(operation, srcData, srcLen, destData, &dl,
				 tag, &tl);
	*destLen = dl;
	*tagLen = tl;
	return res;
}

/*
 * AE variant of the block_size == 1 (stream-cipher) finalize call for
 * decrypt: the original single call takes the whole srcData/srcLen
 * directly, so it is chunked into repeated _utee_authenc_update_payload()
 * calls, keeping the last (possibly zero-length) chunk for
 * _utee_authenc_dec_final(), which still verifies the tag.
 */
static TEE_Result ae_stream_dec_final_discard(unsigned long state,
					      const void *src_data,
					      size_t src_len, const void *tag,
					      size_t tag_len)
{
	uint8_t discard_buf[DISCARD_BUF_SIZE] = { };
	const uint8_t *src = src_data;
	TEE_Result res = TEE_SUCCESS;
	size_t slen = src_len;
	uint64_t dlen = 0;

	while (slen > sizeof(discard_buf)) {
		dlen = sizeof(discard_buf);
		res = _utee_authenc_update_payload(state, src,
						   sizeof(discard_buf),
						   discard_buf, &dlen);
		if (res)
			return res;
		src += sizeof(discard_buf);
		slen -= sizeof(discard_buf);
	}

	dlen = sizeof(discard_buf);
	return _utee_authenc_dec_final(state, src, slen, discard_buf, &dlen,
					tag, tag_len);
}

/*
 * Performs a TEE_AEDecryptFinal() with the output discarded, as required by
 * the [outbufopt] destLen == NULL case, without allocating a buffer sized
 * for the whole output.
 */
static TEE_Result ae_decrypt_final_discard(TEE_OperationHandle op,
					   const void *src_data,
					   size_t src_len, const void *tag,
					   size_t tag_len)
{
	uint8_t discard_buf[DISCARD_BUF_SIZE] = { };
	TEE_Result res = TEE_SUCCESS;
	uint64_t dlen = 0;

	if (op->block_size == 1)
		return ae_stream_dec_final_discard(op->state, src_data,
						   src_len, tag, tag_len);

	res = buffer_update_discard(op, _utee_authenc_update_payload,
				    src_data, src_len);
	if (res)
		return res;

	dlen = sizeof(discard_buf);
	return _utee_authenc_dec_final(op->state, op->buffer, op->buffer_offs,
				       discard_buf, &dlen, tag, tag_len);
}

TEE_Result TEE_AEDecryptFinal(TEE_OperationHandle operation,
			      const void *srcData, size_t srcLen,
			      void *destData, size_t *destLen, void *tag,
			      size_t tagLen)
{
	TEE_Result res = TEE_SUCCESS;
	uint8_t *dst = destData;
	size_t acc_dlen = 0;
	uint64_t tmp_dlen = 0;
	size_t req_dlen = 0;
	size_t dlen = 0;

	if (operation == TEE_HANDLE_NULL || (!srcData && srcLen)) {
		res = TEE_ERROR_BAD_PARAMETERS;
		goto out;
	}
	if (destLen)
		__utee_check_outbuf_annotation(destData, destLen);

	if (operation->info.operationClass != TEE_OPERATION_AE) {
		res = TEE_ERROR_BAD_PARAMETERS;
		goto out;
	}

	if ((operation->info.handleState & TEE_HANDLE_FLAG_INITIALIZED) == 0) {
		res = TEE_ERROR_BAD_PARAMETERS;
		goto out;
	}

	/*
	 * Check that required destLen is big enough before starting to feed
	 * data to the algorithm. Errors during feeding of data are fatal as we
	 * can't restore sync with this API.
	 */
	req_dlen = operation->buffer_offs + srcLen;
	if (destLen) {
		dlen = *destLen;
		if (dlen < req_dlen) {
			*destLen = req_dlen;
			res = TEE_ERROR_SHORT_BUFFER;
			goto out;
		}
		res = check_buffers(operation, srcData, srcLen, destData, dlen,
				    req_dlen);
		if (res)
			goto out;
	}

	res = ae_final_check_lengths(operation, srcLen);
	if (res)
		goto out;

	if (!destLen) {
		/*
		 * [outbufopt]: destLen == NULL means the output SHALL be
		 * discarded, but the operation still has to be performed.
		 */
		res = ae_decrypt_final_discard(operation, srcData, srcLen,
					       tag, tagLen);
		if (res != TEE_SUCCESS)
			goto out;
	} else {
		tmp_dlen = dlen - acc_dlen;
		if (operation->block_size > 1) {
			res = tee_buffer_update(operation,
						_utee_authenc_update_payload,
						srcData, srcLen, dst,
						&tmp_dlen);
			if (res != TEE_SUCCESS)
				goto out;

			dst += tmp_dlen;
			acc_dlen += tmp_dlen;

			tmp_dlen = dlen - acc_dlen;
			res = _utee_authenc_dec_final(operation->state,
						      operation->buffer,
						      operation->buffer_offs,
						      dst, &tmp_dlen, tag,
						      tagLen);
		} else {
			res = _utee_authenc_dec_final(operation->state, srcData,
						      srcLen, dst, &tmp_dlen,
						      tag, tagLen);
		}
		if (res != TEE_SUCCESS)
			goto out;

		acc_dlen += tmp_dlen;
		*destLen = acc_dlen;
	}

	/* Supplied tagLen should match what we initiated with */
	if (tagLen != operation->info.digestLength)
		res = TEE_ERROR_MAC_INVALID;

	operation->info.handleState &= ~TEE_HANDLE_FLAG_INITIALIZED;

	operation->operationState = TEE_OPERATION_STATE_INITIAL;

out:
	if (res != TEE_SUCCESS &&
	    res != TEE_ERROR_SHORT_BUFFER &&
	    res != TEE_ERROR_MAC_INVALID &&
	    res != TEE_ERROR_DATA_TO_WRITE)
		return crypto_panic(res);

	return res;
}

TEE_Result __GP11_TEE_AEDecryptFinal(TEE_OperationHandle operation,
				     const void *srcData, uint32_t srcLen,
				     void *destData, uint32_t *destLen,
				     void *tag, uint32_t tagLen)
{
	TEE_Result res = TEE_SUCCESS;
	size_t dl = 0;

	__utee_check_inout_annotation(destLen, sizeof(*destLen));
	dl = *destLen;
	res = TEE_AEDecryptFinal(operation, srcData, srcLen, destData, &dl,
				 tag, tagLen);
	*destLen = dl;
	return res;
}

/* Cryptographic Operations API - Asymmetric Functions */

TEE_Result TEE_AsymmetricEncrypt(TEE_OperationHandle operation,
				 const TEE_Attribute *params,
				 uint32_t paramCount, const void *srcData,
				 size_t srcLen, void *destData,
				 size_t *destLen)
{
	TEE_Result res = TEE_SUCCESS;
	struct utee_attribute ua[paramCount];
	uint64_t dl = 0;

	if (operation == TEE_HANDLE_NULL || (!srcData && srcLen))
		TEE_Panic(0);

	__utee_check_attr_in_annotation(params, paramCount);
	__utee_check_inout_annotation(destLen, sizeof(*destLen));

	if (!operation->key1)
		TEE_Panic(0);
	if (operation->info.operationClass != TEE_OPERATION_ASYMMETRIC_CIPHER)
		TEE_Panic(0);
	if (operation->info.mode != TEE_MODE_ENCRYPT)
		TEE_Panic(0);

	__utee_from_attr(ua, params, paramCount);
	dl = *destLen;
	res = _utee_asymm_operate(operation->state, ua, paramCount, srcData,
				  srcLen, destData, &dl);
	*destLen = dl;

	/*
	 * TEE_ERROR_BAD_PARAMETERS is returned unmasked too, as OP-TEE always
	 * did; masked it is TEE_PANIC_BAD_PARAMETERS
	 */
	if (res == TEE_ERROR_BAD_PARAMETERS)
		return __utee_panics_masked ? TEE_PANIC_BAD_PARAMETERS : res;
	if (res != TEE_SUCCESS &&
	    res != TEE_ERROR_SHORT_BUFFER &&
	    res != TEE_ERROR_CIPHERTEXT_INVALID &&
	    res != TEE_ERROR_NOT_SUPPORTED)
		TEE_Panic(res);

	return res;
}

TEE_Result __GP11_TEE_AsymmetricEncrypt(TEE_OperationHandle operation,
					const __GP11_TEE_Attribute *params,
					uint32_t paramCount,
					const void *srcData, uint32_t srcLen,
					void *destData, uint32_t *destLen)
{
	TEE_Result res = TEE_SUCCESS;
	struct utee_attribute ua[paramCount];
	uint64_t dl = 0;

	if (operation == TEE_HANDLE_NULL || (!srcData && srcLen))
		TEE_Panic(0);

	__utee_check_gp11_attr_in_annotation(params, paramCount);
	__utee_check_inout_annotation(destLen, sizeof(*destLen));

	if (!operation->key1)
		TEE_Panic(0);
	if (operation->info.operationClass != TEE_OPERATION_ASYMMETRIC_CIPHER)
		TEE_Panic(0);
	if (operation->info.mode != TEE_MODE_ENCRYPT)
		TEE_Panic(0);

	__utee_from_gp11_attr(ua, params, paramCount);
	dl = *destLen;
	res = _utee_asymm_operate(operation->state, ua, paramCount, srcData,
				  srcLen, destData, &dl);
	*destLen = dl;

	if (res != TEE_SUCCESS &&
	    res != TEE_ERROR_SHORT_BUFFER &&
	    res != TEE_ERROR_BAD_PARAMETERS)
		TEE_Panic(res);

	return res;
}

TEE_Result TEE_AsymmetricDecrypt(TEE_OperationHandle operation,
				 const TEE_Attribute *params,
				 uint32_t paramCount, const void *srcData,
				 size_t srcLen, void *destData,
				 size_t *destLen)
{
	TEE_Result res = TEE_SUCCESS;
	struct utee_attribute ua[paramCount];
	uint64_t dl = 0;

	if (operation == TEE_HANDLE_NULL || (!srcData && srcLen))
		TEE_Panic(0);

	__utee_check_attr_in_annotation(params, paramCount);
	__utee_check_inout_annotation(destLen, sizeof(*destLen));

	if (!operation->key1)
		TEE_Panic(0);
	if (operation->info.operationClass != TEE_OPERATION_ASYMMETRIC_CIPHER)
		TEE_Panic(0);
	if (operation->info.mode != TEE_MODE_DECRYPT)
		TEE_Panic(0);

	__utee_from_attr(ua, params, paramCount);
	dl = *destLen;
	res = _utee_asymm_operate(operation->state, ua, paramCount, srcData,
				  srcLen, destData, &dl);
	*destLen = dl;

	/*
	 * TEE_ERROR_BAD_PARAMETERS is returned unmasked too, as OP-TEE always
	 * did; masked it is TEE_PANIC_BAD_PARAMETERS
	 */
	if (res == TEE_ERROR_BAD_PARAMETERS)
		return __utee_panics_masked ? TEE_PANIC_BAD_PARAMETERS : res;
	if (res != TEE_SUCCESS &&
	    res != TEE_ERROR_SHORT_BUFFER &&
	    res != TEE_ERROR_CIPHERTEXT_INVALID &&
	    res != TEE_ERROR_NOT_SUPPORTED)
		TEE_Panic(res);

	return res;
}

TEE_Result __GP11_TEE_AsymmetricDecrypt(TEE_OperationHandle operation,
					const __GP11_TEE_Attribute *params,
					uint32_t paramCount,
					const void *srcData, uint32_t srcLen,
					void *destData, uint32_t *destLen)
{
	TEE_Result res = TEE_SUCCESS;
	struct utee_attribute ua[paramCount];
	uint64_t dl = 0;

	if (operation == TEE_HANDLE_NULL || (!srcData && srcLen))
		TEE_Panic(0);

	__utee_check_gp11_attr_in_annotation(params, paramCount);
	__utee_check_inout_annotation(destLen, sizeof(*destLen));

	if (!operation->key1)
		TEE_Panic(0);
	if (operation->info.operationClass != TEE_OPERATION_ASYMMETRIC_CIPHER)
		TEE_Panic(0);
	if (operation->info.mode != TEE_MODE_DECRYPT)
		TEE_Panic(0);

	__utee_from_gp11_attr(ua, params, paramCount);
	dl = *destLen;
	res = _utee_asymm_operate(operation->state, ua, paramCount, srcData,
				  srcLen, destData, &dl);
	*destLen = dl;

	if (res != TEE_SUCCESS &&
	    res != TEE_ERROR_SHORT_BUFFER &&
	    res != TEE_ERROR_BAD_PARAMETERS)
		TEE_Panic(res);

	return res;
}

TEE_Result TEE_AsymmetricSignDigest(TEE_OperationHandle operation,
				    const TEE_Attribute *params,
				    uint32_t paramCount, const void *digest,
				    size_t digestLen, void *signature,
				    size_t *signatureLen)
{
	TEE_Result res = TEE_SUCCESS;
	struct utee_attribute ua[paramCount];
	uint64_t sl = 0;

	if (operation == TEE_HANDLE_NULL || (!digest && digestLen))
		TEE_Panic(0);

	__utee_check_attr_in_annotation(params, paramCount);
	__utee_check_inout_annotation(signatureLen, sizeof(*signatureLen));

	if (!operation->key1)
		TEE_Panic(0);
	if (operation->info.operationClass !=
	    TEE_OPERATION_ASYMMETRIC_SIGNATURE)
		TEE_Panic(0);
	if (operation->info.mode != TEE_MODE_SIGN)
		TEE_Panic(0);

	__utee_from_attr(ua, params, paramCount);
	sl = *signatureLen;
	res = _utee_asymm_operate(operation->state, ua, paramCount, digest,
				  digestLen, signature, &sl);
	*signatureLen = sl;

	if (res != TEE_SUCCESS && res != TEE_ERROR_SHORT_BUFFER)
		return __utee_masked_panic(res);

	return res;
}

TEE_Result __GP11_TEE_AsymmetricSignDigest(TEE_OperationHandle operation,
					   const __GP11_TEE_Attribute *params,
					   uint32_t paramCount,
					   const void *digest,
					   uint32_t digestLen, void *signature,
					   uint32_t *signatureLen)
{
	TEE_Result res = TEE_SUCCESS;
	struct utee_attribute ua[paramCount];
	uint64_t sl = 0;

	if (operation == TEE_HANDLE_NULL || (!digest && digestLen))
		TEE_Panic(0);

	__utee_check_gp11_attr_in_annotation(params, paramCount);
	__utee_check_inout_annotation(signatureLen, sizeof(*signatureLen));

	if (!operation->key1)
		TEE_Panic(0);
	if (operation->info.operationClass !=
	    TEE_OPERATION_ASYMMETRIC_SIGNATURE)
		TEE_Panic(0);
	if (operation->info.mode != TEE_MODE_SIGN)
		TEE_Panic(0);

	__utee_from_gp11_attr(ua, params, paramCount);
	sl = *signatureLen;
	res = _utee_asymm_operate(operation->state, ua, paramCount, digest,
				  digestLen, signature, &sl);
	*signatureLen = sl;

	if (res != TEE_SUCCESS && res != TEE_ERROR_SHORT_BUFFER)
		TEE_Panic(res);

	return res;
}

TEE_Result TEE_AsymmetricVerifyDigest(TEE_OperationHandle operation,
				      const TEE_Attribute *params,
				      uint32_t paramCount, const void *digest,
				      size_t digestLen,
				      const void *signature,
				      size_t signatureLen)
{
	TEE_Result res;
	struct utee_attribute ua[paramCount];

	if (operation == TEE_HANDLE_NULL ||
	    (digest == NULL && digestLen != 0) ||
	    (signature == NULL && signatureLen != 0))
		TEE_Panic(0);

	__utee_check_attr_in_annotation(params, paramCount);

	if (!operation->key1)
		TEE_Panic(0);
	if (operation->info.operationClass !=
	    TEE_OPERATION_ASYMMETRIC_SIGNATURE)
		TEE_Panic(0);
	if (operation->info.mode != TEE_MODE_VERIFY)
		TEE_Panic(0);

	__utee_from_attr(ua, params, paramCount);
	res = _utee_asymm_verify(operation->state, ua, paramCount, digest,
				 digestLen, signature, signatureLen);

	if (res != TEE_SUCCESS && res != TEE_ERROR_SIGNATURE_INVALID)
		return __utee_masked_panic(res);

	return res;
}

TEE_Result __GP11_TEE_AsymmetricVerifyDigest(TEE_OperationHandle operation,
					     const __GP11_TEE_Attribute *params,
					     uint32_t paramCount,
					     const void *digest,
					     uint32_t digestLen,
					     const void *signature,
					     uint32_t signatureLen)
{
	TEE_Result res = TEE_SUCCESS;
	struct utee_attribute ua[paramCount];

	if (operation == TEE_HANDLE_NULL || (!digest && digestLen) ||
	    (!signature && signatureLen))
		TEE_Panic(0);

	__utee_check_gp11_attr_in_annotation(params, paramCount);

	if (!operation->key1)
		TEE_Panic(0);
	if (operation->info.operationClass !=
	    TEE_OPERATION_ASYMMETRIC_SIGNATURE)
		TEE_Panic(0);
	if (operation->info.mode != TEE_MODE_VERIFY)
		TEE_Panic(0);

	__utee_from_gp11_attr(ua, params, paramCount);
	res = _utee_asymm_verify(operation->state, ua, paramCount, digest,
				 digestLen, signature, signatureLen);

	if (res != TEE_SUCCESS && res != TEE_ERROR_SIGNATURE_INVALID)
		TEE_Panic(res);

	return res;
}

/* Cryptographic Operations API - Key Derivation Functions */

/*
 * The object type a derivation outputs, v1.4 Table 6-10: a generic secret,
 * or for TEE_ALG_HKDF any of the "Simple Symmetric Key Types" (Table 5-10)
 */
static bool derived_key_type_ok(uint32_t algo, uint32_t obj_type)
{
	if (obj_type == TEE_TYPE_GENERIC_SECRET)
		return true;
	if (algo != TEE_ALG_HKDF)
		return false;

	switch (obj_type) {
	case TEE_TYPE_AES:
	case TEE_TYPE_CHACHA20:
	case TEE_TYPE_DES:
	case TEE_TYPE_DES3:
	case TEE_TYPE_POLY1305:
	case TEE_TYPE_SM4:
	case TEE_TYPE_HMAC_MD5:
	case TEE_TYPE_HMAC_SHA1:
	case TEE_TYPE_HMAC_SHA224:
	case TEE_TYPE_HMAC_SHA256:
	case TEE_TYPE_HMAC_SHA384:
	case TEE_TYPE_HMAC_SHA512:
	case TEE_TYPE_HMAC_SHA3_224:
	case TEE_TYPE_HMAC_SHA3_256:
	case TEE_TYPE_HMAC_SHA3_384:
	case TEE_TYPE_HMAC_SHA3_512:
		return true;
	default:
		return false;
	}
}

static TEE_Result derive_key(TEE_OperationHandle operation,
			     const TEE_Attribute *params, uint32_t paramCount,
			     TEE_ObjectHandle derivedKey)
{
	struct utee_attribute ua[paramCount];
	struct utee_object_info key_info = { };
	TEE_Result res = TEE_SUCCESS;

	if (operation == TEE_HANDLE_NULL || derivedKey == 0)
		TEE_Panic(0);

	__utee_check_attr_in_annotation(params, paramCount);

	if (TEE_ALG_GET_CLASS(operation->info.algorithm) !=
	    TEE_OPERATION_KEY_DERIVATION)
		TEE_Panic(0);

	if (operation->info.operationClass != TEE_OPERATION_KEY_DERIVATION)
		TEE_Panic(0);
	if (!operation->key1)
		TEE_Panic(0);
	if (operation->info.mode != TEE_MODE_DERIVE)
		TEE_Panic(0);
	if ((operation->info.handleState & TEE_HANDLE_FLAG_KEY_SET) == 0)
		TEE_Panic(0);

	res = _utee_cryp_obj_get_info((unsigned long)derivedKey, &key_info);
	if (res != TEE_SUCCESS)
		TEE_Panic(res);

	if ((key_info.handle_flags & TEE_HANDLE_FLAG_INITIALIZED) != 0)
		TEE_Panic(0);
	if (!derived_key_type_ok(operation->info.algorithm,
				 key_info.obj_type))
		return TEE_PANIC_INVALID_ALG_2;

	__utee_from_attr(ua, params, paramCount);
	res = _utee_cryp_derive_key(operation->state, ua, paramCount,
				    (unsigned long)derivedKey);
	switch (res) {
	case TEE_ERROR_INVALID_PUBLIC_KEY:
		return res;
	case TEE_ERROR_BAD_PARAMETERS:
		/* A missing or illegal operation parameter */
		return TEE_PANIC_BAD_PARAMETERS;
	default:
		return ps_crypto_result(res);
	}
}

void TEE_DeriveKey(TEE_OperationHandle operation,
		   const TEE_Attribute *params, uint32_t paramCount,
		   TEE_ObjectHandle derivedKey)
{
	TEE_Result res = derive_key(operation, params, paramCount, derivedKey);

	if (res)
		TEE_Panic(res);
}

TEE_Result TEE_DeriveKey_PS(TEE_OperationHandle operation,
			    const TEE_Attribute *params, uint32_t paramCount,
			    TEE_ObjectHandle derivedKey)
{
	TEE_Result res = derive_key(operation, params, paramCount, derivedKey);

	/* Returned whether Panics are masked or not */
	if (res == TEE_ERROR_INVALID_PUBLIC_KEY)
		return res;

	return __utee_ps_result(res);
}

static void check_session_key(TEE_ObjectHandle sessionKey)
{
	struct utee_object_info info = { };
	TEE_Result res = TEE_SUCCESS;

	res = _utee_cryp_obj_get_info((unsigned long)sessionKey, &info);
	if (res != TEE_SUCCESS)
		TEE_Panic(res);
	if (info.handle_flags & (TEE_HANDLE_FLAG_INITIALIZED |
				 TEE_HANDLE_FLAG_PERSISTENT))
		TEE_Panic(0);
}

TEE_Result TEE_EncapsulateKey(TEE_OperationHandle operation, uint32_t keySize,
			      const TEE_Attribute *params, uint32_t paramCount,
			      void *outputBuffer, size_t *bufferLen,
			      TEE_ObjectHandle sessionKey)
{
	struct utee_attribute ua[paramCount];
	TEE_Result res = TEE_SUCCESS;
	uint64_t bl = 0;

	if (operation == TEE_HANDLE_NULL || sessionKey == TEE_HANDLE_NULL)
		TEE_Panic(0);

	__utee_check_attr_in_annotation(params, paramCount);
	__utee_check_inout_annotation(bufferLen, sizeof(*bufferLen));
	__utee_check_outbuf_annotation(outputBuffer, bufferLen);

	if (operation->info.operationClass != TEE_OPERATION_ENCAPSULATE)
		TEE_Panic(0);
	if (operation->info.mode != TEE_MODE_ENCAPSULATE)
		TEE_Panic(0);
	if (!operation->key1 ||
	    !(operation->info.handleState & TEE_HANDLE_FLAG_KEY_SET))
		TEE_Panic(0);
	check_session_key(sessionKey);

	__utee_from_attr(ua, params, paramCount);
	bl = *bufferLen;
	res = _utee_asymm_encapsulate(operation->state, ua, paramCount,
				      keySize, outputBuffer, &bl,
				      (unsigned long)sessionKey);
	*bufferLen = bl;

	if (res != TEE_SUCCESS &&
	    res != TEE_ERROR_SHORT_BUFFER &&
	    res != TEE_ERROR_INVALID_PUBLIC_KEY)
		return __utee_masked_panic(res);

	return res;
}

TEE_Result TEE_DecapsulateKey(TEE_OperationHandle operation, uint32_t keySize,
			      const TEE_Attribute *params, uint32_t paramCount,
			      const void *encapsulatedKey, size_t bufferLen,
			      TEE_ObjectHandle sessionKey)
{
	struct utee_attribute ua[paramCount];
	TEE_Result res = TEE_SUCCESS;

	if (operation == TEE_HANDLE_NULL || sessionKey == TEE_HANDLE_NULL ||
	    (!encapsulatedKey && bufferLen))
		TEE_Panic(0);

	__utee_check_attr_in_annotation(params, paramCount);

	if (operation->info.operationClass != TEE_OPERATION_DECAPSULATE)
		TEE_Panic(0);
	if (operation->info.mode != TEE_MODE_DECAPSULATE)
		TEE_Panic(0);
	if (!operation->key1 ||
	    !(operation->info.handleState & TEE_HANDLE_FLAG_KEY_SET))
		TEE_Panic(0);
	check_session_key(sessionKey);

	__utee_from_attr(ua, params, paramCount);
	res = _utee_asymm_decapsulate(operation->state, ua, paramCount,
				      keySize, encapsulatedKey, bufferLen,
				      (unsigned long)sessionKey);

	if (res != TEE_SUCCESS && res != TEE_ERROR_CIPHERTEXT_INVALID)
		return __utee_masked_panic(res);

	return res;
}

void __GP11_TEE_DeriveKey(TEE_OperationHandle operation,
			  const __GP11_TEE_Attribute *params,
			  uint32_t paramCount, TEE_ObjectHandle derivedKey)
{
	struct utee_attribute ua[paramCount];
	struct utee_object_info key_info = { };
	TEE_Result res = TEE_SUCCESS;

	if (operation == TEE_HANDLE_NULL || derivedKey == 0)
		TEE_Panic(0);

	__utee_check_gp11_attr_in_annotation(params, paramCount);

	if (TEE_ALG_GET_CLASS(operation->info.algorithm) !=
	    TEE_OPERATION_KEY_DERIVATION)
		TEE_Panic(0);

	if (operation->info.operationClass != TEE_OPERATION_KEY_DERIVATION)
		TEE_Panic(0);
	if (!operation->key1)
		TEE_Panic(0);
	if (operation->info.mode != TEE_MODE_DERIVE)
		TEE_Panic(0);
	if ((operation->info.handleState & TEE_HANDLE_FLAG_KEY_SET) == 0)
		TEE_Panic(0);

	res = _utee_cryp_obj_get_info((unsigned long)derivedKey, &key_info);
	if (res != TEE_SUCCESS)
		TEE_Panic(res);

	if (key_info.obj_type != TEE_TYPE_GENERIC_SECRET)
		TEE_Panic(0);
	if ((key_info.handle_flags & TEE_HANDLE_FLAG_INITIALIZED) != 0)
		TEE_Panic(0);

	__utee_from_gp11_attr(ua, params, paramCount);
	res = _utee_cryp_derive_key(operation->state, ua, paramCount,
				    (unsigned long)derivedKey);
	if (res != TEE_SUCCESS)
		TEE_Panic(res);
}

/* Cryptographic Operations API - Random Number Generation Functions */

void TEE_GenerateRandom(void *randomBuffer, size_t randomBufferLen)
{
	TEE_Result res;

	res = _utee_cryp_random_number_generate(randomBuffer, randomBufferLen);
	if (res != TEE_SUCCESS)
		TEE_Panic(res);
}

TEE_Result TEE_GenerateRandom_PS(void *randomBuffer, size_t randomBufferLen)
{
	TEE_Result res;

	res = _utee_cryp_random_number_generate(randomBuffer, randomBufferLen);
	return __utee_ps_result(ps_crypto_result(res));
}

void __GP11_TEE_GenerateRandom(void *randomBuffer, uint32_t randomBufferLen)
{
	TEE_GenerateRandom(randomBuffer, randomBufferLen);
}

int rand(void)
{
	int rc;

	TEE_GenerateRandom(&rc, sizeof(rc));

	/*
	 * RAND_MAX is the larges int, INT_MAX which is all bits but the
	 * highest bit set.
	 */
	return rc & RAND_MAX;
}

/*
 * The curves of ECDSA and ECDH with the identifiers of any hash: those both
 * crypto libraries of the core have, as libutee does not know which one
 * the core uses. mbedTLS lacks brainpoolP320r1 and the twisted Brainpool
 * curves, so they are not offered.
 */
static bool ecc_generic_curve(uint32_t element)
{
	switch (element) {
	case TEE_ECC_CURVE_NIST_P192:
	case TEE_ECC_CURVE_NIST_P224:
	case TEE_ECC_CURVE_NIST_P256:
	case TEE_ECC_CURVE_NIST_P384:
	case TEE_ECC_CURVE_NIST_P521:
	case TEE_ECC_CURVE_BSI_P256r1:
	case TEE_ECC_CURVE_BSI_P384r1:
	case TEE_ECC_CURVE_BSI_P512r1:
	case TEE_ECC_CURVE_SEC_P256k1:
		return true;
	default:
		return false;
	}
}

TEE_Result TEE_IsAlgorithmSupported(uint32_t alg, uint32_t element)
{
	if (IS_ENABLED(CFG_CRYPTO_HKDF) && alg == TEE_ALG_HKDF)
		goto check_element_none;

	if (IS_ENABLED(CFG_CRYPTO_AES)) {
		if (IS_ENABLED(CFG_CRYPTO_ECB)) {
			if (alg == TEE_ALG_AES_ECB_NOPAD)
				goto check_element_none;
		}
		if (IS_ENABLED(CFG_CRYPTO_CBC)) {
			if (alg == TEE_ALG_AES_CBC_NOPAD ||
			    alg == TEE_ALG_AES_CBC_PKCS5)
				goto check_element_none;
		}
		if (IS_ENABLED(CFG_CRYPTO_CTR)) {
			if (alg == TEE_ALG_AES_CTR)
				goto check_element_none;
		}
		if (IS_ENABLED(CFG_CRYPTO_CTS)) {
			if (alg == TEE_ALG_AES_CTS)
				goto check_element_none;
		}
		if (IS_ENABLED(CFG_CRYPTO_XTS)) {
			if (alg == TEE_ALG_AES_XTS)
				goto check_element_none;
		}
		if (IS_ENABLED(CFG_CRYPTO_CBC_MAC)) {
			if (alg == TEE_ALG_AES_CBC_MAC_NOPAD ||
			    alg == TEE_ALG_AES_CBC_MAC_PKCS5)
				goto check_element_none;
		}
		if (IS_ENABLED(CFG_CRYPTO_CMAC)) {
			if (alg == TEE_ALG_AES_CMAC)
				goto check_element_none;
		}
		if (IS_ENABLED(CFG_CRYPTO_CCM)) {
			if (alg == TEE_ALG_AES_CCM)
				goto check_element_none;
		}
		if (IS_ENABLED(CFG_CRYPTO_GCM)) {
			if (alg == TEE_ALG_AES_GCM)
				goto check_element_none;
		}
	}
	if (IS_ENABLED(CFG_CRYPTO_DES)) {
		if (IS_ENABLED(CFG_CRYPTO_ECB)) {
			if (alg == TEE_ALG_DES_ECB_NOPAD ||
			    alg == TEE_ALG_DES3_ECB_NOPAD)
				goto check_element_none;
		}
		if (IS_ENABLED(CFG_CRYPTO_CBC)) {
			if (alg == TEE_ALG_DES_CBC_NOPAD ||
			    alg == TEE_ALG_DES_CBC_PKCS5 ||
			    alg == TEE_ALG_DES3_CBC_NOPAD ||
			    alg == TEE_ALG_DES3_CBC_PKCS5)
				goto check_element_none;
		}
		if (IS_ENABLED(CFG_CRYPTO_CBC_MAC)) {
			if (alg == TEE_ALG_DES_CBC_MAC_NOPAD ||
			    alg == TEE_ALG_DES_CBC_MAC_PKCS5 ||
			    alg == TEE_ALG_DES3_CBC_MAC_NOPAD ||
			    alg == TEE_ALG_DES3_CBC_MAC_PKCS5)
				goto check_element_none;
		}
	}
	if (IS_ENABLED(CFG_CRYPTO_MD5)) {
		if (alg == TEE_ALG_MD5)
			goto check_element_none;
	}
	if (IS_ENABLED(CFG_CRYPTO_SHA1)) {
		if (alg == TEE_ALG_SHA1)
			goto check_element_none;
	}
	if (IS_ENABLED(CFG_CRYPTO_SHA224)) {
		if (alg == TEE_ALG_SHA224)
			goto check_element_none;
	}
	if (IS_ENABLED(CFG_CRYPTO_SHA256)) {
		if (alg == TEE_ALG_SHA256)
			goto check_element_none;
	}
	if (IS_ENABLED(CFG_CRYPTO_SHA384)) {
		if (alg == TEE_ALG_SHA384)
			goto check_element_none;
	}
	if (IS_ENABLED(CFG_CRYPTO_SHA512)) {
		if (alg == TEE_ALG_SHA512)
			goto check_element_none;
	}
	if (IS_ENABLED(CFG_CRYPTO_SHA3_224)) {
		if (alg == TEE_ALG_SHA3_224)
			goto check_element_none;
	}
	if (IS_ENABLED(CFG_CRYPTO_SHA3_256)) {
		if (alg == TEE_ALG_SHA3_256)
			goto check_element_none;
	}
	if (IS_ENABLED(CFG_CRYPTO_SHA3_384)) {
		if (alg == TEE_ALG_SHA3_384)
			goto check_element_none;
	}
	if (IS_ENABLED(CFG_CRYPTO_SHA3_512)) {
		if (alg == TEE_ALG_SHA3_512)
			goto check_element_none;
	}
	if (IS_ENABLED(CFG_CRYPTO_MD5) && IS_ENABLED(CFG_CRYPTO_SHA1)) {
		if (alg == TEE_ALG_MD5SHA1)
			goto check_element_none;
	}
	if (IS_ENABLED(CFG_CRYPTO_HMAC)) {
		if (IS_ENABLED(CFG_CRYPTO_MD5)) {
			if (alg == TEE_ALG_HMAC_MD5)
				goto check_element_none;
		}
		if (IS_ENABLED(CFG_CRYPTO_SHA1)) {
			if (alg == TEE_ALG_HMAC_SHA1)
				goto check_element_none;
		}
		if (IS_ENABLED(CFG_CRYPTO_SHA224)) {
			if (alg == TEE_ALG_HMAC_SHA224)
				goto check_element_none;
		}
		if (IS_ENABLED(CFG_CRYPTO_SHA256)) {
			if (alg == TEE_ALG_HMAC_SHA256)
				goto check_element_none;
		}
		if (IS_ENABLED(CFG_CRYPTO_SHA384)) {
			if (alg == TEE_ALG_HMAC_SHA384)
				goto check_element_none;
		}
		if (IS_ENABLED(CFG_CRYPTO_SHA512)) {
			if (alg == TEE_ALG_HMAC_SHA512)
				goto check_element_none;
		}
		if (IS_ENABLED(CFG_CRYPTO_SHA3_224)) {
			if (alg == TEE_ALG_HMAC_SHA3_224)
				goto check_element_none;
		}
		if (IS_ENABLED(CFG_CRYPTO_SHA3_256)) {
			if (alg == TEE_ALG_HMAC_SHA3_256)
				goto check_element_none;
		}
		if (IS_ENABLED(CFG_CRYPTO_SHA3_384)) {
			if (alg == TEE_ALG_HMAC_SHA3_384)
				goto check_element_none;
		}
		if (IS_ENABLED(CFG_CRYPTO_SHA3_512)) {
			if (alg == TEE_ALG_HMAC_SHA3_512)
				goto check_element_none;
		}
		if (IS_ENABLED(CFG_CRYPTO_SM3)) {
			if (alg == TEE_ALG_HMAC_SM3)
				goto check_element_none;
		}
	}
	if (IS_ENABLED(CFG_CRYPTO_SM3)) {
		if (alg == TEE_ALG_SM3)
			goto check_element_none;
	}
	if (IS_ENABLED(CFG_CRYPTO_CHACHA20)) {
		if (alg == TEE_ALG_CHACHA20)
			goto check_element_none;
	}
	if (IS_ENABLED(CFG_CRYPTO_POLY1305)) {
		if (alg == TEE_ALG_POLY1305)
			goto check_element_none;
	}
	if (IS_ENABLED(CFG_CRYPTO_CHACHA20_POLY1305)) {
		if (alg == TEE_ALG_CHACHA20_POLY1305)
			goto check_element_none;
	}
	if (IS_ENABLED(CFG_CRYPTO_SM4)) {
		if (IS_ENABLED(CFG_CRYPTO_ECB)) {
			if (alg == TEE_ALG_SM4_ECB_NOPAD ||
			    alg == TEE_ALG_SM4_ECB_PKCS5)
				goto check_element_none;
		}
		if (IS_ENABLED(CFG_CRYPTO_CBC)) {
			if (alg == TEE_ALG_SM4_CBC_NOPAD ||
			    alg == TEE_ALG_SM4_CBC_PKCS5)
				goto check_element_none;
		}
		if (IS_ENABLED(CFG_CRYPTO_CTR)) {
			if (alg == TEE_ALG_SM4_CTR)
				goto check_element_none;
		}
		if (IS_ENABLED(CFG_CRYPTO_XTS)) {
			if (alg == TEE_ALG_SM4_XTS)
				goto check_element_none;
		}
	}
	if (IS_ENABLED(CFG_CRYPTO_RSA)) {
		if (IS_ENABLED(CFG_CRYPTO_MD5)) {
			if (alg == TEE_ALG_RSASSA_PKCS1_V1_5_MD5 ||
			    alg == TEE_ALG_RSASSA_PKCS1_PSS_MGF1_MD5 ||
			    alg == TEE_ALG_RSAES_PKCS1_OAEP_MGF1_MD5)
				goto check_element_none;
		}
		if (IS_ENABLED(CFG_CRYPTO_SHA1)) {
			if (alg == TEE_ALG_RSASSA_PKCS1_V1_5_SHA1 ||
			    alg == TEE_ALG_RSASSA_PKCS1_PSS_MGF1_SHA1 ||
			    alg == TEE_ALG_RSAES_PKCS1_OAEP_MGF1_SHA1)
				goto check_element_none;
		}
		if (IS_ENABLED(CFG_CRYPTO_MD5) && IS_ENABLED(CFG_CRYPTO_SHA1)) {
			if (alg == TEE_ALG_RSASSA_PKCS1_V1_5_MD5SHA1)
				goto check_element_none;
		}
		if (IS_ENABLED(CFG_CRYPTO_SHA224)) {
			if (alg == TEE_ALG_RSASSA_PKCS1_V1_5_SHA224 ||
			    alg == TEE_ALG_RSASSA_PKCS1_PSS_MGF1_SHA224 ||
			    alg == TEE_ALG_RSAES_PKCS1_OAEP_MGF1_SHA224)
				goto check_element_none;
		}
		if (IS_ENABLED(CFG_CRYPTO_SHA256)) {
			if (alg == TEE_ALG_RSASSA_PKCS1_V1_5_SHA256 ||
			    alg == TEE_ALG_RSASSA_PKCS1_PSS_MGF1_SHA256 ||
			    alg == TEE_ALG_RSAES_PKCS1_OAEP_MGF1_SHA256)
				goto check_element_none;
		}
		if (IS_ENABLED(CFG_CRYPTO_SHA384)) {
			if (alg == TEE_ALG_RSASSA_PKCS1_V1_5_SHA384 ||
			    alg == TEE_ALG_RSASSA_PKCS1_PSS_MGF1_SHA384 ||
			    alg == TEE_ALG_RSAES_PKCS1_OAEP_MGF1_SHA384)
				goto check_element_none;
		}
		if (IS_ENABLED(CFG_CRYPTO_SHA512)) {
			if (alg == TEE_ALG_RSASSA_PKCS1_V1_5_SHA512 ||
			    alg == TEE_ALG_RSASSA_PKCS1_PSS_MGF1_SHA512 ||
			    alg == TEE_ALG_RSAES_PKCS1_OAEP_MGF1_SHA512)
				goto check_element_none;
		}
		if (IS_ENABLED(CFG_CRYPTO_RSASSA_NA1)) {
			if (alg == TEE_ALG_RSASSA_PKCS1_V1_5)
				goto check_element_none;
		}
		if (alg == TEE_ALG_RSA_NOPAD)
			goto check_element_none;
	}
	if (IS_ENABLED(CFG_CRYPTO_DSA)) {
		if (IS_ENABLED(CFG_CRYPTO_SHA1)) {
			if (alg == TEE_ALG_DSA_SHA1)
				goto check_element_none;
		}
		if (IS_ENABLED(CFG_CRYPTO_SHA224)) {
			if (alg == TEE_ALG_DSA_SHA224)
				goto check_element_none;
		}
		if (IS_ENABLED(CFG_CRYPTO_SHA256)) {
			if (alg == TEE_ALG_DSA_SHA256)
				goto check_element_none;
		}
	}
	if (IS_ENABLED(CFG_CRYPTO_DH)) {
		if (alg == TEE_ALG_DH_DERIVE_SHARED_SECRET)
			goto check_element_none;
	}
	if (IS_ENABLED(CFG_CRYPTO_ECC)) {
		/* ECDSA with any hash and ECDH on any of the curves */
		if ((alg == TEE_ALG_ECDSA_SHA1 ||
		     alg == TEE_ALG_ECDSA_SHA224 ||
		     alg == TEE_ALG_ECDSA_SHA256 ||
		     alg == TEE_ALG_ECDSA_SHA384 ||
		     alg == TEE_ALG_ECDSA_SHA512) &&
		    ecc_generic_curve(element))
			return TEE_SUCCESS;
		if (alg == TEE_ALG_ECDH_DERIVE_SHARED_SECRET &&
		    ecc_generic_curve(element))
			return TEE_SUCCESS;
		if ((alg == __OPTEE_ALG_ECDH_P192 ||
		     alg == __OPTEE_ALG_ECDSA_P192 ||
		     alg == TEE_ALG_ECDH_DERIVE_SHARED_SECRET ||
		     alg == TEE_ALG_ECDSA_SHA1) &&
		    element == TEE_ECC_CURVE_NIST_P192)
			return TEE_SUCCESS;
		if ((alg == __OPTEE_ALG_ECDH_P224 ||
		     alg == __OPTEE_ALG_ECDSA_P224 ||
		     alg == TEE_ALG_ECDH_DERIVE_SHARED_SECRET ||
		     alg == TEE_ALG_ECDSA_SHA224) &&
		    element == TEE_ECC_CURVE_NIST_P224)
			return TEE_SUCCESS;
		if ((alg == __OPTEE_ALG_ECDH_P256 ||
		     alg == __OPTEE_ALG_ECDSA_P256 ||
		     alg == TEE_ALG_ECDH_DERIVE_SHARED_SECRET ||
		     alg == TEE_ALG_ECDSA_SHA256) &&
		    element == TEE_ECC_CURVE_NIST_P256)
			return TEE_SUCCESS;
		if ((alg == __OPTEE_ALG_ECDH_P384 ||
		     alg == __OPTEE_ALG_ECDSA_P384 ||
		     alg == TEE_ALG_ECDH_DERIVE_SHARED_SECRET ||
		     alg == TEE_ALG_ECDSA_SHA384) &&
		    element == TEE_ECC_CURVE_NIST_P384)
			return TEE_SUCCESS;
		if ((alg == __OPTEE_ALG_ECDH_P521 ||
		     alg == __OPTEE_ALG_ECDSA_P521 ||
		     alg == TEE_ALG_ECDH_DERIVE_SHARED_SECRET ||
		     alg == TEE_ALG_ECDSA_SHA512) &&
		    element == TEE_ECC_CURVE_NIST_P521)
			return TEE_SUCCESS;
	}
	if (IS_ENABLED(CFG_CRYPTO_SM2_DSA)) {
		if (alg == TEE_ALG_SM2_DSA_SM3 && element == TEE_ECC_CURVE_SM2)
			return TEE_SUCCESS;
	}
	if (IS_ENABLED(CFG_CRYPTO_SM2_KEP)) {
		if (alg == TEE_ALG_SM2_KEP && element == TEE_ECC_CURVE_SM2)
			return TEE_SUCCESS;
	}
	if (IS_ENABLED(CFG_CRYPTO_SM2_PKE)) {
		if (alg == TEE_ALG_SM2_PKE && element == TEE_ECC_CURVE_SM2)
			return TEE_SUCCESS;
	}
	if (IS_ENABLED(CFG_CRYPTO_X25519)) {
		if (alg == TEE_ALG_X25519 && element == TEE_ECC_CURVE_25519)
			return TEE_SUCCESS;
	}
	if (IS_ENABLED(CFG_CRYPTO_ED25519)) {
		if (alg == TEE_ALG_ED25519 && element == TEE_ECC_CURVE_25519)
			return TEE_SUCCESS;
	}
	if (IS_ENABLED(CFG_CRYPTO_X448)) {
		if (alg == TEE_ALG_X448 && element == TEE_ECC_CURVE_448)
			return TEE_SUCCESS;
	}
	if (IS_ENABLED(CFG_CRYPTO_ED448)) {
		if (alg == TEE_ALG_ED448 && element == TEE_ECC_CURVE_448)
			return TEE_SUCCESS;
	}
	if (IS_ENABLED(CFG_CRYPTO_MLDSA)) {
		if (alg == TEE_ALG_MLDSA)
			goto check_element_none;
	}
	if (IS_ENABLED(CFG_CRYPTO_MLKEM)) {
		if (alg == TEE_ALG_MLKEM)
			goto check_element_none;
	}
	if (IS_ENABLED(CFG_CRYPTO_SLHDSA)) {
		if (alg == TEE_ALG_SLHDSA)
			goto check_element_none;
	}

	return TEE_ERROR_NOT_SUPPORTED;
check_element_none:
	if (element == TEE_CRYPTO_ELEMENT_NONE)
		return TEE_SUCCESS;
	return TEE_ERROR_NOT_SUPPORTED;
}
