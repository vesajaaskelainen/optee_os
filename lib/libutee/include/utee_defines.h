/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Copyright (c) 2014, STMicroelectronics International N.V.
 * Copyright (c) 2021, SumUp Services GmbH
 */
#ifndef UTEE_DEFINES_H
#define UTEE_DEFINES_H

#include <compiler.h>
#include <tee_api_defines.h>
#include <tee_api_defines_extensions.h>
#include <types_ext.h>

/*
 * Copied from TEE Internal API specificaion v1.0 table 6-9 "Structure of
 * Algorithm Identifier".
 */
#define TEE_MAIN_ALGO_MD5        0x01
#define TEE_MAIN_ALGO_SHA1       0x02
#define TEE_MAIN_ALGO_SHA224     0x03
#define TEE_MAIN_ALGO_SHA256     0x04
#define TEE_MAIN_ALGO_SHA384     0x05
#define TEE_MAIN_ALGO_SHA512     0x06
#define TEE_MAIN_ALGO_SM3        0x07
#define TEE_MAIN_ALGO_SHA3_224   0x08
#define TEE_MAIN_ALGO_SHA3_256   0x09
#define TEE_MAIN_ALGO_SHA3_384   0x0A
#define TEE_MAIN_ALGO_SHA3_512   0x0B
#define TEE_MAIN_ALGO_MD5SHA1    0x0F /* From TEE_ALG_MD5SHA1 */
#define TEE_MAIN_ALGO_AES        0x10
#define TEE_MAIN_ALGO_DES        0x11
#define TEE_MAIN_ALGO_DES2       0x12
#define TEE_MAIN_ALGO_DES3       0x13
#define TEE_MAIN_ALGO_SM4        0x14 /* Not in v1.2, extrapolated */
#define TEE_MAIN_ALGO_CHACHA20   0x15 /* From TEE_TYPE_CHACHA20 */
#define TEE_MAIN_ALGO_POLY1305   0x20 /* From TEE_TYPE_POLY1305 */
#define TEE_MAIN_ALGO_RSA        0x30
#define TEE_MAIN_ALGO_DSA        0x31
#define TEE_MAIN_ALGO_DH         0x32
#define TEE_MAIN_ALGO_ECDSA      0x41
#define TEE_MAIN_ALGO_ECDH       0x42
#define TEE_MAIN_ALGO_ED25519    0x43
#define TEE_MAIN_ALGO_SM2_DSA_SM3 0x45 /* Not in v1.2 spec */
#define TEE_MAIN_ALGO_SM2_KEP    0x46 /* Not in v1.2 spec */
#define TEE_MAIN_ALGO_SM2_PKE    0x47 /* Not in v1.2 spec */
#define TEE_MAIN_ALGO_HKDF       0xC0 /* OP-TEE extension */
#define TEE_MAIN_ALGO_CONCAT_KDF 0xC1 /* OP-TEE extension */
#define TEE_MAIN_ALGO_PBKDF2     0xC2 /* OP-TEE extension */
#define TEE_MAIN_ALGO_X25519     0x44 /* Not in v1.2 spec */
#define TEE_MAIN_ALGO_SHAKE128   0xC3 /* OP-TEE extension */
#define TEE_MAIN_ALGO_SHAKE256   0xC4 /* OP-TEE extension */
#define TEE_MAIN_ALGO_X448	 0x49
#define TEE_MAIN_ALGO_ED448	 0x48 /* From TEE_TYPE_ED448_KEYPAIR */
#define TEE_MAIN_ALGO_SLHDSA	 0x52
#define TEE_MAIN_ALGO_MLDSA	 0x53
#define TEE_MAIN_ALGO_MLKEM	 0x55


#define TEE_CHAIN_MODE_ECB_NOPAD        0x0
#define TEE_CHAIN_MODE_CBC_NOPAD        0x1
#define TEE_CHAIN_MODE_CTR              0x2
#define TEE_CHAIN_MODE_CTS              0x3
#define TEE_CHAIN_MODE_XTS              0x4
#define TEE_CHAIN_MODE_CBC_MAC_PKCS5    0x5
#define TEE_CHAIN_MODE_CMAC             0x6
#define TEE_CHAIN_MODE_CCM              0x7
#define TEE_CHAIN_MODE_GCM              0x8
#define TEE_CHAIN_MODE_PKCS1_PSS_MGF1   0x9	/* ??? */


/*
 * Value not defined in the GP spec, the digest hash of TEE_ALG_SM2_DSA_SM3:
 * bits 15-12 of its identifier are 0x6, which would yield SHA-512 if the
 * bit fields of TEE Internal Core API v1.1 were applied.
 */
#define __TEE_MAIN_HASH_SM3 0x7

/*
 * Algorithm descriptors
 *
 * Since TEE Internal Core API v1.2 algorithm identifiers are no longer bit
 * fields (v1.4 section 6.10.1): "no special significance is given to the
 * bit positions within algorithm identifier values". The class, main
 * algorithm, chain mode and hashes of each supported identifier are listed
 * below instead, packed as:
 *
 * bits 31:28	operation class (TEE_OPERATION_*), 0 for an unknown algorithm
 * bits 23:16	main algorithm (TEE_MAIN_ALGO_*)
 * bits 15:12	chain mode (TEE_CHAIN_MODE_*) of a block cipher mode, and
 *		TEE_CHAIN_MODE_PKCS1_PSS_MGF1 for RSASSA-PSS
 * bits 11:8	digest hash (the main algorithm of the hash of a signature
 *		or key derivation)
 * bits 7:4	internal hash (the MGF1 hash of RSA OAEP and PSS)
 *
 * Fields that do not apply are 0. An identifier missing from the list
 * decodes as 0 throughout: unknown, not guessed from its bits.
 *
 * The digest hash of ECDSA is the hash of the algorithm, as for RSA and
 * DSA: GP v1.2 replaced TEE_ALG_ECDSA_P192 to TEE_ALG_ECDSA_P521, whose
 * bits 15:12 gave the NIST curve, with TEE_ALG_ECDSA_SHA1 to
 * TEE_ALG_ECDSA_SHA512 of the same values, which give the hash.
 */
#define __TEE_ALG_DESC(class, main, chain, dhash, ihash) \
	((uint32_t)(class) << 28 | (uint32_t)(main) << 16 | \
	 (uint32_t)(chain) << 12 | (uint32_t)(dhash) << 8 | \
	 (uint32_t)(ihash) << 4)
#define __TEE_ALG(class, main) \
	__TEE_ALG_DESC(TEE_OPERATION_##class, TEE_MAIN_ALGO_##main, 0, 0, 0)
#define __TEE_ALG_MODE(class, main, mode) \
	__TEE_ALG_DESC(TEE_OPERATION_##class, TEE_MAIN_ALGO_##main, \
		       TEE_CHAIN_MODE_##mode, 0, 0)
#define __TEE_ALG_HASH(class, main, dhash, ihash) \
	__TEE_ALG_DESC(TEE_OPERATION_##class, TEE_MAIN_ALGO_##main, 0, \
		       (dhash), (ihash))
#define __TEE_ALG_RSA_PSS(dhash, ihash) \
	__TEE_ALG_DESC(TEE_OPERATION_ASYMMETRIC_SIGNATURE, TEE_MAIN_ALGO_RSA, \
		       TEE_CHAIN_MODE_PKCS1_PSS_MGF1, (dhash), (ihash))

static inline uint32_t __tee_alg_desc(uint32_t algo)
{
	switch (algo) {
	/* Cipher */
	case TEE_ALG_AES_ECB_NOPAD:
		return __TEE_ALG_MODE(CIPHER, AES, ECB_NOPAD);
	case TEE_ALG_AES_CBC_NOPAD:
	case TEE_ALG_AES_CBC_PKCS5:
		return __TEE_ALG_MODE(CIPHER, AES, CBC_NOPAD);
	case TEE_ALG_AES_CTR:
		return __TEE_ALG_MODE(CIPHER, AES, CTR);
	case TEE_ALG_AES_CTS:
		return __TEE_ALG_MODE(CIPHER, AES, CTS);
	case TEE_ALG_AES_XTS:
		return __TEE_ALG_MODE(CIPHER, AES, XTS);
	case TEE_ALG_DES_ECB_NOPAD:
		return __TEE_ALG_MODE(CIPHER, DES, ECB_NOPAD);
	case TEE_ALG_DES_CBC_NOPAD:
	case TEE_ALG_DES_CBC_PKCS5:
		return __TEE_ALG_MODE(CIPHER, DES, CBC_NOPAD);
	case TEE_ALG_DES3_ECB_NOPAD:
		return __TEE_ALG_MODE(CIPHER, DES3, ECB_NOPAD);
	case TEE_ALG_DES3_CBC_NOPAD:
	case TEE_ALG_DES3_CBC_PKCS5:
		return __TEE_ALG_MODE(CIPHER, DES3, CBC_NOPAD);
	case TEE_ALG_SM4_ECB_NOPAD:
	case TEE_ALG_SM4_ECB_PKCS5:
		return __TEE_ALG_MODE(CIPHER, SM4, ECB_NOPAD);
	case TEE_ALG_SM4_CBC_NOPAD:
	case TEE_ALG_SM4_CBC_PKCS5:
		return __TEE_ALG_MODE(CIPHER, SM4, CBC_NOPAD);
	case TEE_ALG_SM4_CTR:
		return __TEE_ALG_MODE(CIPHER, SM4, CTR);
	case TEE_ALG_SM4_XTS:
		return __TEE_ALG_MODE(CIPHER, SM4, XTS);
	case TEE_ALG_CHACHA20:
		return __TEE_ALG(CIPHER, CHACHA20);
	/* MAC */
	case TEE_ALG_HMAC_MD5:
		return __TEE_ALG(MAC, MD5);
	case TEE_ALG_HMAC_SHA1:
		return __TEE_ALG(MAC, SHA1);
	case TEE_ALG_HMAC_SHA224:
		return __TEE_ALG(MAC, SHA224);
	case TEE_ALG_HMAC_SHA256:
		return __TEE_ALG(MAC, SHA256);
	case TEE_ALG_HMAC_SHA384:
		return __TEE_ALG(MAC, SHA384);
	case TEE_ALG_HMAC_SHA512:
		return __TEE_ALG(MAC, SHA512);
	case TEE_ALG_HMAC_SM3:
		return __TEE_ALG(MAC, SM3);
	case TEE_ALG_HMAC_SHA3_224:
		return __TEE_ALG(MAC, SHA3_224);
	case TEE_ALG_HMAC_SHA3_256:
		return __TEE_ALG(MAC, SHA3_256);
	case TEE_ALG_HMAC_SHA3_384:
		return __TEE_ALG(MAC, SHA3_384);
	case TEE_ALG_HMAC_SHA3_512:
		return __TEE_ALG(MAC, SHA3_512);
	case TEE_ALG_AES_CBC_MAC_NOPAD:
		return __TEE_ALG_MODE(MAC, AES, CBC_NOPAD);
	case TEE_ALG_AES_CBC_MAC_PKCS5:
		return __TEE_ALG_MODE(MAC, AES, CBC_MAC_PKCS5);
	case TEE_ALG_AES_CMAC:
		return __TEE_ALG_MODE(MAC, AES, CMAC);
	case TEE_ALG_DES_CBC_MAC_NOPAD:
		return __TEE_ALG_MODE(MAC, DES, CBC_NOPAD);
	case TEE_ALG_DES_CBC_MAC_PKCS5:
		return __TEE_ALG_MODE(MAC, DES, CBC_MAC_PKCS5);
	case TEE_ALG_DES3_CBC_MAC_NOPAD:
		return __TEE_ALG_MODE(MAC, DES3, CBC_NOPAD);
	case TEE_ALG_DES3_CBC_MAC_PKCS5:
		return __TEE_ALG_MODE(MAC, DES3, CBC_MAC_PKCS5);
	case TEE_ALG_DES3_CMAC:
		return __TEE_ALG_MODE(MAC, DES3, CMAC);
	case TEE_ALG_POLY1305:
		return __TEE_ALG(MAC, POLY1305);
	/* Authenticated encryption */
	case TEE_ALG_AES_CCM:
		return __TEE_ALG_MODE(AE, AES, CCM);
	case TEE_ALG_AES_GCM:
		return __TEE_ALG_MODE(AE, AES, GCM);
	case TEE_ALG_CHACHA20_POLY1305:
		return __TEE_ALG(AE, CHACHA20);
	/* Digest */
	case TEE_ALG_MD5:
		return __TEE_ALG(DIGEST, MD5);
	case TEE_ALG_SHA1:
		return __TEE_ALG(DIGEST, SHA1);
	case TEE_ALG_SHA224:
		return __TEE_ALG(DIGEST, SHA224);
	case TEE_ALG_SHA256:
		return __TEE_ALG(DIGEST, SHA256);
	case TEE_ALG_SHA384:
		return __TEE_ALG(DIGEST, SHA384);
	case TEE_ALG_SHA512:
		return __TEE_ALG(DIGEST, SHA512);
	case TEE_ALG_SM3:
		return __TEE_ALG(DIGEST, SM3);
	case TEE_ALG_SHA3_224:
		return __TEE_ALG(DIGEST, SHA3_224);
	case TEE_ALG_SHA3_256:
		return __TEE_ALG(DIGEST, SHA3_256);
	case TEE_ALG_SHA3_384:
		return __TEE_ALG(DIGEST, SHA3_384);
	case TEE_ALG_SHA3_512:
		return __TEE_ALG(DIGEST, SHA3_512);
	case TEE_ALG_MD5SHA1:
		return __TEE_ALG(DIGEST, MD5SHA1);
	case TEE_ALG_SHAKE128:
		return __TEE_ALG(DIGEST, SHAKE128);
	case TEE_ALG_SHAKE256:
		return __TEE_ALG(DIGEST, SHAKE256);
	/* Asymmetric cipher */
	case TEE_ALG_RSA_NOPAD:
	case TEE_ALG_RSAES_PKCS1_V1_5:
		return __TEE_ALG(ASYMMETRIC_CIPHER, RSA);
	case TEE_ALG_RSAES_PKCS1_OAEP_MGF1_SHA1:
		return __TEE_ALG_HASH(ASYMMETRIC_CIPHER, RSA,
				      0, TEE_MAIN_ALGO_SHA1);
	case TEE_ALG_RSAES_PKCS1_OAEP_MGF1_SHA224:
		return __TEE_ALG_HASH(ASYMMETRIC_CIPHER, RSA,
				      0, TEE_MAIN_ALGO_SHA224);
	case TEE_ALG_RSAES_PKCS1_OAEP_MGF1_SHA256:
		return __TEE_ALG_HASH(ASYMMETRIC_CIPHER, RSA,
				      0, TEE_MAIN_ALGO_SHA256);
	case TEE_ALG_RSAES_PKCS1_OAEP_MGF1_SHA384:
		return __TEE_ALG_HASH(ASYMMETRIC_CIPHER, RSA,
				      0, TEE_MAIN_ALGO_SHA384);
	case TEE_ALG_RSAES_PKCS1_OAEP_MGF1_SHA512:
		return __TEE_ALG_HASH(ASYMMETRIC_CIPHER, RSA,
				      0, TEE_MAIN_ALGO_SHA512);
	case TEE_ALG_RSAES_PKCS1_OAEP_MGF1_SHA3_224:
		return __TEE_ALG_HASH(ASYMMETRIC_CIPHER, RSA,
				      0, TEE_MAIN_ALGO_SHA3_224);
	case TEE_ALG_RSAES_PKCS1_OAEP_MGF1_SHA3_256:
		return __TEE_ALG_HASH(ASYMMETRIC_CIPHER, RSA,
				      0, TEE_MAIN_ALGO_SHA3_256);
	case TEE_ALG_RSAES_PKCS1_OAEP_MGF1_SHA3_384:
		return __TEE_ALG_HASH(ASYMMETRIC_CIPHER, RSA,
				      0, TEE_MAIN_ALGO_SHA3_384);
	case TEE_ALG_RSAES_PKCS1_OAEP_MGF1_SHA3_512:
		return __TEE_ALG_HASH(ASYMMETRIC_CIPHER, RSA,
				      0, TEE_MAIN_ALGO_SHA3_512);
	case TEE_ALG_RSAES_PKCS1_OAEP_MGF1_MD5:
		return __TEE_ALG_HASH(ASYMMETRIC_CIPHER, RSA,
				      0, TEE_MAIN_ALGO_MD5);
	case TEE_ALG_SM2_PKE:
		return __TEE_ALG(ASYMMETRIC_CIPHER, SM2_PKE);
	/* Asymmetric signature */
	case TEE_ALG_RSASSA_PKCS1_V1_5_MD5:
		return __TEE_ALG_HASH(ASYMMETRIC_SIGNATURE, RSA,
				      TEE_MAIN_ALGO_MD5, 0);
	case TEE_ALG_RSASSA_PKCS1_V1_5_SHA1:
		return __TEE_ALG_HASH(ASYMMETRIC_SIGNATURE, RSA,
				      TEE_MAIN_ALGO_SHA1, 0);
	case TEE_ALG_RSASSA_PKCS1_V1_5_SHA224:
		return __TEE_ALG_HASH(ASYMMETRIC_SIGNATURE, RSA,
				      TEE_MAIN_ALGO_SHA224, 0);
	case TEE_ALG_RSASSA_PKCS1_V1_5_SHA256:
		return __TEE_ALG_HASH(ASYMMETRIC_SIGNATURE, RSA,
				      TEE_MAIN_ALGO_SHA256, 0);
	case TEE_ALG_RSASSA_PKCS1_V1_5_SHA384:
		return __TEE_ALG_HASH(ASYMMETRIC_SIGNATURE, RSA,
				      TEE_MAIN_ALGO_SHA384, 0);
	case TEE_ALG_RSASSA_PKCS1_V1_5_SHA512:
		return __TEE_ALG_HASH(ASYMMETRIC_SIGNATURE, RSA,
				      TEE_MAIN_ALGO_SHA512, 0);
	case TEE_ALG_RSASSA_PKCS1_V1_5_SHA3_224:
		return __TEE_ALG_HASH(ASYMMETRIC_SIGNATURE, RSA,
				      TEE_MAIN_ALGO_SHA3_224, 0);
	case TEE_ALG_RSASSA_PKCS1_V1_5_SHA3_256:
		return __TEE_ALG_HASH(ASYMMETRIC_SIGNATURE, RSA,
				      TEE_MAIN_ALGO_SHA3_256, 0);
	case TEE_ALG_RSASSA_PKCS1_V1_5_SHA3_384:
		return __TEE_ALG_HASH(ASYMMETRIC_SIGNATURE, RSA,
				      TEE_MAIN_ALGO_SHA3_384, 0);
	case TEE_ALG_RSASSA_PKCS1_V1_5_SHA3_512:
		return __TEE_ALG_HASH(ASYMMETRIC_SIGNATURE, RSA,
				      TEE_MAIN_ALGO_SHA3_512, 0);
	case TEE_ALG_RSASSA_PKCS1_V1_5_MD5SHA1:
		return __TEE_ALG_HASH(ASYMMETRIC_SIGNATURE, RSA,
				      TEE_MAIN_ALGO_MD5SHA1, 0);
	case TEE_ALG_RSASSA_PKCS1_PSS_MGF1_SHA1:
		return __TEE_ALG_RSA_PSS(TEE_MAIN_ALGO_SHA1,
					 TEE_MAIN_ALGO_SHA1);
	case TEE_ALG_RSASSA_PKCS1_PSS_MGF1_SHA224:
		return __TEE_ALG_RSA_PSS(TEE_MAIN_ALGO_SHA224,
					 TEE_MAIN_ALGO_SHA224);
	case TEE_ALG_RSASSA_PKCS1_PSS_MGF1_SHA256:
		return __TEE_ALG_RSA_PSS(TEE_MAIN_ALGO_SHA256,
					 TEE_MAIN_ALGO_SHA256);
	case TEE_ALG_RSASSA_PKCS1_PSS_MGF1_SHA384:
		return __TEE_ALG_RSA_PSS(TEE_MAIN_ALGO_SHA384,
					 TEE_MAIN_ALGO_SHA384);
	case TEE_ALG_RSASSA_PKCS1_PSS_MGF1_SHA512:
		return __TEE_ALG_RSA_PSS(TEE_MAIN_ALGO_SHA512,
					 TEE_MAIN_ALGO_SHA512);
	case TEE_ALG_RSASSA_PKCS1_PSS_MGF1_SHA3_224:
		return __TEE_ALG_RSA_PSS(TEE_MAIN_ALGO_SHA3_224,
					 TEE_MAIN_ALGO_SHA3_224);
	case TEE_ALG_RSASSA_PKCS1_PSS_MGF1_SHA3_256:
		return __TEE_ALG_RSA_PSS(TEE_MAIN_ALGO_SHA3_256,
					 TEE_MAIN_ALGO_SHA3_256);
	case TEE_ALG_RSASSA_PKCS1_PSS_MGF1_SHA3_384:
		return __TEE_ALG_RSA_PSS(TEE_MAIN_ALGO_SHA3_384,
					 TEE_MAIN_ALGO_SHA3_384);
	case TEE_ALG_RSASSA_PKCS1_PSS_MGF1_SHA3_512:
		return __TEE_ALG_RSA_PSS(TEE_MAIN_ALGO_SHA3_512,
					 TEE_MAIN_ALGO_SHA3_512);
	case TEE_ALG_RSASSA_PKCS1_V1_5:
		return __TEE_ALG(ASYMMETRIC_SIGNATURE, RSA);
	case TEE_ALG_RSASSA_PKCS1_PSS_MGF1_MD5:
		return __TEE_ALG_RSA_PSS(TEE_MAIN_ALGO_MD5,
					 TEE_MAIN_ALGO_MD5);
	case TEE_ALG_DSA_SHA1:
		return __TEE_ALG_HASH(ASYMMETRIC_SIGNATURE, DSA,
				      TEE_MAIN_ALGO_SHA1, 0);
	case TEE_ALG_DSA_SHA224:
		return __TEE_ALG_HASH(ASYMMETRIC_SIGNATURE, DSA,
				      TEE_MAIN_ALGO_SHA224, 0);
	case TEE_ALG_DSA_SHA256:
		return __TEE_ALG_HASH(ASYMMETRIC_SIGNATURE, DSA,
				      TEE_MAIN_ALGO_SHA256, 0);
	case TEE_ALG_DSA_SHA3_224:
		return __TEE_ALG_HASH(ASYMMETRIC_SIGNATURE, DSA,
				      TEE_MAIN_ALGO_SHA3_224, 0);
	case TEE_ALG_DSA_SHA3_256:
		return __TEE_ALG_HASH(ASYMMETRIC_SIGNATURE, DSA,
				      TEE_MAIN_ALGO_SHA3_256, 0);
	case TEE_ALG_DSA_SHA3_384:
		return __TEE_ALG_HASH(ASYMMETRIC_SIGNATURE, DSA,
				      TEE_MAIN_ALGO_SHA3_384, 0);
	case TEE_ALG_DSA_SHA3_512:
		return __TEE_ALG_HASH(ASYMMETRIC_SIGNATURE, DSA,
				      TEE_MAIN_ALGO_SHA3_512, 0);
	case TEE_ALG_ECDSA_SHA1:
		return __TEE_ALG_HASH(ASYMMETRIC_SIGNATURE, ECDSA,
				      TEE_MAIN_ALGO_SHA1, 0);
	case TEE_ALG_ECDSA_SHA224:
		return __TEE_ALG_HASH(ASYMMETRIC_SIGNATURE, ECDSA,
				      TEE_MAIN_ALGO_SHA224, 0);
	case TEE_ALG_ECDSA_SHA256:
		return __TEE_ALG_HASH(ASYMMETRIC_SIGNATURE, ECDSA,
				      TEE_MAIN_ALGO_SHA256, 0);
	case TEE_ALG_ECDSA_SHA384:
		return __TEE_ALG_HASH(ASYMMETRIC_SIGNATURE, ECDSA,
				      TEE_MAIN_ALGO_SHA384, 0);
	case TEE_ALG_ECDSA_SHA512:
		return __TEE_ALG_HASH(ASYMMETRIC_SIGNATURE, ECDSA,
				      TEE_MAIN_ALGO_SHA512, 0);
	case TEE_ALG_ECDSA_SHA3_224:
		return __TEE_ALG_HASH(ASYMMETRIC_SIGNATURE, ECDSA,
				      TEE_MAIN_ALGO_SHA3_224, 0);
	case TEE_ALG_ECDSA_SHA3_256:
		return __TEE_ALG_HASH(ASYMMETRIC_SIGNATURE, ECDSA,
				      TEE_MAIN_ALGO_SHA3_256, 0);
	case TEE_ALG_ECDSA_SHA3_384:
		return __TEE_ALG_HASH(ASYMMETRIC_SIGNATURE, ECDSA,
				      TEE_MAIN_ALGO_SHA3_384, 0);
	case TEE_ALG_ECDSA_SHA3_512:
		return __TEE_ALG_HASH(ASYMMETRIC_SIGNATURE, ECDSA,
				      TEE_MAIN_ALGO_SHA3_512, 0);
	/*
	 * The identifiers of v1.1 tied to a NIST curve, still accepted: the
	 * core translates them to the ECDSA of the hash their bits 15:12
	 * gave, P-192 to SHA-1 and so on.
	 */
	case __OPTEE_ALG_ECDSA_P192:
		return __TEE_ALG_HASH(ASYMMETRIC_SIGNATURE, ECDSA,
				      TEE_MAIN_ALGO_SHA1, 0);
	case __OPTEE_ALG_ECDSA_P224:
		return __TEE_ALG_HASH(ASYMMETRIC_SIGNATURE, ECDSA,
				      TEE_MAIN_ALGO_SHA224, 0);
	case __OPTEE_ALG_ECDSA_P256:
		return __TEE_ALG_HASH(ASYMMETRIC_SIGNATURE, ECDSA,
				      TEE_MAIN_ALGO_SHA256, 0);
	case __OPTEE_ALG_ECDSA_P384:
		return __TEE_ALG_HASH(ASYMMETRIC_SIGNATURE, ECDSA,
				      TEE_MAIN_ALGO_SHA384, 0);
	case __OPTEE_ALG_ECDSA_P521:
		return __TEE_ALG_HASH(ASYMMETRIC_SIGNATURE, ECDSA,
				      TEE_MAIN_ALGO_SHA512, 0);
	case TEE_ALG_ED25519:
		return __TEE_ALG(ASYMMETRIC_SIGNATURE, ED25519);
	case TEE_ALG_SM2_DSA_SM3:
		return __TEE_ALG_HASH(ASYMMETRIC_SIGNATURE, SM2_DSA_SM3,
				      TEE_MAIN_ALGO_SM3, 0);
	case TEE_ALG_ED448:
		return __TEE_ALG(ASYMMETRIC_SIGNATURE, ED448);
	case TEE_ALG_SLHDSA:
		return __TEE_ALG(ASYMMETRIC_SIGNATURE, SLHDSA);
	case TEE_ALG_MLDSA:
		return __TEE_ALG(ASYMMETRIC_SIGNATURE, MLDSA);
	/* Key derivation */
	case TEE_ALG_DH_DERIVE_SHARED_SECRET:
		return __TEE_ALG(KEY_DERIVATION, DH);
	case TEE_ALG_ECDH_DERIVE_SHARED_SECRET:
	/* The identifiers of v1.1 tied to a NIST curve, still accepted */
	case __OPTEE_ALG_ECDH_P192:
	case __OPTEE_ALG_ECDH_P224:
	case __OPTEE_ALG_ECDH_P256:
	case __OPTEE_ALG_ECDH_P384:
	case __OPTEE_ALG_ECDH_P521:
		return __TEE_ALG(KEY_DERIVATION, ECDH);
	case TEE_ALG_X25519:
		return __TEE_ALG(KEY_DERIVATION, X25519);
	case TEE_ALG_SM2_KEP:
		return __TEE_ALG(KEY_DERIVATION, SM2_KEP);
	case TEE_ALG_X448:
		return __TEE_ALG(KEY_DERIVATION, X448);
	case TEE_ALG_HKDF:
		return __TEE_ALG(KEY_DERIVATION, HKDF);
	case TEE_ALG_HKDF_MD5_DERIVE_KEY:
		return __TEE_ALG_HASH(KEY_DERIVATION, HKDF,
				      TEE_MAIN_ALGO_MD5, 0);
	case TEE_ALG_HKDF_SHA1_DERIVE_KEY:
		return __TEE_ALG_HASH(KEY_DERIVATION, HKDF,
				      TEE_MAIN_ALGO_SHA1, 0);
	case TEE_ALG_HKDF_SHA224_DERIVE_KEY:
		return __TEE_ALG_HASH(KEY_DERIVATION, HKDF,
				      TEE_MAIN_ALGO_SHA224, 0);
	case TEE_ALG_HKDF_SHA256_DERIVE_KEY:
		return __TEE_ALG_HASH(KEY_DERIVATION, HKDF,
				      TEE_MAIN_ALGO_SHA256, 0);
	case TEE_ALG_HKDF_SHA384_DERIVE_KEY:
		return __TEE_ALG_HASH(KEY_DERIVATION, HKDF,
				      TEE_MAIN_ALGO_SHA384, 0);
	case TEE_ALG_HKDF_SHA512_DERIVE_KEY:
		return __TEE_ALG_HASH(KEY_DERIVATION, HKDF,
				      TEE_MAIN_ALGO_SHA512, 0);
	case TEE_ALG_CONCAT_KDF_SHA1_DERIVE_KEY:
		return __TEE_ALG_HASH(KEY_DERIVATION, CONCAT_KDF,
				      TEE_MAIN_ALGO_SHA1, 0);
	case TEE_ALG_CONCAT_KDF_SHA224_DERIVE_KEY:
		return __TEE_ALG_HASH(KEY_DERIVATION, CONCAT_KDF,
				      TEE_MAIN_ALGO_SHA224, 0);
	case TEE_ALG_CONCAT_KDF_SHA256_DERIVE_KEY:
		return __TEE_ALG_HASH(KEY_DERIVATION, CONCAT_KDF,
				      TEE_MAIN_ALGO_SHA256, 0);
	case TEE_ALG_CONCAT_KDF_SHA384_DERIVE_KEY:
		return __TEE_ALG_HASH(KEY_DERIVATION, CONCAT_KDF,
				      TEE_MAIN_ALGO_SHA384, 0);
	case TEE_ALG_CONCAT_KDF_SHA512_DERIVE_KEY:
		return __TEE_ALG_HASH(KEY_DERIVATION, CONCAT_KDF,
				      TEE_MAIN_ALGO_SHA512, 0);
	case TEE_ALG_PBKDF2_HMAC_SHA1_DERIVE_KEY:
		return __TEE_ALG_HASH(KEY_DERIVATION, PBKDF2,
				      TEE_MAIN_ALGO_SHA1, 0);
	case TEE_ALG_PBKDF2_HMAC_SHA224_DERIVE_KEY:
		return __TEE_ALG_HASH(KEY_DERIVATION, PBKDF2,
				      TEE_MAIN_ALGO_SHA224, 0);
	case TEE_ALG_PBKDF2_HMAC_SHA256_DERIVE_KEY:
		return __TEE_ALG_HASH(KEY_DERIVATION, PBKDF2,
				      TEE_MAIN_ALGO_SHA256, 0);
	case TEE_ALG_PBKDF2_HMAC_SHA384_DERIVE_KEY:
		return __TEE_ALG_HASH(KEY_DERIVATION, PBKDF2,
				      TEE_MAIN_ALGO_SHA384, 0);
	case TEE_ALG_PBKDF2_HMAC_SHA512_DERIVE_KEY:
		return __TEE_ALG_HASH(KEY_DERIVATION, PBKDF2,
				      TEE_MAIN_ALGO_SHA512, 0);
	case TEE_ALG_PBKDF2_HMAC_SM3_DERIVE_KEY:
		return __TEE_ALG_HASH(KEY_DERIVATION, PBKDF2,
				      TEE_MAIN_ALGO_SM3, 0);
	/* Key encapsulation */
	case TEE_ALG_MLKEM:
		return __TEE_ALG(ENCAPSULATE, MLKEM);
	default:
		return 0;
	}
}

static inline uint32_t __tee_alg_get_class(uint32_t algo)
{
	return __tee_alg_desc(algo) >> 28;
}

#define TEE_ALG_GET_CLASS(algo) __tee_alg_get_class(algo)

static inline uint32_t __tee_alg_get_main_alg(uint32_t algo)
{
	return (__tee_alg_desc(algo) >> 16) & 0xff;
}

#define TEE_ALG_GET_MAIN_ALG(algo) __tee_alg_get_main_alg(algo)

static inline uint32_t __tee_alg_get_chain_mode(uint32_t algo)
{
	return (__tee_alg_desc(algo) >> 12) & 0xf;
}

#define TEE_ALG_GET_CHAIN_MODE(algo) __tee_alg_get_chain_mode(algo)

static inline uint32_t __tee_alg_get_digest_hash(uint32_t algo)
{
	return (__tee_alg_desc(algo) >> 8) & 0xf;
}

#define TEE_ALG_GET_DIGEST_HASH(algo) __tee_alg_get_digest_hash(algo)

static inline uint32_t __tee_alg_get_internal_hash(uint32_t algo)
{
	return (__tee_alg_desc(algo) >> 4) & 0xf;
}

#define TEE_ALG_GET_INTERNAL_HASH(algo) __tee_alg_get_internal_hash(algo)

static inline uint32_t __tee_alg_get_key_type(uint32_t algo, bool with_priv)
{
	uint32_t key_type = 0xA0000000 |  TEE_ALG_GET_MAIN_ALG(algo);

	/* Not derived from the identifier, see GP v1.4 Table 6-4a */
	if (algo == TEE_ALG_HKDF)
		return TEE_TYPE_HKDF;

	if (with_priv)
		key_type |= 0x01000000;

	return key_type;
}

#define TEE_ALG_GET_KEY_TYPE(algo, with_private_key) \
	__tee_alg_get_key_type(algo, with_private_key)

/*
 * GP TEE Internal Core API v1.4 assigns the ML-DSA and ML-KEM keys, the
 * ML-KEM seed and the SLH-DSA public seed IDs that have TEE_ATTR_FLAG_VALUE
 * set although they hold binary data, and TEE_ATTR_FLAG_PUBLIC set on the
 * ML-DSA and ML-KEM private values and the ML-KEM seed although the
 * specification lists them as protected. The SLH-DSA root, half of the
 * public key, is listed as protected and has TEE_ATTR_FLAG_PUBLIC clear:
 * OP-TEE treats it as public. Use these helpers instead of testing the
 * flags directly.
 */
static inline bool __tee_attr_is_value(uint32_t attr_id)
{
	switch (attr_id) {
	case TEE_ATTR_MLDSA_PUBLIC_VALUE:
	case TEE_ATTR_MLDSA_PRIVATE_VALUE:
	case TEE_ATTR_MLKEM_PUBLIC_VALUE:
	case TEE_ATTR_MLKEM_PRIVATE_VALUE:
	case TEE_ATTR_MLKEM_SEED:
	case TEE_ATTR_SLHDSA_PUBLIC_SEED:
		return false;
	default:
		return attr_id & TEE_ATTR_FLAG_VALUE;
	}
}

static inline bool __tee_attr_is_public(uint32_t attr_id)
{
	switch (attr_id) {
	case TEE_ATTR_MLDSA_PRIVATE_VALUE:
	case TEE_ATTR_MLKEM_PRIVATE_VALUE:
	case TEE_ATTR_MLKEM_SEED:
		return false;
	case TEE_ATTR_SLHDSA_ROOT:
		return true;
	default:
		return attr_id & TEE_ATTR_FLAG_PUBLIC;
	}
}

#define TEE_ATTR_IS_VALUE(attr_id)	__tee_attr_is_value(attr_id)
#define TEE_ATTR_IS_PUBLIC(attr_id)	__tee_attr_is_public(attr_id)

static inline uint32_t __tee_alg_hash_algo(uint32_t main_hash)
{
	if (main_hash == __TEE_MAIN_HASH_SM3)
		return TEE_ALG_SM3;

	return (TEE_OPERATION_DIGEST << 28) | main_hash;
}

	/* Return hash algorithm based on main hash */
#define TEE_ALG_HASH_ALGO(main_hash) __tee_alg_hash_algo(main_hash)

	/* Extract internal hash and return hash algorithm */
#define TEE_INTERNAL_HASH_TO_ALGO(algo) \
                TEE_ALG_HASH_ALGO(TEE_ALG_GET_INTERNAL_HASH(algo))

	/* Extract digest hash and return hash algorithm */
#define TEE_DIGEST_HASH_TO_ALGO(algo) \
                TEE_ALG_HASH_ALGO(TEE_ALG_GET_DIGEST_HASH(algo))

/* Return HMAC algorithm based on main hash */
#define TEE_ALG_HMAC_ALGO(main_hash) \
	(TEE_OPERATION_MAC << 28 | (main_hash))

#define TEE_AES_BLOCK_SIZE  16UL
#define TEE_DES_BLOCK_SIZE  8UL
#define TEE_SM4_BLOCK_SIZE  16UL

/* RFC 8439 sizes */
#define TEE_CHACHA20_POLY1305_KEY_SIZE	32UL
#define TEE_CHACHA20_POLY1305_NONCE_SIZE	12UL
#define TEE_POLY1305_KEY_SIZE	32UL
#define TEE_POLY1305_TAG_SIZE	16UL

#define TEE_AES_MAX_KEY_SIZE    32UL

	/* SHA-512 */
#ifndef TEE_MD5_HASH_SIZE
typedef enum {
	TEE_MD5_HASH_SIZE = 16,
	TEE_SHA1_HASH_SIZE = 20,
	TEE_SHA224_HASH_SIZE = 28,
	TEE_SHA256_HASH_SIZE = 32,
	TEE_SM3_HASH_SIZE = 32,
	TEE_SHA384_HASH_SIZE = 48,
	TEE_SHA512_HASH_SIZE = 64,
	TEE_MD5SHA1_HASH_SIZE = (TEE_MD5_HASH_SIZE + TEE_SHA1_HASH_SIZE),
	TEE_MAX_HASH_SIZE = 64,
} t_hash_size;
#endif

#define TEE_MAC_SIZE_AES_CBC_MAC_NOPAD
#define TEE_MAC_SIZE_AES_CBC_MAC_PKCS5
#define TEE_MAC_SIZE_AES_CMAC
#define TEE_MAC_SIZE_DES_CBC_MAC_PKCS5

static inline size_t __tee_alg_get_digest_size(uint32_t algo)
{
	switch (algo) {
	case TEE_ALG_MD5:
	case TEE_ALG_HMAC_MD5:
		return TEE_MD5_HASH_SIZE;
	case TEE_ALG_SHA1:
	case TEE_ALG_HMAC_SHA1:
	case TEE_ALG_DSA_SHA1:
	case TEE_ALG_ECDSA_SHA1:
		return TEE_SHA1_HASH_SIZE;
	case TEE_ALG_SHA224:
	case TEE_ALG_SHA3_224:
	case TEE_ALG_HMAC_SHA224:
	case TEE_ALG_HMAC_SHA3_224:
	case TEE_ALG_DSA_SHA224:
	case TEE_ALG_ECDSA_SHA224:
		return TEE_SHA224_HASH_SIZE;
	case TEE_ALG_SHA256:
	case TEE_ALG_SHA3_256:
	case TEE_ALG_HMAC_SHA256:
	case TEE_ALG_HMAC_SHA3_256:
	case TEE_ALG_DSA_SHA256:
	case TEE_ALG_ECDSA_SHA256:
		return TEE_SHA256_HASH_SIZE;
	case TEE_ALG_SHA384:
	case TEE_ALG_SHA3_384:
	case TEE_ALG_HMAC_SHA384:
	case TEE_ALG_HMAC_SHA3_384:
	case TEE_ALG_ECDSA_SHA384:
		return TEE_SHA384_HASH_SIZE;
	case TEE_ALG_SHA512:
	case TEE_ALG_SHA3_512:
	case TEE_ALG_HMAC_SHA512:
	case TEE_ALG_HMAC_SHA3_512:
	case TEE_ALG_ECDSA_SHA512:
		return TEE_SHA512_HASH_SIZE;
	case TEE_ALG_SM3:
	case TEE_ALG_HMAC_SM3:
		return TEE_SM3_HASH_SIZE;
	case TEE_ALG_AES_CBC_MAC_NOPAD:
	case TEE_ALG_AES_CBC_MAC_PKCS5:
	case TEE_ALG_AES_CMAC:
		return TEE_AES_BLOCK_SIZE;
	case TEE_ALG_DES_CBC_MAC_NOPAD:
	case TEE_ALG_DES_CBC_MAC_PKCS5:
	case TEE_ALG_DES3_CBC_MAC_NOPAD:
	case TEE_ALG_DES3_CBC_MAC_PKCS5:
	case TEE_ALG_DES3_CMAC:
		return TEE_DES_BLOCK_SIZE;
	case TEE_ALG_POLY1305:
		return TEE_POLY1305_TAG_SIZE;
	default:
		return 0;
	}
}

	/* Return algorithm digest size */
#define TEE_ALG_GET_DIGEST_SIZE(algo) __tee_alg_get_digest_size(algo)

/*
 * Bit indicating that the attribute is a value attribute
 * See TEE Internal API specificaion v1.0 table 6-12 "Partial Structure of
 * Attribute Identifier"
 */


#ifdef __compiler_bswap64
#define TEE_U64_BSWAP(x) __compiler_bswap64((x))
#else
#define TEE_U64_BSWAP(x) ((uint64_t)( \
        (((uint64_t)(x) & UINT64_C(0xff00000000000000ULL)) >> 56) | \
        (((uint64_t)(x) & UINT64_C(0x00ff000000000000ULL)) >> 40) | \
        (((uint64_t)(x) & UINT64_C(0x0000ff0000000000ULL)) >> 24) | \
        (((uint64_t)(x) & UINT64_C(0x000000ff00000000ULL)) >>  8) | \
        (((uint64_t)(x) & UINT64_C(0x00000000ff000000ULL)) <<  8) | \
        (((uint64_t)(x) & UINT64_C(0x0000000000ff0000ULL)) << 24) | \
        (((uint64_t)(x) & UINT64_C(0x000000000000ff00ULL)) << 40) | \
        (((uint64_t)(x) & UINT64_C(0x00000000000000ffULL)) << 56)))
#endif

#ifdef __compiler_bswap32
#define TEE_U32_BSWAP(x) __compiler_bswap32((x))
#else
#define TEE_U32_BSWAP(x) ((uint32_t)( \
        (((uint32_t)(x) & UINT32_C(0xff000000)) >> 24) | \
        (((uint32_t)(x) & UINT32_C(0x00ff0000)) >>  8) | \
        (((uint32_t)(x) & UINT32_C(0x0000ff00)) <<  8) | \
        (((uint32_t)(x) & UINT32_C(0x000000ff)) << 24)))
#endif

#ifdef __compiler_bswap16
#define TEE_U16_BSWAP(x) __compiler_bswap16((x))
#else
#define TEE_U16_BSWAP(x) ((uint16_t)( \
        (((uint16_t)(x) & UINT16_C(0xff00)) >> 8) | \
        (((uint16_t)(x) & UINT16_C(0x00ff)) << 8)))
#endif

/* If we we're on a big endian platform we'll have to update these */
#define TEE_U64_FROM_LITTLE_ENDIAN(x)  ((uint64_t)(x))
#define TEE_U32_FROM_LITTLE_ENDIAN(x)  ((uint32_t)(x))
#define TEE_U16_FROM_LITTLE_ENDIAN(x)  ((uint16_t)(x))
#define TEE_U64_TO_LITTLE_ENDIAN(x)    ((uint64_t)(x))
#define TEE_U32_TO_LITTLE_ENDIAN(x)    ((uint32_t)(x))
#define TEE_U16_TO_LITTLE_ENDIAN(x)    ((uint16_t)(x))
#define TEE_U64_FROM_BIG_ENDIAN(x)     TEE_U64_BSWAP(x)
#define TEE_U32_FROM_BIG_ENDIAN(x)     TEE_U32_BSWAP(x)
#define TEE_U16_FROM_BIG_ENDIAN(x)     TEE_U16_BSWAP(x)
#define TEE_U64_TO_BIG_ENDIAN(x)       TEE_U64_BSWAP(x)
#define TEE_U32_TO_BIG_ENDIAN(x)       TEE_U32_BSWAP(x)
#define TEE_U16_TO_BIG_ENDIAN(x)       TEE_U16_BSWAP(x)

#define TEE_TIME_MILLIS_BASE    1000

#define TEE_TIME_LT(t1, t2)				\
    (((t1).seconds == (t2).seconds) ?			\
        ((t1).millis < (t2).millis) :			\
        ((t1).seconds < (t2).seconds))

#define TEE_TIME_LE(t1, t2)				\
    (((t1).seconds == (t2).seconds) ?			\
        ((t1).millis <= (t2).millis) :			\
        ((t1).seconds <= (t2).seconds))

#define TEE_TIME_ADD(t1, t2, dst) do {                      \
        (dst).seconds = (t1).seconds + (t2).seconds;        \
        (dst).millis = (t1).millis + (t2).millis;           \
        if ((dst).millis >= TEE_TIME_MILLIS_BASE) {         \
            (dst).seconds++;                                \
            (dst).millis -= TEE_TIME_MILLIS_BASE;           \
        }                                                   \
    } while (0)

#define TEE_TIME_SUB(t1, t2, dst) do {                      \
        (dst).seconds = (t1).seconds - (t2).seconds;        \
        if ((t1).millis < (t2).millis) {                    \
            (dst).seconds--;                                \
            (dst).millis = (t1).millis + TEE_TIME_MILLIS_BASE - (t2).millis;\
        } else {                                            \
            (dst).millis = (t1).millis - (t2).millis;       \
        }                                                   \
    } while (0)

/* ------------------------------------------------------------ */
/* OTP mapping                                                  */
/* ------------------------------------------------------------ */
#define HW_UNIQUE_KEY_LENGTH		(CFG_HW_UNIQUE_KEY_LENGTH)

#define UTEE_SE_READER_PRESENT			(1 << 0)
#define UTEE_SE_READER_TEE_ONLY			(1 << 1)
#define UTEE_SE_READER_SELECT_RESPONE_ENABLE	(1 << 2)

#endif /* UTEE_DEFINES_H */
