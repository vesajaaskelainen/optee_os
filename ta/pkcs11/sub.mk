# Enable PKCS#11 TA's C_DigestKey support
CFG_PKCS11_TA_ALLOW_DIGEST_KEY ?= y

# Enable PKCS#11 TA's TEE Identity based authentication support
CFG_PKCS11_TA_AUTH_TEE_IDENTITY ?= y

# When enabled, the token offers the ML-DSA mechanisms of PKCS#11 v3.2. This
# needs ML-DSA in the TEE core.
CFG_PKCS11_TA_ML_DSA ?= $(CFG_CRYPTO_MLDSA)

# When enabled, the token offers the SLH-DSA mechanisms of PKCS#11 v3.2.
# This needs SLH-DSA in the TEE core.
CFG_PKCS11_TA_SLH_DSA ?= $(CFG_CRYPTO_SLHDSA)

# When enabled, the token offers the ML-KEM mechanisms of PKCS#11 v3.2 and
# C_EncapsulateKey() / C_DecapsulateKey(). This needs ML-KEM in the TEE core.
CFG_PKCS11_TA_ML_KEM ?= $(CFG_CRYPTO_MLKEM)

# PKCS#11 TA heap size. Token objects in use are held in the heap; the
# default leaves room for a few keys and a certificate chain of the largest
# supported algorithms. It can be lowered for small platforms.
CFG_PKCS11_TA_HEAP_SIZE ?= (128 * 1024)

# Size in bytes of the cache of the attributes of token objects, apart from
# the heap (see ta/pkcs11/src/object_cache.h). The attributes of token
# objects are loaded from secure storage into it and dropped, least
# recently used first, when it is full: the heap then holds, per stored
# object, only its bookkeeping and search index, whatever the size of the
# objects. 0 disables the cache: the attributes of token objects stay in
# the heap while loaded, as before.
CFG_PKCS11_TA_OBJ_CACHE_SIZE ?= (64 * 1024)

# Part of the TA heap kept for the operations (their working buffers, the
# sessions), not counted as room for objects. The rest is the room for the
# metadata of the objects stored (bookkeeping and search index, about
# 0.3 kB per object), which C_GetTokenInfo() reports as the free and total
# memory of the token, and PKCS11_CMD_TOKEN_STATS as the objects left.
# Creating a token object fails with CKR_DEVICE_MEMORY when no room is
# left, so that a full token keeps the reserve for its operations.
CFG_PKCS11_TA_HEAP_RESERVE ?= (48 * 1024)

# Number of token objects whose TEE key object the TA keeps for later
# operations, from the last used. A TEE key object is held in the OP-TEE
# core heap, which all TAs share: from about 0.2 kB (AES-256, Ed25519) and
# 0.4 kB (P-256) to 2.9 kB (RSA-4096) on QEMU arm64. The others are freed
# at the end of each command and built again from the attributes when
# used. ML-DSA and ML-KEM keys are never kept.
CFG_PKCS11_TA_TEE_KEYS_MAX ?= 4

# Defines the number of PKCS11 token implemented by the PKCS11 TA
CFG_PKCS11_TA_TOKEN_COUNT ?= 3

# When enabled, embed support for object checksum value computation
CFG_PKCS11_TA_CHECK_VALUE_ATTRIBUTE ?= y

# When enabled, offer the mechanisms of legacy algorithms, which no new
# design should use: the MD5 digest, HMAC and RSA signature mechanisms
# (CKM_MD5, CKM_MD5_HMAC, CKM_MD5_HMAC_GENERAL, CKM_MD5_RSA_PKCS) and MD5
# as HKDF pseudo-random function. Enable only for existing clients that
# need them.
CFG_PKCS11_TA_LEGACY_CRYPTO ?= n

# When enabled, each search checks the decisions of the search index of the
# token objects against their attributes, and panics on a difference: a
# test configuration, so that the test suite covers the index with objects
# in memory too.
CFG_PKCS11_TA_INDEX_CHECK ?= n

# When enabled, embed support for CKM_RSA_X_509 (a.k.a. Raw RSA) ciphering
# and authentication. The feature can be needed for some TLS v1.2 connections.
# Raw RSA can be unsafe if client uses a weak clear data padding scheme.
CFG_PKCS11_TA_RSA_X_509 ?= n

global-incdirs-y += include
global-incdirs-y += src
subdirs-y += src
