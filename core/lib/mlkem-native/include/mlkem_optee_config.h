/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * OP-TEE configuration for the vendored mlkem-native library.
 *
 * The files below mlkem/ are an unmodified import of upstream mlkem-native
 * (see scripts/import-pqcp.sh in the PQC-for-OP-TEE work). All OP-TEE
 * specific adaptation is done here through upstream's documented
 * configuration options, so the upstream CBMC and HOL-Light proofs keep
 * applying to the imported code.
 *
 * This file is selected with MLK_CONFIG_FILE and is included by both the
 * library sources (mlkem_all.c) and the API header (mlkem_optee.h).
 */
#ifndef __MLKEM_OPTEE_CONFIG_H
#define __MLKEM_OPTEE_CONFIG_H

/* All three parameter sets in one build, sharing level-independent code */
#define MLK_CONFIG_MULTILEVEL_BUILD
/* Public symbols become mlkem512_*, mlkem768_*, mlkem1024_* */
#define MLK_CONFIG_NAMESPACE_PREFIX mlkem
/*
 * Everything is compiled as a single translation unit (mlkem_all.c), so
 * internal functions are kept static and do not pollute the core namespace.
 */
#define MLK_CONFIG_INTERNAL_API_QUALIFIER static

/*
 * FIPS 140-3 IG 10.3.A pairwise consistency test on generated key pairs.
 */
#if defined(CFG_CRYPTO_MLKEM_KEYGEN_PCT) && CFG_CRYPTO_MLKEM_KEYGEN_PCT
#define MLK_CONFIG_KEYGEN_PCT
#endif

#if !defined(__ASSEMBLER__)
#include <crypto/crypto.h>
#include <malloc.h>
#include <stddef.h>
#include <stdint.h>
#include <string_ext.h>
#include <tee_api_types.h>

/*
 * OP-TEE thread stacks are only a few KiB, so the large intermediate
 * structures (up to ~20 KiB for ML-KEM-1024 decapsulation) are taken from
 * the core heap. Upstream zeroizes the buffers before handing them to
 * MLK_CUSTOM_FREE and copes with a NULL result (MLK_ERR_OUT_OF_MEMORY).
 */
#define MLK_CONFIG_CUSTOM_ALLOC_FREE
#define MLK_CUSTOM_ALLOC(v, T, N) \
	T *(v) = (T *)memalign(MLK_DEFAULT_ALIGN, \
			       MLK_ALIGN_UP(sizeof(T) * (N)))
#define MLK_CUSTOM_FREE(v, T, N) free(v)

#define MLK_CONFIG_CUSTOM_RANDOMBYTES
static inline int mlk_randombytes(uint8_t *ptr, size_t len)
{
	return crypto_rng_read(ptr, len) == TEE_SUCCESS ? 0 : -1;
}

#define MLK_CONFIG_CUSTOM_ZEROIZE
static inline void mlk_zeroize(void *ptr, size_t len)
{
	memzero_explicit(ptr, len);
}
#endif /* !__ASSEMBLER__ */

#endif /* __MLKEM_OPTEE_CONFIG_H */
