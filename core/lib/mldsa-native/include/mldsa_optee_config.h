/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * OP-TEE configuration for the vendored mldsa-native library.
 *
 * The files below mldsa/ are an unmodified import of upstream mldsa-native
 * (see scripts/import-pqcp.sh in the PQC-for-OP-TEE work). All OP-TEE
 * specific adaptation is done here through upstream's documented
 * configuration options, so the upstream CBMC and HOL-Light proofs keep
 * applying to the imported code.
 *
 * This file is selected with MLD_CONFIG_FILE and is included by both the
 * library sources (mldsa_all.c) and the API header (mldsa_optee.h).
 */
#ifndef __MLDSA_OPTEE_CONFIG_H
#define __MLDSA_OPTEE_CONFIG_H

/* All three parameter sets in one build, sharing level-independent code */
#define MLD_CONFIG_MULTILEVEL_BUILD
/* Public symbols become mldsa44_*, mldsa65_*, mldsa87_* */
#define MLD_CONFIG_NAMESPACE_PREFIX mldsa
/*
 * Everything is compiled as a single translation unit (mldsa_all.c), so
 * internal functions are kept static and do not pollute the core namespace.
 */
#define MLD_CONFIG_INTERNAL_API_QUALIFIER static

/*
 * Trade speed for memory. Without this, ML-DSA-87 signing needs ~107 KiB
 * of working memory, more than the default core heap; with it ~14 KiB.
 */
#if defined(CFG_CRYPTO_MLDSA_REDUCE_RAM) && CFG_CRYPTO_MLDSA_REDUCE_RAM
#define MLD_CONFIG_REDUCE_RAM
#endif

/*
 * FIPS 140-3 IG 10.3.A pairwise consistency test on generated key pairs.
 */
#if defined(CFG_CRYPTO_MLDSA_KEYGEN_PCT) && CFG_CRYPTO_MLDSA_KEYGEN_PCT
#define MLD_CONFIG_KEYGEN_PCT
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
 * structures are taken from the core heap. Upstream zeroizes the buffers
 * before handing them to MLD_CUSTOM_FREE and copes with a NULL result
 * (MLD_ERR_OUT_OF_MEMORY).
 */
#define MLD_CONFIG_CUSTOM_ALLOC_FREE
#define MLD_CUSTOM_ALLOC(v, T, N) \
	T *(v) = (T *)memalign(MLD_DEFAULT_ALIGN, \
			       MLD_ALIGN_UP(sizeof(T) * (N)))
#define MLD_CUSTOM_FREE(v, T, N) free(v)

#define MLD_CONFIG_CUSTOM_RANDOMBYTES
static inline int mld_randombytes(uint8_t *ptr, size_t len)
{
	return crypto_rng_read(ptr, len) == TEE_SUCCESS ? 0 : -1;
}

#define MLD_CONFIG_CUSTOM_ZEROIZE
static inline void mld_zeroize(void *ptr, size_t len)
{
	memzero_explicit(ptr, len);
}
#endif /* !__ASSEMBLER__ */

#endif /* __MLDSA_OPTEE_CONFIG_H */
