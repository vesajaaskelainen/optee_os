/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Post-quantum asymmetric primitives: ML-KEM (FIPS 203).
 *
 * Parameter sets are identified the same way as the key size of the
 * corresponding GlobalPlatform object types (TEE Internal Core API v1.4):
 *   ML-KEM: 512, 768, 1024
 *
 * Key material is held in byte buffers sized for the parameter set by the
 * alloc functions. A private key may carry its FIPS 203/204 seed (the
 * compact form recommended for storage) in addition to the expanded key;
 * has_seed tells whether the seed buffer holds the seed of the key. It is
 * set by key generation and by a successful expansion from the seed.
 *
 * This header has no dependency beyond tee_api_types.h so that the
 * implementation can also be built and verified outside of OP-TEE.
 */
#ifndef __CRYPTO_CRYPTO_PQC_H
#define __CRYPTO_CRYPTO_PQC_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <tee_api_types.h>

struct pqc_buf {
	uint8_t *data;
	size_t len;
};

/* ML-KEM, FIPS 203 */

#define MLKEM_SEED_SIZE		64	/* d || z */
#define MLKEM_SHARED_SECRET_SIZE 32

struct mlkem_keypair {
	uint32_t param_set;
	struct pqc_buf seed;	/* d || z, valid if has_seed */
	bool has_seed;
	struct pqc_buf dk;	/* decapsulation key (expanded) */
	struct pqc_buf ek;	/* encapsulation key */
};

struct mlkem_public_key {
	uint32_t param_set;
	struct pqc_buf ek;
};

/* Sizes in bytes, 0 for an unsupported parameter set */
size_t crypto_mlkem_ek_size(uint32_t param_set);
size_t crypto_mlkem_dk_size(uint32_t param_set);
size_t crypto_mlkem_ct_size(uint32_t param_set);

TEE_Result crypto_acipher_alloc_mlkem_keypair(struct mlkem_keypair *key,
					      uint32_t param_set);
TEE_Result crypto_acipher_alloc_mlkem_public_key(struct mlkem_public_key *key,
						 uint32_t param_set);
void crypto_acipher_free_mlkem_keypair(struct mlkem_keypair *key);
void crypto_acipher_free_mlkem_public_key(struct mlkem_public_key *key);

/* Draw a fresh seed from crypto_rng_read() and expand it */
TEE_Result crypto_acipher_gen_mlkem_key(struct mlkem_keypair *key);
/* Expand key->seed into key->dk and key->ek (ML-KEM.KeyGen_internal) */
TEE_Result crypto_acipher_mlkem_key_from_seed(struct mlkem_keypair *key);
/*
 * Validate an imported key pair: decapsulation key check (FIPS 203 §7.3)
 * and that key->ek is the encapsulation key embedded in key->dk.
 */
TEE_Result crypto_acipher_mlkem_check_keypair(struct mlkem_keypair *key);
/*
 * Set key->ek to the encapsulation key embedded in key->dk, after the checks
 * of crypto_acipher_mlkem_check_keypair()
 */
TEE_Result crypto_acipher_mlkem_derive_public_key(struct mlkem_keypair *key);
/* Encapsulation key check, FIPS 203 §7.2 */
TEE_Result crypto_acipher_mlkem_check_public_key(struct mlkem_public_key *key);

/*
 * ML-KEM.Encaps. @ct_len is in: buffer size, out: ciphertext size.
 * Returns TEE_ERROR_SHORT_BUFFER (with *ct_len updated) if too small, and
 * TEE_ERROR_BAD_PARAMETERS if the encapsulation key fails the §7.2 check.
 */
TEE_Result crypto_acipher_mlkem_encaps(struct mlkem_public_key *key,
				       uint8_t *ct, size_t *ct_len,
				       uint8_t ss[MLKEM_SHARED_SECRET_SIZE]);
/*
 * ML-KEM.Decaps. A ciphertext of the right length always yields a shared
 * secret (implicit rejection); TEE_ERROR_BAD_PARAMETERS is returned only
 * for a ciphertext of the wrong length.
 */
TEE_Result crypto_acipher_mlkem_decaps(struct mlkem_keypair *key,
				       const uint8_t *ct, size_t ct_len,
				       uint8_t ss[MLKEM_SHARED_SECRET_SIZE]);

#endif /* __CRYPTO_CRYPTO_PQC_H */
