/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Post-quantum asymmetric primitives: ML-KEM (FIPS 203), ML-DSA
 * (FIPS 204) and SLH-DSA (FIPS 205).
 *
 * Parameter sets are identified the same way as the key size of the
 * corresponding GlobalPlatform object types (TEE Internal Core API v1.4):
 *   ML-KEM: 512, 768, 1024
 *   ML-DSA: 44, 65, 87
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

/*
 * @len is the size for the parameter set of the key, @cap the size
 * allocated, for the largest parameter set of the object: a key of a
 * smaller set fits in the same object (GP: the size of an object is a
 * maximum)
 */
struct pqc_buf {
	uint8_t *data;
	size_t len;
	size_t cap;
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
/*
 * Make @key one of @param_set, a set not larger than the one it was
 * allocated for: its values are cleared
 */
TEE_Result crypto_mlkem_keypair_set_param_set(struct mlkem_keypair *key,
					      uint32_t param_set);
TEE_Result crypto_mlkem_public_key_set_param_set(struct mlkem_public_key *key,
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

/* ML-DSA, FIPS 204 */

#define MLDSA_SEED_SIZE		32	/* xi */
#define MLDSA_MU_SIZE		64
#define MLDSA_CTX_MAX_SIZE	255

struct mldsa_keypair {
	uint32_t param_set;
	struct pqc_buf seed;	/* xi, valid if has_seed */
	bool has_seed;
	struct pqc_buf sk;	/* private key (expanded encoding) */
	struct pqc_buf pk;	/* public key */
};

struct mldsa_public_key {
	uint32_t param_set;
	struct pqc_buf pk;
};

/* Pre-hash function for HashML-DSA, FIPS 204 §5.4 */
enum mldsa_prehash {
	MLDSA_PREHASH_NONE = 0,		/* pure ML-DSA */
	MLDSA_PREHASH_SHA224,
	MLDSA_PREHASH_SHA256,
	MLDSA_PREHASH_SHA384,
	MLDSA_PREHASH_SHA512,
	MLDSA_PREHASH_SHA512_224,
	MLDSA_PREHASH_SHA512_256,
	MLDSA_PREHASH_SHA3_224,
	MLDSA_PREHASH_SHA3_256,
	MLDSA_PREHASH_SHA3_384,
	MLDSA_PREHASH_SHA3_512,
	MLDSA_PREHASH_SHAKE128,		/* 256-bit output */
	MLDSA_PREHASH_SHAKE256,		/* 512-bit output */
};

struct mldsa_sign_params {
	const uint8_t *ctx;	/* context string, up to 255 bytes */
	size_t ctx_len;
	enum mldsa_prehash prehash;
	/*
	 * The message is the 64-byte mu (FIPS 204 Algorithm 7 line 6)
	 * computed by the caller. Not combinable with ctx or prehash.
	 */
	bool external_mu;
	/* Deterministic variant (rnd = 0) instead of hedged signing */
	bool deterministic;
};

/* Sizes in bytes, 0 for an unsupported parameter set */
size_t crypto_mldsa_pk_size(uint32_t param_set);
size_t crypto_mldsa_sk_size(uint32_t param_set);
size_t crypto_mldsa_sig_size(uint32_t param_set);

TEE_Result crypto_acipher_alloc_mldsa_keypair(struct mldsa_keypair *key,
					      uint32_t param_set);
/* As crypto_mlkem_keypair_set_param_set() */
TEE_Result crypto_mldsa_keypair_set_param_set(struct mldsa_keypair *key,
					      uint32_t param_set);
TEE_Result crypto_mldsa_public_key_set_param_set(struct mldsa_public_key *key,
						 uint32_t param_set);
TEE_Result crypto_acipher_alloc_mldsa_public_key(struct mldsa_public_key *key,
						 uint32_t param_set);
void crypto_acipher_free_mldsa_keypair(struct mldsa_keypair *key);
void crypto_acipher_free_mldsa_public_key(struct mldsa_public_key *key);

/* Draw a fresh seed from crypto_rng_read() and expand it */
TEE_Result crypto_acipher_gen_mldsa_key(struct mldsa_keypair *key);
/* Expand key->seed into key->sk and key->pk (ML-DSA.KeyGen_internal) */
TEE_Result crypto_acipher_mldsa_key_from_seed(struct mldsa_keypair *key);
/* Validate an imported key pair: key->pk must be derivable from key->sk */
TEE_Result crypto_acipher_mldsa_check_keypair(struct mldsa_keypair *key);
/* Compute key->pk from key->sk, with the checks of the function above */
TEE_Result crypto_acipher_mldsa_derive_public_key(struct mldsa_keypair *key);

/*
 * @msg is the message, or for HashML-DSA the digest of the message, or
 * with external_mu the 64-byte mu. @sig_len is in: buffer size, out:
 * signature size.
 */
TEE_Result crypto_acipher_mldsa_sign(struct mldsa_keypair *key,
				     const struct mldsa_sign_params *params,
				     const uint8_t *msg, size_t msg_len,
				     uint8_t *sig, size_t *sig_len);
/* Returns TEE_ERROR_SIGNATURE_INVALID if the signature does not verify */
TEE_Result crypto_acipher_mldsa_verify(struct mldsa_public_key *key,
				       const struct mldsa_sign_params *params,
				       const uint8_t *msg, size_t msg_len,
				       const uint8_t *sig, size_t sig_len);

/* SLH-DSA, FIPS 205 */

/* The 12 parameter sets of FIPS 205 table 2, in its order */
enum slhdsa_param_set {
	SLHDSA_SHA2_128S = 1,
	SLHDSA_SHAKE_128S,
	SLHDSA_SHA2_128F,
	SLHDSA_SHAKE_128F,
	SLHDSA_SHA2_192S,
	SLHDSA_SHAKE_192S,
	SLHDSA_SHA2_192F,
	SLHDSA_SHAKE_192F,
	SLHDSA_SHA2_256S,
	SLHDSA_SHAKE_256S,
	SLHDSA_SHA2_256F,
	SLHDSA_SHAKE_256F,
};

#define SLHDSA_CTX_MAX_SIZE	255
/* Largest public key, 2n with n = 32; the private key is twice it */
#define SLHDSA_MAX_PK_SIZE	64

/*
 * A private key is SK.seed || SK.prf || PK.seed || PK.root (FIPS 205
 * section 9.1), n bytes each; the public key, PK.seed || PK.root, is its
 * second half.
 */
struct slhdsa_keypair {
	uint32_t param_set;	/* enum slhdsa_param_set */
	struct pqc_buf sk;
	struct pqc_buf pk;
};

struct slhdsa_public_key {
	uint32_t param_set;
	struct pqc_buf pk;
};

struct slhdsa_sign_params {
	const uint8_t *ctx;	/* context string, up to 255 bytes */
	size_t ctx_len;
	/* HashSLH-DSA with this hash (FIPS 205 section 10.2), or pure */
	enum mldsa_prehash prehash;
	/* Deterministic variant (opt_rand = PK.seed) instead of hedged */
	bool deterministic;
};

/* Sizes in bytes, 0 for an unsupported parameter set */
size_t crypto_slhdsa_pk_size(uint32_t param_set);
size_t crypto_slhdsa_sk_size(uint32_t param_set);
size_t crypto_slhdsa_sig_size(uint32_t param_set);
/* Security parameter n in bytes: 16, 24 or 32 */
size_t crypto_slhdsa_n(uint32_t param_set);

TEE_Result crypto_acipher_alloc_slhdsa_keypair(struct slhdsa_keypair *key,
					       uint32_t param_set);
/* As crypto_mlkem_keypair_set_param_set() */
TEE_Result crypto_slhdsa_keypair_set_param_set(struct slhdsa_keypair *key,
					       uint32_t param_set);
TEE_Result
crypto_slhdsa_public_key_set_param_set(struct slhdsa_public_key *key,
				       uint32_t param_set);
TEE_Result
crypto_acipher_alloc_slhdsa_public_key(struct slhdsa_public_key *key,
				       uint32_t param_set);
void crypto_acipher_free_slhdsa_keypair(struct slhdsa_keypair *key);
void crypto_acipher_free_slhdsa_public_key(struct slhdsa_public_key *key);

/* Generate a key pair with crypto_rng_read() (slh_keygen) */
TEE_Result crypto_acipher_gen_slhdsa_key(struct slhdsa_keypair *key);
/*
 * Validate an imported key pair: PK.root must be the root of SK.seed and
 * PK.seed (slh_keygen_internal), and key->pk the second half of key->sk
 */
TEE_Result crypto_acipher_slhdsa_check_keypair(struct slhdsa_keypair *key);

/*
 * @msg is the message, or for HashSLH-DSA the digest of the message,
 * computed by the caller as for HashML-DSA. @sig_len is in: buffer size,
 * out: signature size.
 */
TEE_Result crypto_acipher_slhdsa_sign(struct slhdsa_keypair *key,
				      const struct slhdsa_sign_params *params,
				      const uint8_t *msg, size_t msg_len,
				      uint8_t *sig, size_t *sig_len);
/* Returns TEE_ERROR_SIGNATURE_INVALID if the signature does not verify */
TEE_Result crypto_acipher_slhdsa_verify(struct slhdsa_public_key *key,
					const struct slhdsa_sign_params *params,
					const uint8_t *msg, size_t msg_len,
					const uint8_t *sig, size_t sig_len);

#endif /* __CRYPTO_CRYPTO_PQC_H */
