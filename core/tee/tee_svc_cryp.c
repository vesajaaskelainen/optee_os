// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2014, STMicroelectronics International N.V.
 * Copyright (c) 2020, 2022-2023 Linaro Limited
 * Copyright (c) 2022, Technology Innovation Institute (TII)
 */

#include <assert.h>
#include <bitstring.h>
#include <compiler.h>
#include <config.h>
#include <crypto/crypto.h>
#include <kernel/tee_ta_manager.h>
#include <kernel/user_access.h>
#include <memtag.h>
#include <mm/vm.h>
#include <stdlib_ext.h>
#include <string_ext.h>
#include <string.h>
#include <sys/queue.h>
#include <tee_api_defines_extensions.h>
#include <tee_api_types.h>
#include <tee/tee_cryp_utl.h>
#include <tee/tee_obj.h>
#include <tee/tee_pobj.h>
#include <tee/tee_svc_cryp.h>
#include <tee/tee_svc_storage.h>
#include <tee/tee_svc.h>
#include <trace.h>
#include <utee_defines.h>
#include <util.h>
#if defined(CFG_CRYPTO_HKDF)
#include <tee/tee_cryp_hkdf.h>
#endif
#if defined(CFG_CRYPTO_CONCAT_KDF)
#include <tee/tee_cryp_concat_kdf.h>
#endif
#if defined(CFG_CRYPTO_PBKDF2)
#include <tee/tee_cryp_pbkdf2.h>
#endif
#if IS_ENABLED(CFG_CRYPTO_DRIVER)
#include <drvcrypt.h>
#include <drvcrypt_acipher.h>
#endif

enum cryp_state {
	CRYP_STATE_INITIALIZED = 0,
	CRYP_STATE_UNINITIALIZED
};

typedef void (*tee_cryp_ctx_finalize_func_t) (void *ctx);
struct tee_cryp_state {
	TAILQ_ENTRY(tee_cryp_state) link;
	uint32_t algo;
	uint32_t mode;
	vaddr_t key1;
	vaddr_t key2;
	void *ctx;
	tee_cryp_ctx_finalize_func_t ctx_finalize;
	enum cryp_state state;
};

struct tee_cryp_obj_secret {
	uint32_t key_size;
	uint32_t alloc_size;

	/*
	 * Pseudo code visualize layout of structure
	 * Next follows data, such as:
	 *	uint8_t data[alloc_size]
	 * key_size must never exceed alloc_size
	 */
};

/*
 * TEE_TYPE_ATTR_OPTIONAL: may be given on populate, independently of other
 * attributes. Which combinations make a valid key is then up to the
 * object type's check, see tee_svc_cryp_obj_populate_type().
 */
#define TEE_TYPE_ATTR_OPTIONAL		BIT(0)
#define TEE_TYPE_ATTR_REQUIRED		BIT(1)
#define TEE_TYPE_ATTR_OPTIONAL_GROUP	BIT(2)
#define TEE_TYPE_ATTR_SIZE_INDICATOR	BIT(3)
#define TEE_TYPE_ATTR_GEN_KEY_OPT	BIT(4)
#define TEE_TYPE_ATTR_GEN_KEY_REQ	BIT(5)
#define TEE_TYPE_ATTR_BIGNUM_MAXBITS	BIT(6)
#define TEE_TYPE_ATTR_BIGNUM_SECRET	BIT(7)

    /* Handle storing of generic secret keys of varying lengths */
#define ATTR_OPS_INDEX_SECRET     0
    /* Convert to/from big-endian byte array and provider-specific bignum */
#define ATTR_OPS_INDEX_BIGNUM     1
    /* Convert to/from value attribute depending on direction */
#define ATTR_OPS_INDEX_VALUE      2
    /* Convert to/from curve25519 attribute depending on direction */
#define ATTR_OPS_INDEX_25519      3
#define ATTR_OPS_INDEX_448       4
    /* Fixed size byte string of a post-quantum key, struct pqc_buf */
#define ATTR_OPS_INDEX_PQC_BUF    5
    /* ML-DSA private value: FIPS 204 seed or expanded private key */
#define ATTR_OPS_INDEX_MLDSA_PRIV 6
    /* ML-DSA expanded private key, stored with the private value */
#define ATTR_OPS_INDEX_MLDSA_SK   7
    /* ML-KEM TEE_ATTR_MLKEM_IS_SEED, backed by mlkem_keypair::has_seed */
#define ATTR_OPS_INDEX_MLKEM_IS_SEED 8
    /* Ed448 keys, 57 bytes */
#define ATTR_OPS_INDEX_ED448     9
    /* SLH-DSA PK.seed and PK.root, the halves of the public key */
#define ATTR_OPS_INDEX_SLHDSA_PK_SEED 10
#define ATTR_OPS_INDEX_SLHDSA_PK_ROOT 11
    /* SLH-DSA hash and optimization, backed by the parameter set */
#define ATTR_OPS_INDEX_SLHDSA_HASH 12
#define ATTR_OPS_INDEX_SLHDSA_OPT 13

    /* Curve25519 key bytes size is always 32 bytes*/
#define KEY_SIZE_BYTES_25519 UL(32)
#define KEY_SIZE_BYTES_448 UL(56)
#define KEY_SIZE_BYTES_ED448 ED448_KEY_SIZE_BYTES
    /* TEE Internal Core API v1.3.1, Table 6-8 */
#define TEE_ED25519_CTX_MAX_LENGTH 255

struct tee_cryp_obj_type_attrs {
	uint32_t attr_id;
	uint16_t flags;
	uint16_t ops_index;
	uint16_t raw_offs;
	uint16_t raw_size;
};

#define RAW_DATA(_x, _y)	\
	.raw_offs = offsetof(_x, _y), .raw_size = MEMBER_SIZE(_x, _y)

static const struct tee_cryp_obj_type_attrs
	tee_cryp_obj_secret_value_attrs[] = {
	{
	.attr_id = TEE_ATTR_SECRET_VALUE,
	.flags = TEE_TYPE_ATTR_REQUIRED | TEE_TYPE_ATTR_SIZE_INDICATOR,
	.ops_index = ATTR_OPS_INDEX_SECRET,
	.raw_offs = 0,
	.raw_size = 0
	},
};

static const struct tee_cryp_obj_type_attrs tee_cryp_obj_rsa_pub_key_attrs[] = {
	{
	.attr_id = TEE_ATTR_RSA_MODULUS,
	.flags = TEE_TYPE_ATTR_REQUIRED | TEE_TYPE_ATTR_SIZE_INDICATOR,
	.ops_index = ATTR_OPS_INDEX_BIGNUM,
	RAW_DATA(struct rsa_public_key, n)
	},

	{
	.attr_id = TEE_ATTR_RSA_PUBLIC_EXPONENT,
	.flags = TEE_TYPE_ATTR_REQUIRED | TEE_TYPE_ATTR_BIGNUM_MAXBITS,
	.ops_index = ATTR_OPS_INDEX_BIGNUM,
	RAW_DATA(struct rsa_public_key, e)
	},
};

static const struct tee_cryp_obj_type_attrs tee_cryp_obj_rsa_keypair_attrs[] = {
	{
	.attr_id = TEE_ATTR_RSA_MODULUS,
	.flags = TEE_TYPE_ATTR_REQUIRED | TEE_TYPE_ATTR_SIZE_INDICATOR,
	.ops_index = ATTR_OPS_INDEX_BIGNUM,
	RAW_DATA(struct rsa_keypair, n)
	},

	{
	.attr_id = TEE_ATTR_RSA_PUBLIC_EXPONENT,
	.flags = TEE_TYPE_ATTR_REQUIRED | TEE_TYPE_ATTR_GEN_KEY_OPT |
		 TEE_TYPE_ATTR_BIGNUM_MAXBITS,
	.ops_index = ATTR_OPS_INDEX_BIGNUM,
	RAW_DATA(struct rsa_keypair, e)
	},

	{
	.attr_id = TEE_ATTR_RSA_PRIVATE_EXPONENT,
	.flags = TEE_TYPE_ATTR_REQUIRED | TEE_TYPE_ATTR_BIGNUM_MAXBITS |
		 TEE_TYPE_ATTR_BIGNUM_SECRET,
	.ops_index = ATTR_OPS_INDEX_BIGNUM,
	RAW_DATA(struct rsa_keypair, d)
	},

	{
	.attr_id = TEE_ATTR_RSA_PRIME1,
	.flags = TEE_TYPE_ATTR_OPTIONAL_GROUP | TEE_TYPE_ATTR_BIGNUM_MAXBITS |
		 TEE_TYPE_ATTR_BIGNUM_SECRET,
	.ops_index = ATTR_OPS_INDEX_BIGNUM,
	RAW_DATA(struct rsa_keypair, p)
	},

	{
	.attr_id = TEE_ATTR_RSA_PRIME2,
	.flags = TEE_TYPE_ATTR_OPTIONAL_GROUP | TEE_TYPE_ATTR_BIGNUM_MAXBITS |
		 TEE_TYPE_ATTR_BIGNUM_SECRET,
	.ops_index = ATTR_OPS_INDEX_BIGNUM,
	RAW_DATA(struct rsa_keypair, q)
	},

	{
	.attr_id = TEE_ATTR_RSA_EXPONENT1,
	.flags = TEE_TYPE_ATTR_OPTIONAL_GROUP | TEE_TYPE_ATTR_BIGNUM_MAXBITS |
		 TEE_TYPE_ATTR_BIGNUM_SECRET,
	.ops_index = ATTR_OPS_INDEX_BIGNUM,
	RAW_DATA(struct rsa_keypair, dp)
	},

	{
	.attr_id = TEE_ATTR_RSA_EXPONENT2,
	.flags = TEE_TYPE_ATTR_OPTIONAL_GROUP | TEE_TYPE_ATTR_BIGNUM_MAXBITS |
		 TEE_TYPE_ATTR_BIGNUM_SECRET,
	.ops_index = ATTR_OPS_INDEX_BIGNUM,
	RAW_DATA(struct rsa_keypair, dq)
	},

	{
	.attr_id = TEE_ATTR_RSA_COEFFICIENT,
	.flags = TEE_TYPE_ATTR_OPTIONAL_GROUP | TEE_TYPE_ATTR_BIGNUM_MAXBITS |
		 TEE_TYPE_ATTR_BIGNUM_SECRET,
	.ops_index = ATTR_OPS_INDEX_BIGNUM,
	RAW_DATA(struct rsa_keypair, qp)
	},
};

static const struct tee_cryp_obj_type_attrs tee_cryp_obj_dsa_pub_key_attrs[] = {
	{
	.attr_id = TEE_ATTR_DSA_PRIME,
	.flags = TEE_TYPE_ATTR_REQUIRED | TEE_TYPE_ATTR_BIGNUM_MAXBITS |
		 TEE_TYPE_ATTR_SIZE_INDICATOR,
	.ops_index = ATTR_OPS_INDEX_BIGNUM,
	RAW_DATA(struct dsa_public_key, p)
	},

	{
	.attr_id = TEE_ATTR_DSA_SUBPRIME,
	.flags = TEE_TYPE_ATTR_REQUIRED | TEE_TYPE_ATTR_BIGNUM_MAXBITS,
	.ops_index = ATTR_OPS_INDEX_BIGNUM,
	RAW_DATA(struct dsa_public_key, q)
	},

	{
	.attr_id = TEE_ATTR_DSA_BASE,
	.flags = TEE_TYPE_ATTR_REQUIRED | TEE_TYPE_ATTR_BIGNUM_MAXBITS,
	.ops_index = ATTR_OPS_INDEX_BIGNUM,
	RAW_DATA(struct dsa_public_key, g)
	},

	{
	.attr_id = TEE_ATTR_DSA_PUBLIC_VALUE,
	.flags = TEE_TYPE_ATTR_REQUIRED | TEE_TYPE_ATTR_BIGNUM_MAXBITS,
	.ops_index = ATTR_OPS_INDEX_BIGNUM,
	RAW_DATA(struct dsa_public_key, y)
	},
};

static const struct tee_cryp_obj_type_attrs tee_cryp_obj_dsa_keypair_attrs[] = {
	{
	.attr_id = TEE_ATTR_DSA_PRIME,
	.flags = TEE_TYPE_ATTR_REQUIRED | TEE_TYPE_ATTR_GEN_KEY_REQ |
		 TEE_TYPE_ATTR_BIGNUM_MAXBITS | TEE_TYPE_ATTR_SIZE_INDICATOR,
	.ops_index = ATTR_OPS_INDEX_BIGNUM,
	RAW_DATA(struct dsa_keypair, p)
	},

	{
	.attr_id = TEE_ATTR_DSA_SUBPRIME,
	.flags = TEE_TYPE_ATTR_REQUIRED | TEE_TYPE_ATTR_GEN_KEY_REQ |
		 TEE_TYPE_ATTR_BIGNUM_MAXBITS,
	.ops_index = ATTR_OPS_INDEX_BIGNUM,
	RAW_DATA(struct dsa_keypair, q)
	},

	{
	.attr_id = TEE_ATTR_DSA_BASE,
	.flags = TEE_TYPE_ATTR_REQUIRED | TEE_TYPE_ATTR_GEN_KEY_REQ |
		 TEE_TYPE_ATTR_BIGNUM_MAXBITS,
	.ops_index = ATTR_OPS_INDEX_BIGNUM,
	RAW_DATA(struct dsa_keypair, g)
	},

	{
	.attr_id = TEE_ATTR_DSA_PRIVATE_VALUE,
	.flags = TEE_TYPE_ATTR_REQUIRED | TEE_TYPE_ATTR_BIGNUM_MAXBITS |
		 TEE_TYPE_ATTR_BIGNUM_SECRET,
	.ops_index = ATTR_OPS_INDEX_BIGNUM,
	RAW_DATA(struct dsa_keypair, x)
	},

	{
	.attr_id = TEE_ATTR_DSA_PUBLIC_VALUE,
	.flags = TEE_TYPE_ATTR_REQUIRED | TEE_TYPE_ATTR_BIGNUM_MAXBITS,
	.ops_index = ATTR_OPS_INDEX_BIGNUM,
	RAW_DATA(struct dsa_keypair, y)
	},
};

static const struct tee_cryp_obj_type_attrs tee_cryp_obj_dh_keypair_attrs[] = {
	{
	.attr_id = TEE_ATTR_DH_PRIME,
	.flags = TEE_TYPE_ATTR_REQUIRED | TEE_TYPE_ATTR_SIZE_INDICATOR |
		 TEE_TYPE_ATTR_GEN_KEY_REQ,
	.ops_index = ATTR_OPS_INDEX_BIGNUM,
	RAW_DATA(struct dh_keypair, p)
	},

	{
	.attr_id = TEE_ATTR_DH_BASE,
	.flags = TEE_TYPE_ATTR_REQUIRED | TEE_TYPE_ATTR_GEN_KEY_REQ |
		 TEE_TYPE_ATTR_BIGNUM_MAXBITS,
	.ops_index = ATTR_OPS_INDEX_BIGNUM,
	RAW_DATA(struct dh_keypair, g)
	},

	{
	.attr_id = TEE_ATTR_DH_PUBLIC_VALUE,
	.flags = TEE_TYPE_ATTR_REQUIRED | TEE_TYPE_ATTR_BIGNUM_MAXBITS,
	.ops_index = ATTR_OPS_INDEX_BIGNUM,
	RAW_DATA(struct dh_keypair, y)
	},

	{
	.attr_id = TEE_ATTR_DH_PRIVATE_VALUE,
	.flags = TEE_TYPE_ATTR_REQUIRED | TEE_TYPE_ATTR_BIGNUM_MAXBITS |
		 TEE_TYPE_ATTR_BIGNUM_SECRET,
	.ops_index = ATTR_OPS_INDEX_BIGNUM,
	RAW_DATA(struct dh_keypair, x)
	},

	{
	.attr_id = TEE_ATTR_DH_SUBPRIME,
	.flags = TEE_TYPE_ATTR_OPTIONAL_GROUP |	 TEE_TYPE_ATTR_GEN_KEY_OPT |
		 TEE_TYPE_ATTR_BIGNUM_MAXBITS,
	.ops_index = ATTR_OPS_INDEX_BIGNUM,
	RAW_DATA(struct dh_keypair, q)
	},

	{
	.attr_id = TEE_ATTR_DH_X_BITS,
	.flags = TEE_TYPE_ATTR_GEN_KEY_OPT,
	.ops_index = ATTR_OPS_INDEX_VALUE,
	RAW_DATA(struct dh_keypair, xbits)
	},
};

#if defined(CFG_CRYPTO_HKDF)
static const struct tee_cryp_obj_type_attrs
	tee_cryp_obj_hkdf_ikm_attrs[] = {
	{
	.attr_id = TEE_ATTR_HKDF_IKM,
	.flags = TEE_TYPE_ATTR_REQUIRED | TEE_TYPE_ATTR_SIZE_INDICATOR,
	.ops_index = ATTR_OPS_INDEX_SECRET,
	.raw_offs = 0,
	.raw_size = 0
	},
};
#endif

#if defined(CFG_CRYPTO_CONCAT_KDF)
static const struct tee_cryp_obj_type_attrs
	tee_cryp_obj_concat_kdf_z_attrs[] = {
	{
	.attr_id = TEE_ATTR_CONCAT_KDF_Z,
	.flags = TEE_TYPE_ATTR_REQUIRED | TEE_TYPE_ATTR_SIZE_INDICATOR,
	.ops_index = ATTR_OPS_INDEX_SECRET,
	.raw_offs = 0,
	.raw_size = 0
	},
};
#endif

#if defined(CFG_CRYPTO_PBKDF2)
static const struct tee_cryp_obj_type_attrs
	tee_cryp_obj_pbkdf2_passwd_attrs[] = {
	{
	.attr_id = TEE_ATTR_PBKDF2_PASSWORD,
	.flags = TEE_TYPE_ATTR_REQUIRED | TEE_TYPE_ATTR_SIZE_INDICATOR,
	.ops_index = ATTR_OPS_INDEX_SECRET,
	.raw_offs = 0,
	.raw_size = 0
	},
};
#endif

static const struct tee_cryp_obj_type_attrs tee_cryp_obj_ecc_pub_key_attrs[] = {
	{
	.attr_id = TEE_ATTR_ECC_PUBLIC_VALUE_X,
	.flags = TEE_TYPE_ATTR_REQUIRED | TEE_TYPE_ATTR_BIGNUM_MAXBITS,
	.ops_index = ATTR_OPS_INDEX_BIGNUM,
	RAW_DATA(struct ecc_public_key, x)
	},

	{
	.attr_id = TEE_ATTR_ECC_PUBLIC_VALUE_Y,
	.flags = TEE_TYPE_ATTR_REQUIRED | TEE_TYPE_ATTR_BIGNUM_MAXBITS,
	.ops_index = ATTR_OPS_INDEX_BIGNUM,
	RAW_DATA(struct ecc_public_key, y)
	},

	{
	.attr_id = TEE_ATTR_ECC_CURVE,
	.flags = TEE_TYPE_ATTR_REQUIRED | TEE_TYPE_ATTR_SIZE_INDICATOR,
	.ops_index = ATTR_OPS_INDEX_VALUE,
	RAW_DATA(struct ecc_public_key, curve)
	},
};

static const struct tee_cryp_obj_type_attrs tee_cryp_obj_ecc_keypair_attrs[] = {
	{
	.attr_id = TEE_ATTR_ECC_PRIVATE_VALUE,
	.flags = TEE_TYPE_ATTR_REQUIRED | TEE_TYPE_ATTR_BIGNUM_MAXBITS |
		 TEE_TYPE_ATTR_BIGNUM_SECRET,
	.ops_index = ATTR_OPS_INDEX_BIGNUM,
	RAW_DATA(struct ecc_keypair, d)
	},

	{
	.attr_id = TEE_ATTR_ECC_PUBLIC_VALUE_X,
	.flags = TEE_TYPE_ATTR_REQUIRED | TEE_TYPE_ATTR_BIGNUM_MAXBITS,
	.ops_index = ATTR_OPS_INDEX_BIGNUM,
	RAW_DATA(struct ecc_keypair, x)
	},

	{
	.attr_id = TEE_ATTR_ECC_PUBLIC_VALUE_Y,
	.flags = TEE_TYPE_ATTR_REQUIRED | TEE_TYPE_ATTR_BIGNUM_MAXBITS,
	.ops_index = ATTR_OPS_INDEX_BIGNUM,
	RAW_DATA(struct ecc_keypair, y)
	},

	{
	.attr_id = TEE_ATTR_ECC_CURVE,
	.flags = TEE_TYPE_ATTR_REQUIRED | TEE_TYPE_ATTR_SIZE_INDICATOR |
		 TEE_TYPE_ATTR_GEN_KEY_REQ,
	.ops_index = ATTR_OPS_INDEX_VALUE,
	RAW_DATA(struct ecc_keypair, curve)
	},
};

static const struct tee_cryp_obj_type_attrs tee_cryp_obj_sm2_pub_key_attrs[] = {
	{
	.attr_id = TEE_ATTR_ECC_PUBLIC_VALUE_X,
	.flags = TEE_TYPE_ATTR_REQUIRED,
	.ops_index = ATTR_OPS_INDEX_BIGNUM,
	RAW_DATA(struct ecc_public_key, x)
	},

	{
	.attr_id = TEE_ATTR_ECC_PUBLIC_VALUE_Y,
	.flags = TEE_TYPE_ATTR_REQUIRED,
	.ops_index = ATTR_OPS_INDEX_BIGNUM,
	RAW_DATA(struct ecc_public_key, y)
	},
};

static const struct tee_cryp_obj_type_attrs tee_cryp_obj_sm2_keypair_attrs[] = {
	{
	.attr_id = TEE_ATTR_ECC_PRIVATE_VALUE,
	.flags = TEE_TYPE_ATTR_REQUIRED,
	.ops_index = ATTR_OPS_INDEX_BIGNUM,
	RAW_DATA(struct ecc_keypair, d)
	},

	{
	.attr_id = TEE_ATTR_ECC_PUBLIC_VALUE_X,
	.flags = TEE_TYPE_ATTR_REQUIRED,
	.ops_index = ATTR_OPS_INDEX_BIGNUM,
	RAW_DATA(struct ecc_keypair, x)
	},

	{
	.attr_id = TEE_ATTR_ECC_PUBLIC_VALUE_Y,
	.flags = TEE_TYPE_ATTR_REQUIRED,
	.ops_index = ATTR_OPS_INDEX_BIGNUM,
	RAW_DATA(struct ecc_keypair, y)
	},
};

static
const struct tee_cryp_obj_type_attrs tee_cryp_obj_x25519_keypair_attrs[] = {
	{
	.attr_id = TEE_ATTR_X25519_PRIVATE_VALUE,
	.flags = TEE_TYPE_ATTR_REQUIRED,
	.ops_index = ATTR_OPS_INDEX_25519,
	RAW_DATA(struct montgomery_keypair, priv)
	},

	{
	.attr_id = TEE_ATTR_X25519_PUBLIC_VALUE,
	.flags = TEE_TYPE_ATTR_REQUIRED,
	.ops_index = ATTR_OPS_INDEX_25519,
	RAW_DATA(struct montgomery_keypair, pub)
	},
};

static
const struct tee_cryp_obj_type_attrs tee_cryp_obj_x448_keypair_attrs[] = {
	{
	.attr_id = TEE_ATTR_X448_PRIVATE_VALUE,
	.flags = TEE_TYPE_ATTR_REQUIRED,
	.ops_index = ATTR_OPS_INDEX_448,
	RAW_DATA(struct montgomery_keypair, priv)
	},

	{
	.attr_id = TEE_ATTR_X448_PUBLIC_VALUE,
	.flags = TEE_TYPE_ATTR_REQUIRED,
	.ops_index = ATTR_OPS_INDEX_448,
	RAW_DATA(struct montgomery_keypair, pub)
	},
};

static
const struct tee_cryp_obj_type_attrs tee_cryp_obj_ed448_pub_key_attrs[] = {
	{
	.attr_id = TEE_ATTR_ED448_PUBLIC_VALUE,
	.flags = TEE_TYPE_ATTR_REQUIRED,
	.ops_index = ATTR_OPS_INDEX_ED448,
	RAW_DATA(struct ed448_public_key, pub)
	},
};

static
const struct tee_cryp_obj_type_attrs tee_cryp_obj_ed448_keypair_attrs[] = {
	{
	.attr_id = TEE_ATTR_ED448_PRIVATE_VALUE,
	.flags = TEE_TYPE_ATTR_REQUIRED,
	.ops_index = ATTR_OPS_INDEX_ED448,
	RAW_DATA(struct ed448_keypair, priv)
	},

	{
	.attr_id = TEE_ATTR_ED448_PUBLIC_VALUE,
	.flags = TEE_TYPE_ATTR_REQUIRED,
	.ops_index = ATTR_OPS_INDEX_ED448,
	RAW_DATA(struct ed448_keypair, pub)
	},
};

static
const struct tee_cryp_obj_type_attrs tee_cryp_obj_ed25519_pub_key_attrs[] = {
	{
	.attr_id = TEE_ATTR_ED25519_PUBLIC_VALUE,
	.flags = TEE_TYPE_ATTR_REQUIRED,
	.ops_index = ATTR_OPS_INDEX_25519,
	RAW_DATA(struct ed25519_public_key, pub)
	},
};

static
const struct tee_cryp_obj_type_attrs tee_cryp_obj_ed25519_keypair_attrs[] = {
	{
	.attr_id = TEE_ATTR_ED25519_PRIVATE_VALUE,
	.flags = TEE_TYPE_ATTR_REQUIRED,
	.ops_index = ATTR_OPS_INDEX_25519,
	RAW_DATA(struct ed25519_keypair, priv)
	},

	{
	.attr_id = TEE_ATTR_ED25519_PUBLIC_VALUE,
	.flags = TEE_TYPE_ATTR_REQUIRED,
	.ops_index = ATTR_OPS_INDEX_25519,
	RAW_DATA(struct ed25519_keypair, pub)
	},
};

static
const struct tee_cryp_obj_type_attrs tee_cryp_obj_mldsa_pub_key_attrs[] = {
	{
	.attr_id = TEE_ATTR_MLDSA_PUBLIC_VALUE,
	.flags = TEE_TYPE_ATTR_REQUIRED,
	.ops_index = ATTR_OPS_INDEX_PQC_BUF,
	RAW_DATA(struct mldsa_public_key, pk)
	},
};

/*
 * SLH-DSA: GP v1.4 gives the public key as TEE_ATTR_SLHDSA_PUBLIC_SEED and
 * TEE_ATTR_SLHDSA_ROOT, and the parameter set as TEE_ATTR_HASH_TYPE and
 * TEE_ATTR_OPTIMIZATION with the key size. The private key, which GP does
 * not define, is TEE_ATTR_SLHDSA_PRIVATE_KEY.
 */
static
const struct tee_cryp_obj_type_attrs tee_cryp_obj_slhdsa_pub_key_attrs[] = {
	{
	.attr_id = TEE_ATTR_SLHDSA_PUBLIC_SEED,
	.flags = TEE_TYPE_ATTR_REQUIRED,
	.ops_index = ATTR_OPS_INDEX_SLHDSA_PK_SEED,
	RAW_DATA(struct slhdsa_public_key, pk)
	},

	{
	.attr_id = TEE_ATTR_SLHDSA_ROOT,
	.flags = TEE_TYPE_ATTR_REQUIRED,
	.ops_index = ATTR_OPS_INDEX_SLHDSA_PK_ROOT,
	RAW_DATA(struct slhdsa_public_key, pk)
	},

	{
	.attr_id = TEE_ATTR_HASH_TYPE,
	.flags = TEE_TYPE_ATTR_REQUIRED | TEE_TYPE_ATTR_GEN_KEY_REQ,
	.ops_index = ATTR_OPS_INDEX_SLHDSA_HASH,
	RAW_DATA(struct slhdsa_public_key, param_set)
	},

	{
	.attr_id = TEE_ATTR_OPTIMIZATION,
	.flags = TEE_TYPE_ATTR_REQUIRED | TEE_TYPE_ATTR_GEN_KEY_REQ,
	.ops_index = ATTR_OPS_INDEX_SLHDSA_OPT,
	RAW_DATA(struct slhdsa_public_key, param_set)
	},
};

static
const struct tee_cryp_obj_type_attrs tee_cryp_obj_slhdsa_keypair_attrs[] = {
	{
	.attr_id = TEE_ATTR_SLHDSA_PRIVATE_KEY,
	.flags = TEE_TYPE_ATTR_REQUIRED,
	.ops_index = ATTR_OPS_INDEX_PQC_BUF,
	RAW_DATA(struct slhdsa_keypair, sk)
	},

	{
	/* Taken from the private key if absent, see populate */
	.attr_id = TEE_ATTR_SLHDSA_PUBLIC_SEED,
	.flags = TEE_TYPE_ATTR_OPTIONAL,
	.ops_index = ATTR_OPS_INDEX_SLHDSA_PK_SEED,
	RAW_DATA(struct slhdsa_keypair, pk)
	},

	{
	.attr_id = TEE_ATTR_SLHDSA_ROOT,
	.flags = TEE_TYPE_ATTR_OPTIONAL,
	.ops_index = ATTR_OPS_INDEX_SLHDSA_PK_ROOT,
	RAW_DATA(struct slhdsa_keypair, pk)
	},

	{
	.attr_id = TEE_ATTR_HASH_TYPE,
	.flags = TEE_TYPE_ATTR_REQUIRED | TEE_TYPE_ATTR_GEN_KEY_REQ,
	.ops_index = ATTR_OPS_INDEX_SLHDSA_HASH,
	RAW_DATA(struct slhdsa_keypair, param_set)
	},

	{
	.attr_id = TEE_ATTR_OPTIMIZATION,
	.flags = TEE_TYPE_ATTR_REQUIRED | TEE_TYPE_ATTR_GEN_KEY_REQ,
	.ops_index = ATTR_OPS_INDEX_SLHDSA_OPT,
	RAW_DATA(struct slhdsa_keypair, param_set)
	},
};

static
const struct tee_cryp_obj_type_attrs tee_cryp_obj_mldsa_keypair_attrs[] = {
	{
	/* Seed or expanded private key, see populate_mldsa_keypair() */
	.attr_id = TEE_ATTR_MLDSA_PRIVATE_VALUE,
	.flags = TEE_TYPE_ATTR_OPTIONAL,
	.ops_index = ATTR_OPS_INDEX_MLDSA_PRIV,
	.raw_offs = 0,
	.raw_size = sizeof(struct mldsa_keypair),
	},

	{
	/* Derived if absent, see populate_mldsa_keypair() */
	.attr_id = TEE_ATTR_MLDSA_PUBLIC_VALUE,
	.flags = TEE_TYPE_ATTR_OPTIONAL,
	.ops_index = ATTR_OPS_INDEX_PQC_BUF,
	RAW_DATA(struct mldsa_keypair, pk)
	},

	{
	/*
	 * OP-TEE extension: the expanded private key. It is stored as part
	 * of TEE_ATTR_MLDSA_PRIVATE_VALUE.
	 */
	.attr_id = TEE_ATTR_MLDSA_PRIVATE_KEY,
	.flags = TEE_TYPE_ATTR_OPTIONAL,
	.ops_index = ATTR_OPS_INDEX_MLDSA_SK,
	RAW_DATA(struct mldsa_keypair, sk)
	},
};

static
const struct tee_cryp_obj_type_attrs tee_cryp_obj_mlkem_pub_key_attrs[] = {
	{
	.attr_id = TEE_ATTR_MLKEM_PUBLIC_VALUE,
	.flags = TEE_TYPE_ATTR_REQUIRED,
	.ops_index = ATTR_OPS_INDEX_PQC_BUF,
	RAW_DATA(struct mlkem_public_key, ek)
	},
};

/*
 * A key pair is given by its seed or by its decapsulation and encapsulation
 * keys, see populate_mlkem_keypair().
 */
static
const struct tee_cryp_obj_type_attrs tee_cryp_obj_mlkem_keypair_attrs[] = {
	{
	.attr_id = TEE_ATTR_MLKEM_IS_SEED,
	.flags = TEE_TYPE_ATTR_OPTIONAL,
	.ops_index = ATTR_OPS_INDEX_MLKEM_IS_SEED,
	.raw_offs = 0,
	.raw_size = sizeof(struct mlkem_keypair),
	},

	{
	.attr_id = TEE_ATTR_MLKEM_SEED,
	.flags = TEE_TYPE_ATTR_OPTIONAL,
	.ops_index = ATTR_OPS_INDEX_PQC_BUF,
	RAW_DATA(struct mlkem_keypair, seed)
	},

	{
	.attr_id = TEE_ATTR_MLKEM_PRIVATE_VALUE,
	.flags = TEE_TYPE_ATTR_OPTIONAL,
	.ops_index = ATTR_OPS_INDEX_PQC_BUF,
	RAW_DATA(struct mlkem_keypair, dk)
	},

	{
	.attr_id = TEE_ATTR_MLKEM_PUBLIC_VALUE,
	.flags = TEE_TYPE_ATTR_OPTIONAL,
	.ops_index = ATTR_OPS_INDEX_PQC_BUF,
	RAW_DATA(struct mlkem_keypair, ek)
	},
};

struct tee_cryp_obj_type_props {
	TEE_ObjectType obj_type;
	uint16_t min_size;	/* may not be smaller than this */
	uint16_t max_size;	/* may not be larger than this */
	uint16_t alloc_size;	/* this many bytes are allocated to hold data */
	uint8_t quanta;		/* may only be an multiple of this */

	uint8_t num_type_attrs;
	const struct tee_cryp_obj_type_attrs *type_attrs;
};

#define PROP(obj_type, quanta, min_size, max_size, alloc_size, type_attrs) \
		{ (obj_type), (min_size), (max_size), (alloc_size), (quanta), \
		  ARRAY_SIZE(type_attrs), (type_attrs) }

static const struct tee_cryp_obj_type_props tee_cryp_obj_props[] = {
	PROP(TEE_TYPE_AES, 64, 128, 256,	/* valid sizes 128, 192, 256 */
		256 / 8 + sizeof(struct tee_cryp_obj_secret),
		tee_cryp_obj_secret_value_attrs),
	PROP(TEE_TYPE_DES, 64, 64, 64,
	     /* Valid size 64 with parity */
	     64 / 8 + sizeof(struct tee_cryp_obj_secret),
	     tee_cryp_obj_secret_value_attrs),
	PROP(TEE_TYPE_DES3, 64, 128, 192,
	     /* Valid sizes 128, 192 with parity */
	     192 / 8 + sizeof(struct tee_cryp_obj_secret),
	     tee_cryp_obj_secret_value_attrs),
	PROP(TEE_TYPE_SM4, 128, 128, 128,
		128 / 8 + sizeof(struct tee_cryp_obj_secret),
		tee_cryp_obj_secret_value_attrs),
	/* RFC 8439 uses 256 bits, ChaCha also defines 128-bit keys */
	PROP(TEE_TYPE_CHACHA20, 128, 128, 256,
		256 / 8 + sizeof(struct tee_cryp_obj_secret),
		tee_cryp_obj_secret_value_attrs),
	/* The one-time key r || s of RFC 8439, not 128 bits as in GP v1.4 */
	PROP(TEE_TYPE_POLY1305, 8, 256, 256,
		256 / 8 + sizeof(struct tee_cryp_obj_secret),
		tee_cryp_obj_secret_value_attrs),
	/*
	 * GP TEE Internal Core API v1.4 table 5-10: HMAC keys of up to the
	 * given size, with no minimum. SHA3-224 and SHA3-256 keys go up to
	 * their hash block size, 1152 and 1088 bits, not to the 1024 bits of
	 * the table: the larger table sizes are given to SHA3-384 and
	 * SHA3-512, whose blocks are smaller.
	 */
	PROP(TEE_TYPE_HMAC_MD5, 8, 0, 512,
	     512 / 8 + sizeof(struct tee_cryp_obj_secret),
	     tee_cryp_obj_secret_value_attrs),
#if defined(CFG_HMAC_64_1024_RANGE)
	PROP(TEE_TYPE_HMAC_SHA1, 8, 0, 1024,
	     1024 / 8 + sizeof(struct tee_cryp_obj_secret),
	     tee_cryp_obj_secret_value_attrs),
	PROP(TEE_TYPE_HMAC_SHA224, 8, 0, 1024,
	     1024 / 8 + sizeof(struct tee_cryp_obj_secret),
	     tee_cryp_obj_secret_value_attrs),
#else
	PROP(TEE_TYPE_HMAC_SHA1, 8, 0, 512,
	     512 / 8 + sizeof(struct tee_cryp_obj_secret),
	     tee_cryp_obj_secret_value_attrs),
	PROP(TEE_TYPE_HMAC_SHA224, 8, 0, 512,
	     512 / 8 + sizeof(struct tee_cryp_obj_secret),
	     tee_cryp_obj_secret_value_attrs),
#endif
	PROP(TEE_TYPE_HMAC_SHA256, 8, 0, 1024,
	     1024 / 8 + sizeof(struct tee_cryp_obj_secret),
	     tee_cryp_obj_secret_value_attrs),
	PROP(TEE_TYPE_HMAC_SHA384, 8, 0, 1024,
	     1024 / 8 + sizeof(struct tee_cryp_obj_secret),
	     tee_cryp_obj_secret_value_attrs),
	PROP(TEE_TYPE_HMAC_SHA512, 8, 0, 1024,
	     1024 / 8 + sizeof(struct tee_cryp_obj_secret),
	     tee_cryp_obj_secret_value_attrs),
	PROP(TEE_TYPE_HMAC_SHA3_224, 8, 0, 1152,
	     1152 / 8 + sizeof(struct tee_cryp_obj_secret),
	     tee_cryp_obj_secret_value_attrs),
	PROP(TEE_TYPE_HMAC_SHA3_256, 8, 0, 1088,
	     1088 / 8 + sizeof(struct tee_cryp_obj_secret),
	     tee_cryp_obj_secret_value_attrs),
	PROP(TEE_TYPE_HMAC_SHA3_384, 8, 0, 1088,
	     1088 / 8 + sizeof(struct tee_cryp_obj_secret),
	     tee_cryp_obj_secret_value_attrs),
	PROP(TEE_TYPE_HMAC_SHA3_512, 8, 0, 1152,
	     1152 / 8 + sizeof(struct tee_cryp_obj_secret),
	     tee_cryp_obj_secret_value_attrs),
	PROP(TEE_TYPE_HMAC_SM3, 8, 80, 1024,
		512 / 8 + sizeof(struct tee_cryp_obj_secret),
		tee_cryp_obj_secret_value_attrs),
	PROP(TEE_TYPE_GENERIC_SECRET, 8, 0, 4096,
		4096 / 8 + sizeof(struct tee_cryp_obj_secret),
		tee_cryp_obj_secret_value_attrs),
#if defined(CFG_CRYPTO_HKDF)
	PROP(TEE_TYPE_HKDF, 8, 0, 1152,
	     1152 / 8 + sizeof(struct tee_cryp_obj_secret),
	     tee_cryp_obj_secret_value_attrs),
	PROP(TEE_TYPE_HKDF_IKM, 8, 0, 4096,
		4096 / 8 + sizeof(struct tee_cryp_obj_secret),
		tee_cryp_obj_hkdf_ikm_attrs),
#endif
#if defined(CFG_CRYPTO_CONCAT_KDF)
	PROP(TEE_TYPE_CONCAT_KDF_Z, 8, 0, 4096,
		4096 / 8 + sizeof(struct tee_cryp_obj_secret),
		tee_cryp_obj_concat_kdf_z_attrs),
#endif
#if defined(CFG_CRYPTO_PBKDF2)
	PROP(TEE_TYPE_PBKDF2_PASSWORD, 8, 0, 4096,
		4096 / 8 + sizeof(struct tee_cryp_obj_secret),
		tee_cryp_obj_pbkdf2_passwd_attrs),
#endif
	PROP(TEE_TYPE_RSA_PUBLIC_KEY, 1, 256, CFG_CORE_BIGNUM_MAX_BITS,
		sizeof(struct rsa_public_key),
		tee_cryp_obj_rsa_pub_key_attrs),

	PROP(TEE_TYPE_RSA_KEYPAIR, 1, 256, CFG_CORE_BIGNUM_MAX_BITS,
		sizeof(struct rsa_keypair),
		tee_cryp_obj_rsa_keypair_attrs),

	PROP(TEE_TYPE_DSA_PUBLIC_KEY, 64, 512, 3072,
		sizeof(struct dsa_public_key),
		tee_cryp_obj_dsa_pub_key_attrs),

	PROP(TEE_TYPE_DSA_KEYPAIR, 64, 512, 3072,
		sizeof(struct dsa_keypair),
		tee_cryp_obj_dsa_keypair_attrs),

	PROP(TEE_TYPE_DH_KEYPAIR, 1, 256, 2048,
		sizeof(struct dh_keypair),
		tee_cryp_obj_dh_keypair_attrs),

	PROP(TEE_TYPE_ECDSA_PUBLIC_KEY, 1, 192, 521,
		sizeof(struct ecc_public_key),
		tee_cryp_obj_ecc_pub_key_attrs),

	PROP(TEE_TYPE_ECDSA_KEYPAIR, 1, 192, 521,
		sizeof(struct ecc_keypair),
		tee_cryp_obj_ecc_keypair_attrs),

	PROP(TEE_TYPE_ECDH_PUBLIC_KEY, 1, 192, 521,
		sizeof(struct ecc_public_key),
		tee_cryp_obj_ecc_pub_key_attrs),

	PROP(TEE_TYPE_ECDH_KEYPAIR, 1, 192, 521,
		sizeof(struct ecc_keypair),
		tee_cryp_obj_ecc_keypair_attrs),

	PROP(TEE_TYPE_SM2_DSA_PUBLIC_KEY, 1, 256, 256,
	     sizeof(struct ecc_public_key),
	     tee_cryp_obj_sm2_pub_key_attrs),

	PROP(TEE_TYPE_SM2_DSA_KEYPAIR, 1, 256, 256,
	     sizeof(struct ecc_keypair),
	     tee_cryp_obj_sm2_keypair_attrs),

	PROP(TEE_TYPE_SM2_PKE_PUBLIC_KEY, 1, 256, 256,
	     sizeof(struct ecc_public_key),
	     tee_cryp_obj_sm2_pub_key_attrs),

	PROP(TEE_TYPE_SM2_PKE_KEYPAIR, 1, 256, 256,
	     sizeof(struct ecc_keypair),
	     tee_cryp_obj_sm2_keypair_attrs),

	PROP(TEE_TYPE_SM2_KEP_PUBLIC_KEY, 1, 256, 256,
	     sizeof(struct ecc_public_key),
	     tee_cryp_obj_sm2_pub_key_attrs),

	PROP(TEE_TYPE_SM2_KEP_KEYPAIR, 1, 256, 256,
	     sizeof(struct ecc_keypair),
	     tee_cryp_obj_sm2_keypair_attrs),

	PROP(TEE_TYPE_X25519_KEYPAIR, 1, 256, 256,
	     sizeof(struct montgomery_keypair),
	     tee_cryp_obj_x25519_keypair_attrs),

	PROP(TEE_TYPE_X448_KEYPAIR, 1, 448, 448,
	     sizeof(struct montgomery_keypair),
	     tee_cryp_obj_x448_keypair_attrs),

	PROP(TEE_TYPE_ED25519_PUBLIC_KEY, 1, 256, 256,
	     sizeof(struct ed25519_public_key),
	     tee_cryp_obj_ed25519_pub_key_attrs),

	PROP(TEE_TYPE_ED25519_KEYPAIR, 1, 256, 256,
	     sizeof(struct ed25519_keypair),
	     tee_cryp_obj_ed25519_keypair_attrs),

	PROP(TEE_TYPE_ED448_PUBLIC_KEY, 1, 448, 448,
	     sizeof(struct ed448_public_key),
	     tee_cryp_obj_ed448_pub_key_attrs),

	PROP(TEE_TYPE_ED448_KEYPAIR, 1, 448, 448,
	     sizeof(struct ed448_keypair),
	     tee_cryp_obj_ed448_keypair_attrs),

	/* Sizes are the parameter sets 44, 65 and 87 */
	PROP(TEE_TYPE_MLDSA_PUBLIC_KEY, 1, 44, 87,
	     sizeof(struct mldsa_public_key),
	     tee_cryp_obj_mldsa_pub_key_attrs),

	PROP(TEE_TYPE_MLDSA_KEYPAIR, 1, 44, 87,
	     sizeof(struct mldsa_keypair),
	     tee_cryp_obj_mldsa_keypair_attrs),

	/* Sizes are the parameter sets 512, 768 and 1024 */
	PROP(TEE_TYPE_MLKEM_PUBLIC_KEY, 1, 512, 1024,
	     sizeof(struct mlkem_public_key),
	     tee_cryp_obj_mlkem_pub_key_attrs),

	PROP(TEE_TYPE_MLKEM_KEYPAIR, 1, 512, 1024,
	     sizeof(struct mlkem_keypair),
	     tee_cryp_obj_mlkem_keypair_attrs),

	/* The key size is 8n: 128, 192 or 256 */
	PROP(TEE_TYPE_SLHDSA_PUBLIC_KEY, 64, 128, 256,
	     sizeof(struct slhdsa_public_key),
	     tee_cryp_obj_slhdsa_pub_key_attrs),

	PROP(TEE_TYPE_SLHDSA_KEYPAIR, 64, 128, 256,
	     sizeof(struct slhdsa_keypair),
	     tee_cryp_obj_slhdsa_keypair_attrs),
};

struct attr_ops {
	TEE_Result (*from_user)(void *attr, const void *buffer, size_t size);
	TEE_Result (*to_user)(void *attr, struct ts_session *sess,
			      void *buffer, uint64_t *size);
	TEE_Result (*to_binary)(void *attr, void *data, size_t data_len,
			    size_t *offs);
	bool (*from_binary)(void *attr, const void *data, size_t data_len,
			    size_t *offs);
	TEE_Result (*from_obj)(void *attr, void *src_attr);
	void (*free)(void *attr);
	void (*clear)(void *attr);
};

static TEE_Result op_u32_to_binary_helper(uint32_t v, uint8_t *data,
				    size_t data_len, size_t *offs)
{
	uint32_t field;
	size_t next_offs;

	if (ADD_OVERFLOW(*offs, sizeof(field), &next_offs))
		return TEE_ERROR_OVERFLOW;

	if (data && next_offs <= data_len) {
		field = TEE_U32_TO_BIG_ENDIAN(v);
		memcpy(data + *offs, &field, sizeof(field));
	}
	(*offs) = next_offs;

	return TEE_SUCCESS;
}

static bool op_u32_from_binary_helper(uint32_t *v, const uint8_t *data,
				      size_t data_len, size_t *offs)
{
	uint32_t field;

	if (!data || (*offs + sizeof(field)) > data_len)
		return false;

	memcpy(&field, data + *offs, sizeof(field));
	*v = TEE_U32_FROM_BIG_ENDIAN(field);
	(*offs) += sizeof(field);
	return true;
}

static TEE_Result op_attr_secret_value_from_user(void *attr, const void *buffer,
						 size_t size)
{
	TEE_Result res = TEE_SUCCESS;
	struct tee_cryp_obj_secret *key = attr;

	/* Data size has to fit in allocated buffer */
	if (size > key->alloc_size)
		return TEE_ERROR_SECURITY;
	res = copy_from_user(key + 1, buffer, size);
	if (!res)
		key->key_size = size;

	return res;
}

static TEE_Result op_attr_secret_value_to_user(void *attr,
					       struct ts_session *sess __unused,
					       void *buffer, uint64_t *size)
{
	TEE_Result res;
	struct tee_cryp_obj_secret *key = attr;
	uint64_t s;
	uint64_t key_size;

	res = copy_from_user(&s, size, sizeof(s));
	if (res != TEE_SUCCESS)
		return res;

	key_size = key->key_size;
	res = copy_to_user(size, &key_size, sizeof(key_size));
	if (res != TEE_SUCCESS)
		return res;

	if (s < key->key_size || !buffer)
		return TEE_ERROR_SHORT_BUFFER;

	return copy_to_user(buffer, key + 1, key->key_size);
}

static TEE_Result op_attr_secret_value_to_binary(void *attr, void *data,
					   size_t data_len, size_t *offs)
{
	TEE_Result res;
	struct tee_cryp_obj_secret *key = attr;
	size_t next_offs;

	res = op_u32_to_binary_helper(key->key_size, data, data_len, offs);
	if (res != TEE_SUCCESS)
		return res;

	if (ADD_OVERFLOW(*offs, key->key_size, &next_offs))
		return TEE_ERROR_OVERFLOW;

	if (data && next_offs <= data_len)
		memcpy((uint8_t *)data + *offs, key + 1, key->key_size);
	(*offs) = next_offs;

	return TEE_SUCCESS;
}

static bool op_attr_secret_value_from_binary(void *attr, const void *data,
					     size_t data_len, size_t *offs)
{
	struct tee_cryp_obj_secret *key = attr;
	uint32_t s;

	if (!op_u32_from_binary_helper(&s, data, data_len, offs))
		return false;

	if ((*offs + s) > data_len)
		return false;

	/* Data size has to fit in allocated buffer */
	if (s > key->alloc_size)
		return false;
	key->key_size = s;
	memcpy(key + 1, (const uint8_t *)data + *offs, s);
	(*offs) += s;
	return true;
}


static TEE_Result op_attr_secret_value_from_obj(void *attr, void *src_attr)
{
	struct tee_cryp_obj_secret *key = attr;
	struct tee_cryp_obj_secret *src_key = src_attr;

	if (src_key->key_size > key->alloc_size)
		return TEE_ERROR_BAD_STATE;
	memcpy(key + 1, src_key + 1, src_key->key_size);
	key->key_size = src_key->key_size;
	return TEE_SUCCESS;
}

static void op_attr_secret_value_clear(void *attr)
{
	struct tee_cryp_obj_secret *key = attr;

	key->key_size = 0;
	memzero_explicit(key + 1, key->alloc_size);
}

static TEE_Result op_attr_bignum_from_user(void *attr, const void *buffer,
					   size_t size)
{
	TEE_Result res = TEE_SUCCESS;
	struct bignum **bn = attr;
	void *bbuf = NULL;

	res = bb_memdup_user(buffer, size, &bbuf);
	if (res)
		return res;

	res = crypto_bignum_bin2bn(bbuf, size, *bn);

	bb_free(bbuf, size);

	return res;
}

static TEE_Result op_attr_bignum_to_user(void *attr,
					 struct ts_session *sess __unused,
					 void *buffer, uint64_t *size)
{
	TEE_Result res = TEE_SUCCESS;
	struct bignum **bn = attr;
	uint64_t req_size = 0;
	uint64_t s = 0;
	void *bbuf = NULL;

	res = copy_from_user(&s, size, sizeof(s));
	if (res != TEE_SUCCESS)
		return res;

	req_size = crypto_bignum_num_bytes(*bn);
	res = copy_to_user(size, &req_size, sizeof(req_size));
	if (res != TEE_SUCCESS)
		return res;
	if (!req_size)
		return TEE_SUCCESS;
	if (s < req_size || !buffer)
		return TEE_ERROR_SHORT_BUFFER;

	bbuf = bb_alloc(req_size);
	if (!bbuf)
		return TEE_ERROR_OUT_OF_MEMORY;

	/*
	* Write the bignum (wich raw data points to) into an array of
	* bytes (stored in buffer)
	*/
	crypto_bignum_bn2bin(*bn, bbuf);
	res = copy_to_user(buffer, bbuf, req_size);

	bb_free(bbuf, req_size);
	return res;
}

static TEE_Result op_attr_bignum_to_binary(void *attr, void *data,
					   size_t data_len, size_t *offs)
{
	TEE_Result res;
	struct bignum **bn = attr;
	uint32_t n = crypto_bignum_num_bytes(*bn);
	size_t next_offs;

	res = op_u32_to_binary_helper(n, data, data_len, offs);
	if (res != TEE_SUCCESS)
		return res;

	if (ADD_OVERFLOW(*offs, n, &next_offs))
		return TEE_ERROR_OVERFLOW;

	if (data && next_offs <= data_len)
		crypto_bignum_bn2bin(*bn, (uint8_t *)data + *offs);
	(*offs) = next_offs;

	return TEE_SUCCESS;
}

static bool op_attr_bignum_from_binary(void *attr, const void *data,
				       size_t data_len, size_t *offs)
{
	struct bignum **bn = attr;
	uint32_t n;

	if (!op_u32_from_binary_helper(&n, data, data_len, offs))
		return false;

	if ((*offs + n) > data_len)
		return false;
	if (crypto_bignum_bin2bn((const uint8_t *)data + *offs, n, *bn))
		return false;
	(*offs) += n;
	return true;
}

static TEE_Result op_attr_bignum_from_obj(void *attr, void *src_attr)
{
	struct bignum **bn = attr;
	struct bignum **src_bn = src_attr;

	crypto_bignum_copy(*bn, *src_bn);
	return TEE_SUCCESS;
}

static void op_attr_bignum_clear(void *attr)
{
	struct bignum **bn = attr;

	crypto_bignum_clear(*bn);
}

static void op_attr_bignum_free(void *attr)
{
	struct bignum **bn = attr;

	crypto_bignum_free(bn);
}

static TEE_Result op_attr_value_from_user(void *attr, const void *buffer,
					  size_t size)
{
	uint32_t *v = attr;

	if (size != sizeof(uint32_t) * 2)
		return TEE_ERROR_GENERIC; /* "can't happen */

	/* Note that only the first value is copied */
	memcpy(v, buffer, sizeof(uint32_t));
	return TEE_SUCCESS;
}

static TEE_Result op_attr_value_to_user(void *attr,
					struct ts_session *sess __unused,
					void *buffer, uint64_t *size)
{
	TEE_Result res;
	uint32_t *v = attr;
	uint64_t s;
	uint32_t value[2] = { *v };
	uint64_t req_size = sizeof(value);

	res = copy_from_user(&s, size, sizeof(s));
	if (res != TEE_SUCCESS)
		return res;

	if (s < req_size || !buffer)
		return TEE_ERROR_SHORT_BUFFER;

	return copy_to_user(buffer, value, req_size);
}

static TEE_Result op_attr_value_to_binary(void *attr, void *data,
					  size_t data_len, size_t *offs)
{
	uint32_t *v = attr;

	return op_u32_to_binary_helper(*v, data, data_len, offs);
}

static bool op_attr_value_from_binary(void *attr, const void *data,
				      size_t data_len, size_t *offs)
{
	uint32_t *v = attr;

	return op_u32_from_binary_helper(v, data, data_len, offs);
}

static TEE_Result op_attr_value_from_obj(void *attr, void *src_attr)
{
	uint32_t *v = attr;
	uint32_t *src_v = src_attr;

	*v = *src_v;
	return TEE_SUCCESS;
}

static void op_attr_value_clear(void *attr)
{
	uint32_t *v = attr;

	*v = 0;
}

/*
 * The keys of curve25519 and curve448 are octet strings of a fixed size:
 * the attribute is a pointer to a buffer of key_size bytes.
 */
static TEE_Result op_attr_raw_key_from_user(void *attr, const void *buffer,
					    size_t size, size_t key_size)
{
	uint8_t **key = attr;

	if (size != key_size || !*key)
		return TEE_ERROR_SECURITY;

	return copy_from_user(*key, buffer, size);
}

static TEE_Result op_attr_raw_key_to_user(void *attr, void *buffer,
					  uint64_t *size, size_t key_size)
{
	TEE_Result res = TEE_ERROR_GENERIC;
	uint8_t **key = attr;
	uint64_t s = 0;
	uint64_t ks = key_size;

	res = copy_from_user(&s, size, sizeof(s));
	if (res != TEE_SUCCESS)
		return res;

	res = copy_to_user(size, &ks, sizeof(ks));
	if (res != TEE_SUCCESS)
		return res;

	if (s < ks || !buffer)
		return TEE_ERROR_SHORT_BUFFER;

	return copy_to_user(buffer, *key, key_size);
}

static TEE_Result op_attr_raw_key_to_binary(void *attr, void *data,
					    size_t data_len, size_t *offs,
					    size_t key_size)
{
	TEE_Result res = TEE_ERROR_GENERIC;
	uint8_t **key = attr;
	size_t next_offs = 0;

	res = op_u32_to_binary_helper(key_size, data, data_len, offs);
	if (res != TEE_SUCCESS)
		return res;

	if (ADD_OVERFLOW(*offs, key_size, &next_offs))
		return TEE_ERROR_OVERFLOW;

	if (data && next_offs <= data_len)
		memcpy((uint8_t *)data + *offs, *key, key_size);
	*offs = next_offs;

	return TEE_SUCCESS;
}

static bool op_attr_raw_key_from_binary(void *attr, const void *data,
					size_t data_len, size_t *offs,
					size_t key_size)
{
	uint8_t **key = attr;
	uint32_t s = 0;

	if (!op_u32_from_binary_helper(&s, data, data_len, offs))
		return false;

	if (*offs + s > data_len)
		return false;

	if (s > key_size)
		return false;

	memcpy(*key, (const uint8_t *)data + *offs, s);
	*offs += s;
	return true;
}

static TEE_Result op_attr_raw_key_from_obj(void *attr, void *src_attr,
					   size_t key_size)
{
	uint8_t **key = attr;
	uint8_t **src_key = src_attr;

	if (!*key || !*src_key)
		return TEE_ERROR_SECURITY;

	memcpy(*key, *src_key, key_size);

	return TEE_SUCCESS;
}

static void op_attr_raw_key_clear(void *attr, size_t key_size)
{
	uint8_t **key = attr;

	assert(*key);

	memzero_explicit(*key, key_size);
}

static void op_attr_raw_key_free(void *attr, size_t key_size)
{
	uint8_t **key = attr;

	op_attr_raw_key_clear(attr, key_size);
	free(*key);
}

#define DEFINE_RAW_KEY_ATTR_OPS(name, key_size) \
static TEE_Result op_attr_##name##_from_user(void *attr, \
					     const void *buffer, size_t size) \
{ \
	return op_attr_raw_key_from_user(attr, buffer, size, (key_size)); \
} \
\
static TEE_Result op_attr_##name##_to_user(void *attr, \
					   struct ts_session *sess __unused, \
					   void *buffer, uint64_t *size) \
{ \
	return op_attr_raw_key_to_user(attr, buffer, size, (key_size)); \
} \
\
static TEE_Result op_attr_##name##_to_binary(void *attr, void *data, \
					     size_t data_len, size_t *offs) \
{ \
	return op_attr_raw_key_to_binary(attr, data, data_len, offs, \
					 (key_size)); \
} \
\
static bool op_attr_##name##_from_binary(void *attr, const void *data, \
					 size_t data_len, size_t *offs) \
{ \
	return op_attr_raw_key_from_binary(attr, data, data_len, offs, \
					   (key_size)); \
} \
\
static TEE_Result op_attr_##name##_from_obj(void *attr, void *src_attr) \
{ \
	return op_attr_raw_key_from_obj(attr, src_attr, (key_size)); \
} \
\
static void op_attr_##name##_clear(void *attr) \
{ \
	op_attr_raw_key_clear(attr, (key_size)); \
} \
\
static void op_attr_##name##_free(void *attr) \
{ \
	op_attr_raw_key_free(attr, (key_size)); \
}

DEFINE_RAW_KEY_ATTR_OPS(25519, KEY_SIZE_BYTES_25519)
DEFINE_RAW_KEY_ATTR_OPS(448, KEY_SIZE_BYTES_448)
DEFINE_RAW_KEY_ATTR_OPS(ed448, KEY_SIZE_BYTES_ED448)

#define RAW_KEY_ATTR_OPS(name) { \
		.from_user = op_attr_##name##_from_user, \
		.to_user = op_attr_##name##_to_user, \
		.to_binary = op_attr_##name##_to_binary, \
		.from_binary = op_attr_##name##_from_binary, \
		.from_obj = op_attr_##name##_from_obj, \
		.free = op_attr_##name##_free, \
		.clear = op_attr_##name##_clear, \
	}


static TEE_Result pqc_bytes_to_user(const uint8_t *data, size_t len,
				    void *buffer, uint64_t *size)
{
	TEE_Result res = TEE_ERROR_GENERIC;
	uint64_t len64 = len;
	uint64_t s = 0;

	res = copy_from_user(&s, size, sizeof(s));
	if (res != TEE_SUCCESS)
		return res;

	res = copy_to_user(size, &len64, sizeof(len64));
	if (res != TEE_SUCCESS)
		return res;

	if (s < len64 || !buffer)
		return TEE_ERROR_SHORT_BUFFER;

	return copy_to_user(buffer, data, len);
}

static TEE_Result pqc_bytes_to_binary(const uint8_t *src, size_t len,
				      void *data, size_t data_len,
				      size_t *offs)
{
	TEE_Result res = TEE_ERROR_GENERIC;
	size_t next_offs = 0;

	res = op_u32_to_binary_helper(len, data, data_len, offs);
	if (res != TEE_SUCCESS)
		return res;

	if (ADD_OVERFLOW(*offs, len, &next_offs))
		return TEE_ERROR_OVERFLOW;

	if (data && next_offs <= data_len)
		memcpy((uint8_t *)data + *offs, src, len);
	*offs = next_offs;

	return TEE_SUCCESS;
}

static bool pqc_bytes_from_binary(uint8_t *dst, size_t len, const void *data,
				  size_t data_len, size_t *offs)
{
	uint32_t s = 0;
	size_t next_offs = 0;

	if (!op_u32_from_binary_helper(&s, data, data_len, offs))
		return false;

	if (s != len || ADD_OVERFLOW(*offs, s, &next_offs) ||
	    next_offs > data_len)
		return false;

	memcpy(dst, (const uint8_t *)data + *offs, s);
	*offs = next_offs;
	return true;
}

static void pqc_buf_clear(struct pqc_buf *b)
{
	if (b->data)
		memzero_explicit(b->data, b->cap);
}

static void pqc_buf_free(struct pqc_buf *b)
{
	pqc_buf_clear(b);
	free(b->data);
	b->data = NULL;
	b->len = 0;
	b->cap = 0;
}

static TEE_Result pqc_buf_copy(struct pqc_buf *dst, const struct pqc_buf *src)
{
	/* Buffers are sized for the parameter set of the object */
	if (!dst->data || !src->data || dst->len != src->len)
		return TEE_ERROR_BAD_PARAMETERS;

	memcpy(dst->data, src->data, src->len);
	return TEE_SUCCESS;
}

static TEE_Result op_attr_pqc_buf_from_user(void *attr, const void *buffer,
					    size_t size)
{
	struct pqc_buf *b = attr;

	if (!b->data || size != b->len)
		return TEE_ERROR_BAD_PARAMETERS;

	return copy_from_user(b->data, buffer, size);
}

static TEE_Result op_attr_pqc_buf_to_user(void *attr,
					  struct ts_session *sess __unused,
					  void *buffer, uint64_t *size)
{
	struct pqc_buf *b = attr;

	return pqc_bytes_to_user(b->data, b->len, buffer, size);
}

static TEE_Result op_attr_pqc_buf_to_binary(void *attr, void *data,
					    size_t data_len, size_t *offs)
{
	struct pqc_buf *b = attr;

	return pqc_bytes_to_binary(b->data, b->len, data, data_len, offs);
}

static bool op_attr_pqc_buf_from_binary(void *attr, const void *data,
					size_t data_len, size_t *offs)
{
	struct pqc_buf *b = attr;

	return b->data && pqc_bytes_from_binary(b->data, b->len, data,
						data_len, offs);
}

static TEE_Result op_attr_pqc_buf_from_obj(void *attr, void *src_attr)
{
	return pqc_buf_copy(attr, src_attr);
}

static void op_attr_pqc_buf_clear(void *attr)
{
	pqc_buf_clear(attr);
}

static void op_attr_pqc_buf_free(void *attr)
{
	pqc_buf_free(attr);
}

/*
 * TEE_ATTR_MLDSA_PRIVATE_VALUE is the 32-byte FIPS 204 seed or the
 * expanded private key, told apart by the length. A key known by its
 * seed reports and stores the seed, the compact form.
 */
static TEE_Result op_attr_mldsa_priv_from_user(void *attr, const void *buffer,
					       size_t size)
{
	struct mldsa_keypair *key = attr;
	TEE_Result res = TEE_ERROR_GENERIC;

	if (!key->seed.data || !key->sk.data)
		return TEE_ERROR_BAD_STATE;

	if (size == key->seed.len) {
		res = copy_from_user(key->seed.data, buffer, size);
		/* Expanded by populate_mldsa_keypair() */
		key->has_seed = !res;
		return res;
	}
	if (size == key->sk.len) {
		key->has_seed = false;
		return copy_from_user(key->sk.data, buffer, size);
	}

	return TEE_ERROR_BAD_PARAMETERS;
}

static TEE_Result op_attr_mldsa_priv_to_user(void *attr,
					     struct ts_session *sess __unused,
					     void *buffer, uint64_t *size)
{
	struct mldsa_keypair *key = attr;

	if (key->has_seed)
		return pqc_bytes_to_user(key->seed.data, key->seed.len,
					 buffer, size);

	return pqc_bytes_to_user(key->sk.data, key->sk.len, buffer, size);
}

/* Serialized as: has_seed (u32), [seed], expanded private key */
static TEE_Result op_attr_mldsa_priv_to_binary(void *attr, void *data,
					       size_t data_len, size_t *offs)
{
	struct mldsa_keypair *key = attr;
	TEE_Result res = TEE_ERROR_GENERIC;

	res = op_u32_to_binary_helper(key->has_seed, data, data_len, offs);
	if (res != TEE_SUCCESS)
		return res;

	if (key->has_seed) {
		res = pqc_bytes_to_binary(key->seed.data, key->seed.len, data,
					  data_len, offs);
		if (res != TEE_SUCCESS)
			return res;
	}

	return pqc_bytes_to_binary(key->sk.data, key->sk.len, data, data_len,
				   offs);
}

static bool op_attr_mldsa_priv_from_binary(void *attr, const void *data,
					   size_t data_len, size_t *offs)
{
	struct mldsa_keypair *key = attr;
	uint32_t has_seed = 0;

	if (!key->seed.data || !key->sk.data)
		return false;

	if (!op_u32_from_binary_helper(&has_seed, data, data_len, offs) ||
	    has_seed > 1)
		return false;

	if (has_seed && !pqc_bytes_from_binary(key->seed.data, key->seed.len,
					       data, data_len, offs))
		return false;

	if (!pqc_bytes_from_binary(key->sk.data, key->sk.len, data, data_len,
				   offs))
		return false;

	key->has_seed = has_seed;
	return true;
}

static TEE_Result op_attr_mldsa_priv_from_obj(void *attr, void *src_attr)
{
	struct mldsa_keypair *key = attr;
	struct mldsa_keypair *src = src_attr;
	TEE_Result res = TEE_ERROR_GENERIC;

	res = pqc_buf_copy(&key->seed, &src->seed);
	if (res != TEE_SUCCESS)
		return res;
	res = pqc_buf_copy(&key->sk, &src->sk);
	if (res != TEE_SUCCESS)
		return res;
	key->has_seed = src->has_seed;

	return TEE_SUCCESS;
}

static void op_attr_mldsa_priv_clear(void *attr)
{
	struct mldsa_keypair *key = attr;

	pqc_buf_clear(&key->seed);
	pqc_buf_clear(&key->sk);
	key->has_seed = false;
}

static void op_attr_mldsa_priv_free(void *attr)
{
	struct mldsa_keypair *key = attr;

	pqc_buf_free(&key->seed);
	pqc_buf_free(&key->sk);
	key->has_seed = false;
}

/*
 * TEE_ATTR_MLDSA_PRIVATE_KEY: an alias of the expanded private key, which
 * ATTR_OPS_INDEX_MLDSA_PRIV serializes, copies and frees.
 */
static TEE_Result op_attr_mldsa_sk_to_binary(void *attr __unused,
					     void *data __unused,
					     size_t data_len __unused,
					     size_t *offs __unused)
{
	return TEE_SUCCESS;
}

static bool op_attr_mldsa_sk_from_binary(void *attr __unused,
					 const void *data __unused,
					 size_t data_len __unused,
					 size_t *offs __unused)
{
	return true;
}

static TEE_Result op_attr_mldsa_sk_from_obj(void *attr __unused,
					    void *src_attr __unused)
{
	return TEE_SUCCESS;
}

static void op_attr_mldsa_sk_clear(void *attr __unused)
{
}

/*
 * TEE_ATTR_MLKEM_IS_SEED: a = 1 if the key pair is known by its seed, b = 0.
 * populate_mlkem_keypair() checks a given value against the other
 * attributes.
 */
static TEE_Result op_attr_mlkem_is_seed_from_user(void *attr __unused,
						  const void *buffer,
						  size_t size)
{
	uint32_t v[2] = { };

	if (size != sizeof(v))
		return TEE_ERROR_GENERIC; /* "can't happen" */
	memcpy(v, buffer, sizeof(v));
	if (v[0] > 1 || v[1])
		return TEE_ERROR_BAD_PARAMETERS;
	return TEE_SUCCESS;
}

static TEE_Result op_attr_mlkem_is_seed_to_user(void *attr,
						struct ts_session *sess __unused,
						void *buffer, uint64_t *size)
{
	struct mlkem_keypair *key = attr;
	uint32_t value[2] = { key->has_seed };
	TEE_Result res = TEE_ERROR_GENERIC;
	uint64_t s = 0;

	res = copy_from_user(&s, size, sizeof(s));
	if (res != TEE_SUCCESS)
		return res;

	if (s < sizeof(value) || !buffer)
		return TEE_ERROR_SHORT_BUFFER;

	return copy_to_user(buffer, value, sizeof(value));
}

static TEE_Result op_attr_mlkem_is_seed_to_binary(void *attr, void *data,
						  size_t data_len,
						  size_t *offs)
{
	struct mlkem_keypair *key = attr;

	return op_u32_to_binary_helper(key->has_seed, data, data_len, offs);
}

static bool op_attr_mlkem_is_seed_from_binary(void *attr, const void *data,
					      size_t data_len, size_t *offs)
{
	struct mlkem_keypair *key = attr;
	uint32_t v = 0;

	if (!op_u32_from_binary_helper(&v, data, data_len, offs) || v > 1)
		return false;
	key->has_seed = v;
	return true;
}

static TEE_Result op_attr_mlkem_is_seed_from_obj(void *attr, void *src_attr)
{
	struct mlkem_keypair *key = attr;
	struct mlkem_keypair *src = src_attr;

	key->has_seed = src->has_seed;
	return TEE_SUCCESS;
}

static void op_attr_mlkem_is_seed_clear(void *attr)
{
	struct mlkem_keypair *key = attr;

	key->has_seed = false;
}

/*
 * SLH-DSA public key halves: TEE_ATTR_SLHDSA_PUBLIC_SEED and
 * TEE_ATTR_SLHDSA_ROOT are PK.seed and PK.root, n bytes each, of the public
 * key buffer. The root frees the buffer, the seed only clears its half.
 */
static uint8_t *slhdsa_pk_half(struct pqc_buf *pk, bool root)
{
	return root ? pk->data + pk->len / 2 : pk->data;
}

static TEE_Result slhdsa_pk_half_from_user(void *attr, const void *buffer,
					   size_t size, bool root)
{
	struct pqc_buf *pk = attr;

	if (!pk->data || size != pk->len / 2)
		return TEE_ERROR_BAD_PARAMETERS;

	return copy_from_user(slhdsa_pk_half(pk, root), buffer, size);
}

static TEE_Result slhdsa_pk_half_to_user(void *attr, void *buffer,
					 uint64_t *size, bool root)
{
	struct pqc_buf *pk = attr;

	return pqc_bytes_to_user(slhdsa_pk_half(pk, root), pk->len / 2,
				 buffer, size);
}

static TEE_Result slhdsa_pk_half_to_binary(void *attr, void *data,
					   size_t data_len, size_t *offs,
					   bool root)
{
	struct pqc_buf *pk = attr;

	return pqc_bytes_to_binary(slhdsa_pk_half(pk, root), pk->len / 2,
				   data, data_len, offs);
}

static bool slhdsa_pk_half_from_binary(void *attr, const void *data,
				       size_t data_len, size_t *offs,
				       bool root)
{
	struct pqc_buf *pk = attr;

	return pk->data && pqc_bytes_from_binary(slhdsa_pk_half(pk, root),
						 pk->len / 2, data, data_len,
						 offs);
}

static TEE_Result slhdsa_pk_half_from_obj(void *attr, void *src_attr,
					  bool root)
{
	struct pqc_buf *pk = attr;
	struct pqc_buf *src = src_attr;

	if (!pk->data || !src->data || pk->len != src->len)
		return TEE_ERROR_BAD_PARAMETERS;

	memcpy(slhdsa_pk_half(pk, root), slhdsa_pk_half(src, root),
	       pk->len / 2);
	return TEE_SUCCESS;
}

static void slhdsa_pk_half_clear(void *attr, bool root)
{
	struct pqc_buf *pk = attr;

	if (pk->data)
		memset(slhdsa_pk_half(pk, root), 0, pk->len / 2);
}

#define SLHDSA_PK_HALF_OPS(name, root)					\
static TEE_Result op_attr_slhdsa_##name##_from_user(void *attr,		\
						    const void *buffer,	\
						    size_t size)	\
{									\
	return slhdsa_pk_half_from_user(attr, buffer, size, root);	\
}									\
									\
static TEE_Result							\
op_attr_slhdsa_##name##_to_user(void *attr,				\
				struct ts_session *sess __unused,	\
				void *buffer, uint64_t *size)		\
{									\
	return slhdsa_pk_half_to_user(attr, buffer, size, root);	\
}									\
									\
static TEE_Result op_attr_slhdsa_##name##_to_binary(void *attr,		\
						    void *data,		\
						    size_t data_len,	\
						    size_t *offs)	\
{									\
	return slhdsa_pk_half_to_binary(attr, data, data_len, offs,	\
					root);				\
}									\
									\
static bool op_attr_slhdsa_##name##_from_binary(void *attr,		\
						const void *data,	\
						size_t data_len,	\
						size_t *offs)		\
{									\
	return slhdsa_pk_half_from_binary(attr, data, data_len, offs,	\
					  root);			\
}									\
									\
static TEE_Result op_attr_slhdsa_##name##_from_obj(void *attr,		\
						   void *src_attr)	\
{									\
	return slhdsa_pk_half_from_obj(attr, src_attr, root);		\
}									\
									\
static void op_attr_slhdsa_##name##_clear(void *attr)			\
{									\
	slhdsa_pk_half_clear(attr, root);				\
}

SLHDSA_PK_HALF_OPS(pk_seed, false)
SLHDSA_PK_HALF_OPS(pk_root, true)

static void op_attr_slhdsa_pk_root_free(void *attr)
{
	pqc_buf_free(attr);
}

/*
 * The parameter set of an SLH-DSA key, enum slhdsa_param_set, follows FIPS
 * 205 table 2: SHA2 or SHAKE in bit 0 and s or f in bit 1 of
 * param_set - 1, and n in the bits above. The object is allocated for the
 * SHA2 "s" set of its size, TEE_ATTR_HASH_TYPE and TEE_ATTR_OPTIMIZATION
 * select the others.
 */
#define SLHDSA_PS_SHAKE		BIT(0)
#define SLHDSA_PS_FAST		BIT(1)

static void slhdsa_ps_set(uint32_t *param_set, uint32_t bit, bool set)
{
	if (set)
		*param_set = ((*param_set - 1) | bit) + 1;
	else
		*param_set = ((*param_set - 1) & ~bit) + 1;
}

static bool slhdsa_ps_get(uint32_t param_set, uint32_t bit)
{
	return (param_set - 1) & bit;
}

/* GP v1.4 TEE_ATTR_HASH_TYPE: TEE_ALG_SHA256 (SHA2) or TEE_ALG_SHAKE256 */
static TEE_Result slhdsa_hash_from_value(uint32_t a, bool *shake)
{
	if (a == TEE_ALG_SHA256)
		*shake = false;
	else if (a == TEE_ALG_SHAKE256)
		*shake = true;
	else
		return TEE_ERROR_BAD_PARAMETERS;
	return TEE_SUCCESS;
}

static TEE_Result slhdsa_opt_from_value(uint32_t a, bool *fast)
{
	if (a == TEE_ATTR_SLHDSA_SMALL)
		*fast = false;
	else if (a == TEE_ATTR_SLHDSA_FAST)
		*fast = true;
	else
		return TEE_ERROR_BAD_PARAMETERS;
	return TEE_SUCCESS;
}

static TEE_Result slhdsa_value_to_user(uint32_t a, void *buffer,
				       uint64_t *size)
{
	uint32_t value[2] = { a };
	TEE_Result res = TEE_ERROR_GENERIC;
	uint64_t s = 0;

	res = copy_from_user(&s, size, sizeof(s));
	if (res != TEE_SUCCESS)
		return res;

	if (s < sizeof(value) || !buffer)
		return TEE_ERROR_SHORT_BUFFER;

	return copy_to_user(buffer, value, sizeof(value));
}

static TEE_Result op_attr_slhdsa_hash_from_user(void *attr,
						const void *buffer,
						size_t size)
{
	uint32_t v[2] = { };
	bool shake = false;

	if (size != sizeof(v))
		return TEE_ERROR_GENERIC; /* "can't happen" */
	memcpy(v, buffer, sizeof(v));
	if (v[1] || slhdsa_hash_from_value(v[0], &shake))
		return TEE_ERROR_BAD_PARAMETERS;
	slhdsa_ps_set(attr, SLHDSA_PS_SHAKE, shake);
	return TEE_SUCCESS;
}

static TEE_Result op_attr_slhdsa_hash_to_user(void *attr,
					      struct ts_session *sess __unused,
					      void *buffer, uint64_t *size)
{
	uint32_t *ps = attr;

	return slhdsa_value_to_user(slhdsa_ps_get(*ps, SLHDSA_PS_SHAKE) ?
				    TEE_ALG_SHAKE256 : TEE_ALG_SHA256,
				    buffer, size);
}

static TEE_Result op_attr_slhdsa_opt_from_user(void *attr,
					       const void *buffer,
					       size_t size)
{
	uint32_t v[2] = { };
	bool fast = false;

	if (size != sizeof(v))
		return TEE_ERROR_GENERIC; /* "can't happen" */
	memcpy(v, buffer, sizeof(v));
	if (v[1] || slhdsa_opt_from_value(v[0], &fast))
		return TEE_ERROR_BAD_PARAMETERS;
	slhdsa_ps_set(attr, SLHDSA_PS_FAST, fast);
	return TEE_SUCCESS;
}

static TEE_Result op_attr_slhdsa_opt_to_user(void *attr,
					     struct ts_session *sess __unused,
					     void *buffer, uint64_t *size)
{
	uint32_t *ps = attr;

	return slhdsa_value_to_user(slhdsa_ps_get(*ps, SLHDSA_PS_FAST) ?
				    TEE_ATTR_SLHDSA_FAST :
				    TEE_ATTR_SLHDSA_SMALL, buffer, size);
}

static TEE_Result slhdsa_bit_to_binary(uint32_t *ps, uint32_t bit,
				       void *data, size_t data_len,
				       size_t *offs)
{
	return op_u32_to_binary_helper(slhdsa_ps_get(*ps, bit), data,
				       data_len, offs);
}

static bool slhdsa_bit_from_binary(uint32_t *ps, uint32_t bit,
				   const void *data, size_t data_len,
				   size_t *offs)
{
	uint32_t v = 0;

	if (!op_u32_from_binary_helper(&v, data, data_len, offs) || v > 1)
		return false;
	slhdsa_ps_set(ps, bit, v);
	return true;
}

static TEE_Result op_attr_slhdsa_hash_to_binary(void *attr, void *data,
						size_t data_len, size_t *offs)
{
	return slhdsa_bit_to_binary(attr, SLHDSA_PS_SHAKE, data, data_len,
				    offs);
}

static bool op_attr_slhdsa_hash_from_binary(void *attr, const void *data,
					    size_t data_len, size_t *offs)
{
	return slhdsa_bit_from_binary(attr, SLHDSA_PS_SHAKE, data, data_len,
				      offs);
}

static TEE_Result op_attr_slhdsa_hash_from_obj(void *attr, void *src_attr)
{
	uint32_t *src = src_attr;

	slhdsa_ps_set(attr, SLHDSA_PS_SHAKE,
		      slhdsa_ps_get(*src, SLHDSA_PS_SHAKE));
	return TEE_SUCCESS;
}

static void op_attr_slhdsa_hash_clear(void *attr)
{
	slhdsa_ps_set(attr, SLHDSA_PS_SHAKE, false);
}

static TEE_Result op_attr_slhdsa_opt_to_binary(void *attr, void *data,
					       size_t data_len, size_t *offs)
{
	return slhdsa_bit_to_binary(attr, SLHDSA_PS_FAST, data, data_len,
				    offs);
}

static bool op_attr_slhdsa_opt_from_binary(void *attr, const void *data,
					   size_t data_len, size_t *offs)
{
	return slhdsa_bit_from_binary(attr, SLHDSA_PS_FAST, data, data_len,
				      offs);
}

static TEE_Result op_attr_slhdsa_opt_from_obj(void *attr, void *src_attr)
{
	uint32_t *src = src_attr;

	slhdsa_ps_set(attr, SLHDSA_PS_FAST,
		      slhdsa_ps_get(*src, SLHDSA_PS_FAST));
	return TEE_SUCCESS;
}

static void op_attr_slhdsa_opt_clear(void *attr)
{
	slhdsa_ps_set(attr, SLHDSA_PS_FAST, false);
}

static const struct attr_ops attr_ops[] = {
	[ATTR_OPS_INDEX_SECRET] = {
		.from_user = op_attr_secret_value_from_user,
		.to_user = op_attr_secret_value_to_user,
		.to_binary = op_attr_secret_value_to_binary,
		.from_binary = op_attr_secret_value_from_binary,
		.from_obj = op_attr_secret_value_from_obj,
		.free = op_attr_secret_value_clear, /* not a typo */
		.clear = op_attr_secret_value_clear,
	},
	[ATTR_OPS_INDEX_BIGNUM] = {
		.from_user = op_attr_bignum_from_user,
		.to_user = op_attr_bignum_to_user,
		.to_binary = op_attr_bignum_to_binary,
		.from_binary = op_attr_bignum_from_binary,
		.from_obj = op_attr_bignum_from_obj,
		.free = op_attr_bignum_free,
		.clear = op_attr_bignum_clear,
	},
	[ATTR_OPS_INDEX_VALUE] = {
		.from_user = op_attr_value_from_user,
		.to_user = op_attr_value_to_user,
		.to_binary = op_attr_value_to_binary,
		.from_binary = op_attr_value_from_binary,
		.from_obj = op_attr_value_from_obj,
		.free = op_attr_value_clear, /* not a typo */
		.clear = op_attr_value_clear,
	},
	[ATTR_OPS_INDEX_25519] = RAW_KEY_ATTR_OPS(25519),
	[ATTR_OPS_INDEX_448] = RAW_KEY_ATTR_OPS(448),
	[ATTR_OPS_INDEX_ED448] = RAW_KEY_ATTR_OPS(ed448),
	[ATTR_OPS_INDEX_PQC_BUF] = {
		.from_user = op_attr_pqc_buf_from_user,
		.to_user = op_attr_pqc_buf_to_user,
		.to_binary = op_attr_pqc_buf_to_binary,
		.from_binary = op_attr_pqc_buf_from_binary,
		.from_obj = op_attr_pqc_buf_from_obj,
		.free = op_attr_pqc_buf_free,
		.clear = op_attr_pqc_buf_clear,
	},
	[ATTR_OPS_INDEX_MLDSA_PRIV] = {
		.from_user = op_attr_mldsa_priv_from_user,
		.to_user = op_attr_mldsa_priv_to_user,
		.to_binary = op_attr_mldsa_priv_to_binary,
		.from_binary = op_attr_mldsa_priv_from_binary,
		.from_obj = op_attr_mldsa_priv_from_obj,
		.free = op_attr_mldsa_priv_free,
		.clear = op_attr_mldsa_priv_clear,
	},
	[ATTR_OPS_INDEX_MLDSA_SK] = {
		.from_user = op_attr_pqc_buf_from_user,
		.to_user = op_attr_pqc_buf_to_user,
		.to_binary = op_attr_mldsa_sk_to_binary,
		.from_binary = op_attr_mldsa_sk_from_binary,
		.from_obj = op_attr_mldsa_sk_from_obj,
		.free = op_attr_mldsa_sk_clear,	/* not a typo */
		.clear = op_attr_mldsa_sk_clear,
	},
	[ATTR_OPS_INDEX_MLKEM_IS_SEED] = {
		.from_user = op_attr_mlkem_is_seed_from_user,
		.to_user = op_attr_mlkem_is_seed_to_user,
		.to_binary = op_attr_mlkem_is_seed_to_binary,
		.from_binary = op_attr_mlkem_is_seed_from_binary,
		.from_obj = op_attr_mlkem_is_seed_from_obj,
		.free = op_attr_mlkem_is_seed_clear, /* not a typo */
		.clear = op_attr_mlkem_is_seed_clear,
	},
	[ATTR_OPS_INDEX_SLHDSA_PK_SEED] = {
		.from_user = op_attr_slhdsa_pk_seed_from_user,
		.to_user = op_attr_slhdsa_pk_seed_to_user,
		.to_binary = op_attr_slhdsa_pk_seed_to_binary,
		.from_binary = op_attr_slhdsa_pk_seed_from_binary,
		.from_obj = op_attr_slhdsa_pk_seed_from_obj,
		/* The buffer is freed with the root */
		.free = op_attr_slhdsa_pk_seed_clear,
		.clear = op_attr_slhdsa_pk_seed_clear,
	},
	[ATTR_OPS_INDEX_SLHDSA_PK_ROOT] = {
		.from_user = op_attr_slhdsa_pk_root_from_user,
		.to_user = op_attr_slhdsa_pk_root_to_user,
		.to_binary = op_attr_slhdsa_pk_root_to_binary,
		.from_binary = op_attr_slhdsa_pk_root_from_binary,
		.from_obj = op_attr_slhdsa_pk_root_from_obj,
		.free = op_attr_slhdsa_pk_root_free,
		.clear = op_attr_slhdsa_pk_root_clear,
	},
	[ATTR_OPS_INDEX_SLHDSA_HASH] = {
		.from_user = op_attr_slhdsa_hash_from_user,
		.to_user = op_attr_slhdsa_hash_to_user,
		.to_binary = op_attr_slhdsa_hash_to_binary,
		.from_binary = op_attr_slhdsa_hash_from_binary,
		.from_obj = op_attr_slhdsa_hash_from_obj,
		.free = op_attr_slhdsa_hash_clear, /* not a typo */
		.clear = op_attr_slhdsa_hash_clear,
	},
	[ATTR_OPS_INDEX_SLHDSA_OPT] = {
		.from_user = op_attr_slhdsa_opt_from_user,
		.to_user = op_attr_slhdsa_opt_to_user,
		.to_binary = op_attr_slhdsa_opt_to_binary,
		.from_binary = op_attr_slhdsa_opt_from_binary,
		.from_obj = op_attr_slhdsa_opt_from_obj,
		.free = op_attr_slhdsa_opt_clear, /* not a typo */
		.clear = op_attr_slhdsa_opt_clear,
	},
};

static TEE_Result get_user_u64_as_size_t(size_t *dst, uint64_t *src)
{
	uint64_t d = 0;
	TEE_Result res = copy_from_user(&d, src, sizeof(d));

	/*
	 * On 32-bit systems a size_t can't hold a uint64_t so we need to
	 * check that the value isn't too large.
	 */
	if (!res && ADD_OVERFLOW(0, d, dst))
		return TEE_ERROR_OVERFLOW;

	return res;
}

static TEE_Result put_user_u64(uint64_t *dst, size_t value)
{
	uint64_t v = value;

	return copy_to_user(dst, &v, sizeof(v));
}

TEE_Result syscall_cryp_obj_get_info(unsigned long obj,
				     struct utee_object_info *info)
{
	struct ts_session *sess = ts_get_current_session();
	struct utee_object_info o_info = { };
	TEE_Result res = TEE_SUCCESS;
	struct tee_obj *o = NULL;

	res = tee_obj_get(to_user_ta_ctx(sess->ctx),
			  uref_to_vaddr(obj), &o);
	if (res != TEE_SUCCESS)
		goto exit;

	o_info.obj_type = o->info.objectType;
	o_info.obj_size = o->info.objectSize;
	o_info.max_obj_size = o->info.maxObjectSize;
	if (o->info.handleFlags & TEE_HANDLE_FLAG_PERSISTENT) {
		tee_pobj_lock_usage(o->pobj);
		o_info.obj_usage = o->pobj->obj_info_usage;
		tee_pobj_unlock_usage(o->pobj);
	} else {
		o_info.obj_usage = o->info.objectUsage;
	}
	o_info.data_size = o->info.dataSize;
	o_info.data_pos = o->info.dataPosition;
	o_info.handle_flags = o->info.handleFlags;
	res = copy_to_user_private(info, &o_info, sizeof(o_info));

exit:
	return res;
}

TEE_Result syscall_cryp_obj_restrict_usage(unsigned long obj,
			unsigned long usage)
{
	struct ts_session *sess = ts_get_current_session();
	TEE_Result res = TEE_SUCCESS;
	struct tee_obj *o = NULL;

	res = tee_obj_get(to_user_ta_ctx(sess->ctx), uref_to_vaddr(obj), &o);
	if (res)
		return res;

	if (o->info.handleFlags & TEE_HANDLE_FLAG_PERSISTENT) {
		uint32_t new_usage = 0;

		tee_pobj_lock_usage(o->pobj);
		new_usage = o->pobj->obj_info_usage & usage;
		res = tee_svc_storage_write_usage(o, new_usage);
		if (!res)
			o->pobj->obj_info_usage = new_usage;
		tee_pobj_unlock_usage(o->pobj);
	} else {
		o->info.objectUsage &= usage;
	}

	return res;
}

static int tee_svc_cryp_obj_find_type_attr_idx(
		uint32_t attr_id,
		const struct tee_cryp_obj_type_props *type_props)
{
	size_t n;

	for (n = 0; n < type_props->num_type_attrs; n++) {
		if (attr_id == type_props->type_attrs[n].attr_id)
			return n;
	}
	return -1;
}

static const struct tee_cryp_obj_type_props *tee_svc_find_type_props(
		TEE_ObjectType obj_type)
{
	size_t n;

	for (n = 0; n < ARRAY_SIZE(tee_cryp_obj_props); n++) {
		if (tee_cryp_obj_props[n].obj_type == obj_type)
			return tee_cryp_obj_props + n;
	}

	return NULL;
}

/* Set an attribute on an object */
static void set_attribute(struct tee_obj *o,
			  const struct tee_cryp_obj_type_props *props,
			  uint32_t attr)
{
	int idx = tee_svc_cryp_obj_find_type_attr_idx(attr, props);

	if (idx < 0)
		return;
	o->have_attrs |= BIT(idx);
}

/* Get an attribute on an object */
static uint32_t get_attribute(const struct tee_obj *o,
			      const struct tee_cryp_obj_type_props *props,
			      uint32_t attr)
{
	int idx = tee_svc_cryp_obj_find_type_attr_idx(attr, props);

	if (idx < 0)
		return 0;
	return o->have_attrs & BIT(idx);
}

TEE_Result syscall_cryp_obj_get_attr(unsigned long obj, unsigned long attr_id,
			void *buffer, uint64_t *size)
{
	struct ts_session *sess = ts_get_current_session();
	TEE_Result res = TEE_SUCCESS;
	struct tee_obj *o = NULL;
	const struct tee_cryp_obj_type_props *type_props = NULL;
	int idx = 0;
	const struct attr_ops *ops = NULL;
	void *attr = NULL;
	uint32_t obj_usage = 0;

	res = tee_obj_get(to_user_ta_ctx(sess->ctx), uref_to_vaddr(obj), &o);
	if (res != TEE_SUCCESS)
		return TEE_ERROR_ITEM_NOT_FOUND;

	/* Check that the object is initialized */
	if (!(o->info.handleFlags & TEE_HANDLE_FLAG_INITIALIZED))
		return TEE_ERROR_BAD_PARAMETERS;

	/* Check that getting the attribute is allowed */
	if (!TEE_ATTR_IS_PUBLIC(attr_id)) {
		if (o->info.handleFlags & TEE_HANDLE_FLAG_PERSISTENT) {
			tee_pobj_lock_usage(o->pobj);
			obj_usage = o->pobj->obj_info_usage;
			tee_pobj_unlock_usage(o->pobj);
		} else {
			obj_usage = o->info.objectUsage;
		}
		if (!(obj_usage & TEE_USAGE_EXTRACTABLE))
			return TEE_ERROR_BAD_PARAMETERS;
	}

	type_props = tee_svc_find_type_props(o->info.objectType);
	if (!type_props) {
		/* Unknown object type, "can't happen" */
		return TEE_ERROR_BAD_STATE;
	}

	idx = tee_svc_cryp_obj_find_type_attr_idx(attr_id, type_props);
	if ((idx < 0) || ((o->have_attrs & (1 << idx)) == 0))
		return TEE_ERROR_ITEM_NOT_FOUND;

	ops = attr_ops + type_props->type_attrs[idx].ops_index;
	attr = (uint8_t *)o->attr + type_props->type_attrs[idx].raw_offs;
	return ops->to_user(attr, sess, buffer, size);
}

void tee_obj_attr_free(struct tee_obj *o)
{
	const struct tee_cryp_obj_type_props *tp;
	size_t n;

	if (!o->attr)
		return;
	tp = tee_svc_find_type_props(o->info.objectType);
	if (!tp)
		return;

	for (n = 0; n < tp->num_type_attrs; n++) {
		const struct tee_cryp_obj_type_attrs *ta = tp->type_attrs + n;

		attr_ops[ta->ops_index].free((uint8_t *)o->attr + ta->raw_offs);
	}
}

void tee_obj_attr_clear(struct tee_obj *o)
{
	const struct tee_cryp_obj_type_props *tp;
	size_t n;

	if (!o->attr)
		return;
	tp = tee_svc_find_type_props(o->info.objectType);
	if (!tp)
		return;

	for (n = 0; n < tp->num_type_attrs; n++) {
		const struct tee_cryp_obj_type_attrs *ta = tp->type_attrs + n;

		attr_ops[ta->ops_index].clear((uint8_t *)o->attr +
					      ta->raw_offs);
	}
}

TEE_Result tee_obj_attr_to_binary(struct tee_obj *o, void *data,
				  size_t *data_len)
{
	const struct tee_cryp_obj_type_props *tp;
	size_t n;
	size_t offs = 0;
	size_t len = data ? *data_len : 0;
	TEE_Result res;

	if (o->info.objectType == TEE_TYPE_DATA) {
		*data_len = 0;
		return TEE_SUCCESS; /* pure data object */
	}
	if (!o->attr)
		return TEE_ERROR_BAD_STATE;
	tp = tee_svc_find_type_props(o->info.objectType);
	if (!tp)
		return TEE_ERROR_BAD_STATE;

	for (n = 0; n < tp->num_type_attrs; n++) {
		const struct tee_cryp_obj_type_attrs *ta = tp->type_attrs + n;
		void *attr = (uint8_t *)o->attr + ta->raw_offs;

		res = attr_ops[ta->ops_index].to_binary(attr, data, len, &offs);
		if (res != TEE_SUCCESS)
			return res;
	}

	*data_len = offs;
	if (data && offs > len)
		return TEE_ERROR_SHORT_BUFFER;
	return TEE_SUCCESS;
}

/* The SHA2 "s" parameter set of the key size, 8n */
static uint32_t slhdsa_alloc_param_set(uint32_t key_size)
{
	switch (key_size) {
	case 128:
		return SLHDSA_SHA2_128S;
	case 192:
		return SLHDSA_SHA2_192S;
	case 256:
		return SLHDSA_SHA2_256S;
	default:
		return 0;
	}
}

/* The parameter set of a post-quantum key, 0 for another key */
static uint32_t pqc_param_set(const struct tee_obj *o)
{
	switch (o->info.objectType) {
	case TEE_TYPE_MLDSA_KEYPAIR:
		return ((struct mldsa_keypair *)o->attr)->param_set;
	case TEE_TYPE_MLDSA_PUBLIC_KEY:
		return ((struct mldsa_public_key *)o->attr)->param_set;
	case TEE_TYPE_MLKEM_KEYPAIR:
		return ((struct mlkem_keypair *)o->attr)->param_set;
	case TEE_TYPE_MLKEM_PUBLIC_KEY:
		return ((struct mlkem_public_key *)o->attr)->param_set;
	case TEE_TYPE_SLHDSA_KEYPAIR:
		return ((struct slhdsa_keypair *)o->attr)->param_set;
	case TEE_TYPE_SLHDSA_PUBLIC_KEY:
		return ((struct slhdsa_public_key *)o->attr)->param_set;
	default:
		return 0;
	}
}

/*
 * Make post-quantum key object @o one of @param_set, of any set up to the
 * one it is allocated for. Other objects are left alone.
 */
static TEE_Result pqc_set_param_set(struct tee_obj *o, uint32_t param_set)
{
	switch (o->info.objectType) {
	case TEE_TYPE_MLDSA_KEYPAIR:
		return crypto_mldsa_keypair_set_param_set(o->attr, param_set);
	case TEE_TYPE_MLDSA_PUBLIC_KEY:
		return crypto_mldsa_public_key_set_param_set(o->attr,
							     param_set);
	case TEE_TYPE_MLKEM_KEYPAIR:
		return crypto_mlkem_keypair_set_param_set(o->attr, param_set);
	case TEE_TYPE_MLKEM_PUBLIC_KEY:
		return crypto_mlkem_public_key_set_param_set(o->attr,
							     param_set);
	case TEE_TYPE_SLHDSA_KEYPAIR:
		return crypto_slhdsa_keypair_set_param_set(o->attr, param_set);
	case TEE_TYPE_SLHDSA_PUBLIC_KEY:
		return crypto_slhdsa_public_key_set_param_set(o->attr,
							      param_set);
	default:
		return TEE_SUCCESS;
	}
}

/* The parameter set of post-quantum key object @o of its size */
static uint32_t pqc_size_param_set(const struct tee_obj *o)
{
	if (o->info.objectType == TEE_TYPE_SLHDSA_KEYPAIR ||
	    o->info.objectType == TEE_TYPE_SLHDSA_PUBLIC_KEY)
		return slhdsa_alloc_param_set(o->info.objectSize);
	return o->info.objectSize;
}

TEE_Result tee_obj_attr_from_binary(struct tee_obj *o, const void *data,
				    size_t data_len)
{
	const struct tee_cryp_obj_type_props *tp;
	size_t n;
	size_t offs = 0;

	if (o->info.objectType == TEE_TYPE_DATA)
		return TEE_SUCCESS; /* pure data object */
	if (!o->attr)
		return TEE_ERROR_BAD_STATE;
	tp = tee_svc_find_type_props(o->info.objectType);
	if (!tp)
		return TEE_ERROR_BAD_STATE;

	/*
	 * A post-quantum key stored with a parameter set smaller than the
	 * object's maximum: its size gives the set, and the stored values
	 * have its sizes
	 */
	if (o->info.objectSize && pqc_param_set(o) &&
	    pqc_set_param_set(o, pqc_size_param_set(o)))
		return TEE_ERROR_CORRUPT_OBJECT;

	for (n = 0; n < tp->num_type_attrs; n++) {
		const struct tee_cryp_obj_type_attrs *ta = tp->type_attrs + n;
		void *attr = (uint8_t *)o->attr + ta->raw_offs;

		if (!attr_ops[ta->ops_index].from_binary(attr, data, data_len,
							 &offs))
			return TEE_ERROR_CORRUPT_OBJECT;
	}
	return TEE_SUCCESS;
}

TEE_Result tee_obj_attr_copy_from(struct tee_obj *o, const struct tee_obj *src)
{
	TEE_Result res;
	const struct tee_cryp_obj_type_props *tp;
	const struct tee_cryp_obj_type_attrs *ta;
	size_t n;
	uint32_t have_attrs = 0;
	void *attr;
	void *src_attr;

	if (o->info.objectType == TEE_TYPE_DATA)
		return TEE_SUCCESS; /* pure data object */
	if (!o->attr)
		return TEE_ERROR_BAD_STATE;
	tp = tee_svc_find_type_props(o->info.objectType);
	if (!tp)
		return TEE_ERROR_BAD_STATE;

	/*
	 * A post-quantum key of a smaller parameter set than the object is
	 * allocated for, as the key of an operation of a larger maximum
	 * size: the object takes the set of the key first. The types are
	 * checked below.
	 */
	if (pqc_param_set(src) && pqc_param_set(o) &&
	    (o->info.objectType & 0xffff) == (src->info.objectType & 0xffff)) {
		res = pqc_set_param_set(o, pqc_param_set(src));
		if (res != TEE_SUCCESS)
			return res;
	}

	if (o->info.objectType == src->info.objectType) {
		have_attrs = src->have_attrs;
		for (n = 0; n < tp->num_type_attrs; n++) {
			ta = tp->type_attrs + n;
			attr = (uint8_t *)o->attr + ta->raw_offs;
			src_attr = (uint8_t *)src->attr + ta->raw_offs;
			res = attr_ops[ta->ops_index].from_obj(attr, src_attr);
			if (res != TEE_SUCCESS)
				return res;
		}
	} else {
		const struct tee_cryp_obj_type_props *tp_src;
		int idx;

		if (o->info.objectType == TEE_TYPE_RSA_PUBLIC_KEY) {
			if (src->info.objectType != TEE_TYPE_RSA_KEYPAIR)
				return TEE_ERROR_BAD_PARAMETERS;
		} else if (o->info.objectType == TEE_TYPE_DSA_PUBLIC_KEY) {
			if (src->info.objectType != TEE_TYPE_DSA_KEYPAIR)
				return TEE_ERROR_BAD_PARAMETERS;
		} else if (o->info.objectType == TEE_TYPE_ECDSA_PUBLIC_KEY) {
			if (src->info.objectType != TEE_TYPE_ECDSA_KEYPAIR)
				return TEE_ERROR_BAD_PARAMETERS;
		} else if (o->info.objectType == TEE_TYPE_ECDH_PUBLIC_KEY) {
			if (src->info.objectType != TEE_TYPE_ECDH_KEYPAIR)
				return TEE_ERROR_BAD_PARAMETERS;
		} else if (o->info.objectType == TEE_TYPE_SM2_DSA_PUBLIC_KEY) {
			if (src->info.objectType != TEE_TYPE_SM2_DSA_KEYPAIR)
				return TEE_ERROR_BAD_PARAMETERS;
		} else if (o->info.objectType == TEE_TYPE_SM2_PKE_PUBLIC_KEY) {
			if (src->info.objectType != TEE_TYPE_SM2_PKE_KEYPAIR)
				return TEE_ERROR_BAD_PARAMETERS;
		} else if (o->info.objectType == TEE_TYPE_SM2_KEP_PUBLIC_KEY) {
			if (src->info.objectType != TEE_TYPE_SM2_KEP_KEYPAIR)
				return TEE_ERROR_BAD_PARAMETERS;
		} else if (o->info.objectType == TEE_TYPE_ED25519_PUBLIC_KEY) {
			if (src->info.objectType != TEE_TYPE_ED25519_KEYPAIR)
				return TEE_ERROR_BAD_PARAMETERS;
		} else if (o->info.objectType == TEE_TYPE_ED448_PUBLIC_KEY) {
			if (src->info.objectType != TEE_TYPE_ED448_KEYPAIR)
				return TEE_ERROR_BAD_PARAMETERS;
		} else if (o->info.objectType == TEE_TYPE_X25519_PUBLIC_KEY) {
			if (src->info.objectType != TEE_TYPE_X25519_KEYPAIR)
				return TEE_ERROR_BAD_PARAMETERS;
		} else if (o->info.objectType == TEE_TYPE_X448_PUBLIC_KEY) {
			if (src->info.objectType != TEE_TYPE_X448_KEYPAIR)
				return TEE_ERROR_BAD_PARAMETERS;
		} else if (o->info.objectType == TEE_TYPE_MLDSA_PUBLIC_KEY) {
			if (src->info.objectType != TEE_TYPE_MLDSA_KEYPAIR)
				return TEE_ERROR_BAD_PARAMETERS;
		} else if (o->info.objectType == TEE_TYPE_MLKEM_PUBLIC_KEY) {
			if (src->info.objectType != TEE_TYPE_MLKEM_KEYPAIR)
				return TEE_ERROR_BAD_PARAMETERS;
		} else if (o->info.objectType == TEE_TYPE_SLHDSA_PUBLIC_KEY) {
			if (src->info.objectType != TEE_TYPE_SLHDSA_KEYPAIR)
				return TEE_ERROR_BAD_PARAMETERS;
		} else {
			return TEE_ERROR_BAD_PARAMETERS;
		}

		tp_src = tee_svc_find_type_props(src->info.objectType);
		if (!tp_src)
			return TEE_ERROR_BAD_STATE;

		have_attrs = BIT32(tp->num_type_attrs) - 1;
		for (n = 0; n < tp->num_type_attrs; n++) {
			ta = tp->type_attrs + n;

			idx = tee_svc_cryp_obj_find_type_attr_idx(ta->attr_id,
								  tp_src);
			if (idx < 0)
				return TEE_ERROR_BAD_STATE;

			attr = (uint8_t *)o->attr + ta->raw_offs;
			src_attr = (uint8_t *)src->attr +
				   tp_src->type_attrs[idx].raw_offs;
			res = attr_ops[ta->ops_index].from_obj(attr, src_attr);
			if (res != TEE_SUCCESS)
				return res;
		}
	}

	o->have_attrs = have_attrs;
	return TEE_SUCCESS;
}

static bool is_gp_legacy_des_key_size(TEE_ObjectType type, size_t sz)
{
	return IS_ENABLED(CFG_COMPAT_GP10_DES) &&
	       ((type == TEE_TYPE_DES && sz == 56) ||
		(type == TEE_TYPE_DES3 && (sz == 112 || sz == 168)));
}

static TEE_Result check_key_size(const struct tee_cryp_obj_type_props *props,
				 size_t key_size)
{
	size_t sz = key_size;

	/*
	 * In GP Internal API Specification 1.0 the partity bits aren't
	 * counted when telling the size of the key in bits so add them
	 * here if missing.
	 */
	if (is_gp_legacy_des_key_size(props->obj_type, sz))
		sz += sz / 7;

	if (sz % props->quanta != 0)
		return TEE_ERROR_NOT_SUPPORTED;
	if (sz < props->min_size)
		return TEE_ERROR_NOT_SUPPORTED;
	if (sz > props->max_size)
		return TEE_ERROR_NOT_SUPPORTED;

	return TEE_SUCCESS;
}

TEE_Result tee_obj_set_type(struct tee_obj *o, uint32_t obj_type,
			    size_t max_key_size)
{
	TEE_Result res = TEE_SUCCESS;
	const struct tee_cryp_obj_type_props *type_props;

	/* Can only set type for newly allocated objs */
	if (o->attr)
		return TEE_ERROR_BAD_STATE;

	/*
	 * Verify that maxObjectSize is supported and find out how
	 * much should be allocated.
	 */

	if (obj_type == TEE_TYPE_DATA) {
		if (max_key_size)
			return TEE_ERROR_NOT_SUPPORTED;
	} else {
		/* Find description of object */
		type_props = tee_svc_find_type_props(obj_type);
		if (!type_props)
			return TEE_ERROR_NOT_SUPPORTED;

		/* Check that max_key_size follows restrictions */
		res = check_key_size(type_props, max_key_size);
		if (res)
			return res;

		o->attr = calloc(1, type_props->alloc_size);
		if (!o->attr)
			return TEE_ERROR_OUT_OF_MEMORY;
	}

	/* If we have a key structure, pre-allocate the bignums inside */
	switch (obj_type) {
	case TEE_TYPE_RSA_PUBLIC_KEY:
		res = crypto_acipher_alloc_rsa_public_key(o->attr,
							  max_key_size);
		break;
	case TEE_TYPE_RSA_KEYPAIR:
		res = crypto_acipher_alloc_rsa_keypair(o->attr, max_key_size);
		break;
	case TEE_TYPE_DSA_PUBLIC_KEY:
		res = crypto_acipher_alloc_dsa_public_key(o->attr,
							  max_key_size);
		break;
	case TEE_TYPE_DSA_KEYPAIR:
		res = crypto_acipher_alloc_dsa_keypair(o->attr, max_key_size);
		break;
	case TEE_TYPE_DH_KEYPAIR:
		res = crypto_acipher_alloc_dh_keypair(o->attr, max_key_size);
		break;
	case TEE_TYPE_ECDSA_PUBLIC_KEY:
	case TEE_TYPE_ECDH_PUBLIC_KEY:
	case TEE_TYPE_SM2_DSA_PUBLIC_KEY:
	case TEE_TYPE_SM2_PKE_PUBLIC_KEY:
	case TEE_TYPE_SM2_KEP_PUBLIC_KEY:
		res = crypto_acipher_alloc_ecc_public_key(o->attr, obj_type,
							  max_key_size);
		break;
	case TEE_TYPE_ECDSA_KEYPAIR:
	case TEE_TYPE_ECDH_KEYPAIR:
	case TEE_TYPE_SM2_DSA_KEYPAIR:
	case TEE_TYPE_SM2_PKE_KEYPAIR:
	case TEE_TYPE_SM2_KEP_KEYPAIR:
		res = crypto_acipher_alloc_ecc_keypair(o->attr, obj_type,
						       max_key_size);
		break;
	case TEE_TYPE_X25519_KEYPAIR:
		res = crypto_acipher_alloc_x25519_keypair(o->attr,
							  max_key_size);
		break;
	case TEE_TYPE_X448_KEYPAIR:
		res = crypto_acipher_alloc_x448_keypair(o->attr,
							max_key_size);
		break;
	case TEE_TYPE_ED25519_KEYPAIR:
		res = crypto_acipher_alloc_ed25519_keypair(o->attr,
							   max_key_size);
		break;
	case TEE_TYPE_ED25519_PUBLIC_KEY:
		res = crypto_acipher_alloc_ed25519_public_key(o->attr,
							      max_key_size);
		break;
	case TEE_TYPE_ED448_KEYPAIR:
		res = crypto_acipher_alloc_ed448_keypair(o->attr,
							 max_key_size);
		break;
	case TEE_TYPE_ED448_PUBLIC_KEY:
		res = crypto_acipher_alloc_ed448_public_key(o->attr,
							    max_key_size);
		break;
	case TEE_TYPE_MLDSA_KEYPAIR:
		res = crypto_acipher_alloc_mldsa_keypair(o->attr, max_key_size);
		break;
	case TEE_TYPE_MLDSA_PUBLIC_KEY:
		res = crypto_acipher_alloc_mldsa_public_key(o->attr,
							    max_key_size);
		break;
	case TEE_TYPE_MLKEM_KEYPAIR:
		res = crypto_acipher_alloc_mlkem_keypair(o->attr, max_key_size);
		break;
	case TEE_TYPE_MLKEM_PUBLIC_KEY:
		res = crypto_acipher_alloc_mlkem_public_key(o->attr,
							    max_key_size);
		break;
	case TEE_TYPE_SLHDSA_KEYPAIR:
		res = crypto_acipher_alloc_slhdsa_keypair(o->attr,
					slhdsa_alloc_param_set(max_key_size));
		break;
	case TEE_TYPE_SLHDSA_PUBLIC_KEY:
		res = crypto_acipher_alloc_slhdsa_public_key(o->attr,
					slhdsa_alloc_param_set(max_key_size));
		break;
	default:
		if (obj_type != TEE_TYPE_DATA) {
			struct tee_cryp_obj_secret *key = o->attr;

			key->alloc_size = type_props->alloc_size -
					  sizeof(*key);
		}
		break;
	}

	if (res != TEE_SUCCESS)
		return res;

	o->info.objectType = obj_type;
	o->info.maxObjectSize = max_key_size;
	if (o->info.handleFlags & TEE_HANDLE_FLAG_PERSISTENT)
		o->pobj->obj_info_usage = TEE_USAGE_DEFAULT;
	else
		o->info.objectUsage = TEE_USAGE_DEFAULT;

	return TEE_SUCCESS;
}

TEE_Result syscall_cryp_obj_alloc(unsigned long obj_type,
			unsigned long max_key_size, uint32_t *obj)
{
	struct ts_session *sess = ts_get_current_session();
	TEE_Result res = TEE_SUCCESS;
	struct tee_obj *o = NULL;


	o = tee_obj_alloc();
	if (!o)
		return TEE_ERROR_OUT_OF_MEMORY;

	res = tee_obj_set_type(o, obj_type, max_key_size);
	if (res != TEE_SUCCESS) {
		tee_obj_free(o);
		return res;
	}

	tee_obj_add(to_user_ta_ctx(sess->ctx), o);

	res = copy_kaddr_to_uref(obj, o);
	if (res != TEE_SUCCESS)
		tee_obj_close(to_user_ta_ctx(sess->ctx), o);
	return res;
}

TEE_Result syscall_cryp_obj_close(unsigned long obj)
{
	struct ts_session *sess = ts_get_current_session();
	TEE_Result res = TEE_SUCCESS;
	struct tee_obj *o = NULL;

	res = tee_obj_get(to_user_ta_ctx(sess->ctx), uref_to_vaddr(obj), &o);
	if (res != TEE_SUCCESS)
		return res;

	/*
	 * If it's busy it's used by an operation, a client should never have
	 * this handle.
	 */
	if (o->busy)
		return TEE_ERROR_ITEM_NOT_FOUND;

	tee_obj_close(to_user_ta_ctx(sess->ctx), o);
	return TEE_SUCCESS;
}

TEE_Result syscall_cryp_obj_reset(unsigned long obj)
{
	struct ts_session *sess = ts_get_current_session();
	TEE_Result res = TEE_SUCCESS;
	struct tee_obj *o = NULL;

	res = tee_obj_get(to_user_ta_ctx(sess->ctx), uref_to_vaddr(obj), &o);
	if (res != TEE_SUCCESS)
		return res;

	if ((o->info.handleFlags & TEE_HANDLE_FLAG_PERSISTENT) == 0) {
		tee_obj_attr_clear(o);
		o->info.objectSize = 0;
		o->info.objectUsage = TEE_USAGE_DEFAULT;
	} else {
		return TEE_ERROR_BAD_PARAMETERS;
	}

	/* the object is no more initialized */
	o->info.handleFlags &= ~TEE_HANDLE_FLAG_INITIALIZED;

	return TEE_SUCCESS;
}

static TEE_Result copy_in_attrs(struct user_ta_ctx *utc,
			const struct utee_attribute *usr_attrs,
			uint32_t attr_count, TEE_Attribute *attrs)
{
	TEE_Result res = TEE_SUCCESS;
	size_t size = 0;
	uint32_t n = 0;
	struct utee_attribute *usr_attrs_bbuf = NULL;

	if (MUL_OVERFLOW(sizeof(struct utee_attribute), attr_count, &size))
		return TEE_ERROR_OVERFLOW;

	usr_attrs_bbuf = bb_alloc(size);
	if (!usr_attrs_bbuf)
		return TEE_ERROR_OUT_OF_MEMORY;

	res = copy_from_user(usr_attrs_bbuf, usr_attrs, size);
	if (res)
		goto out;

	for (n = 0; n < attr_count; n++) {
		attrs[n].attributeID = usr_attrs_bbuf[n].attribute_id;
		if (TEE_ATTR_IS_VALUE(attrs[n].attributeID)) {
			attrs[n].content.value.a = usr_attrs_bbuf[n].a;
			attrs[n].content.value.b = usr_attrs_bbuf[n].b;
		} else {
			uintptr_t buf = usr_attrs_bbuf[n].a;
			size_t len = usr_attrs_bbuf[n].b;
			uint32_t flags = TEE_MEMORY_ACCESS_READ |
					 TEE_MEMORY_ACCESS_ANY_OWNER;

			buf = memtag_strip_tag_vaddr((void *)buf);

			res = vm_check_access_rights(&utc->uctx, flags, buf,
						     len);
			if (res != TEE_SUCCESS)
				goto out;
			attrs[n].content.ref.buffer = (void *)buf;
			attrs[n].content.ref.length = len;
		}
	}

out:
	bb_free(usr_attrs_bbuf, size);
	return res;
}

enum attr_usage {
	ATTR_USAGE_POPULATE,
	ATTR_USAGE_GENERATE_KEY
};

static TEE_Result tee_svc_cryp_check_attr(enum attr_usage usage,
					  const struct tee_cryp_obj_type_props
						*type_props,
					  const TEE_Attribute *attrs,
					  uint32_t attr_count)
{
	uint32_t required_flag = 0;
	uint32_t opt_flag = 0;
	bool all_opt_needed = false;
	uint32_t req_attrs = 0;
	uint32_t opt_grp_attrs = 0;
	uint32_t opt_attrs = 0;
	uint32_t attrs_found = 0;
	size_t n = 0;
	uint32_t bit = 0;
	uint32_t flags = 0;
	int idx = 0;

	if (usage == ATTR_USAGE_POPULATE) {
		required_flag = TEE_TYPE_ATTR_REQUIRED;
		opt_flag = TEE_TYPE_ATTR_OPTIONAL_GROUP;
		all_opt_needed = true;
	} else {
		required_flag = TEE_TYPE_ATTR_GEN_KEY_REQ;
		opt_flag = TEE_TYPE_ATTR_GEN_KEY_OPT;
		all_opt_needed = false;
	}

	/*
	 * First find out which attributes are required and which belong to
	 * the optional group
	 */
	for (n = 0; n < type_props->num_type_attrs; n++) {
		bit = 1 << n;
		flags = type_props->type_attrs[n].flags;

		if (flags & required_flag)
			req_attrs |= bit;
		else if (flags & opt_flag)
			opt_grp_attrs |= bit;
		else if (usage == ATTR_USAGE_POPULATE &&
			 (flags & TEE_TYPE_ATTR_OPTIONAL))
			opt_attrs |= bit;
	}

	/*
	 * Verify that all required attributes are in place and
	 * that the same attribute isn't repeated.
	 */
	for (n = 0; n < attr_count; n++) {
		idx = tee_svc_cryp_obj_find_type_attr_idx(
							attrs[n].attributeID,
							type_props);

		/* attribute not defined in current object type */
		if (idx < 0)
			return TEE_ERROR_ITEM_NOT_FOUND;

		bit = 1 << idx;

		/* attribute not repeated */
		if ((attrs_found & bit) != 0)
			return TEE_ERROR_ITEM_NOT_FOUND;

		/*
		 * Attribute not defined in current object type for this
		 * usage.
		 */
		if (!(bit & (req_attrs | opt_grp_attrs | opt_attrs)))
			return TEE_ERROR_ITEM_NOT_FOUND;

		attrs_found |= bit;
	}
	/* Required attribute missing */
	if ((attrs_found & req_attrs) != req_attrs)
		return TEE_ERROR_ITEM_NOT_FOUND;

	/*
	 * If the flag says that "if one of the optional attributes are included
	 * all of them has to be included" this must be checked.
	 */
	if (all_opt_needed && (attrs_found & opt_grp_attrs) != 0 &&
	    (attrs_found & opt_grp_attrs) != opt_grp_attrs)
		return TEE_ERROR_ITEM_NOT_FOUND;

	return TEE_SUCCESS;
}

static TEE_Result get_ec_key_size(uint32_t curve, size_t *key_size)
{
	switch (curve) {
	case TEE_ECC_CURVE_NIST_P192:
		*key_size = 192;
		break;
	case TEE_ECC_CURVE_NIST_P224:
		*key_size = 224;
		break;
	case TEE_ECC_CURVE_NIST_P256:
		*key_size = 256;
		break;
	case TEE_ECC_CURVE_NIST_P384:
		*key_size = 384;
		break;
	case TEE_ECC_CURVE_NIST_P521:
		*key_size = 521;
		break;
	case TEE_ECC_CURVE_SM2:
	case TEE_ECC_CURVE_25519:
	case TEE_ECC_CURVE_BSI_P256r1:
	case TEE_ECC_CURVE_SEC_P256k1:
		*key_size = 256;
		break;
	case TEE_ECC_CURVE_BSI_P384r1:
		*key_size = 384;
		break;
	case TEE_ECC_CURVE_BSI_P512r1:
		*key_size = 512;
		break;
	default:
		return TEE_ERROR_NOT_SUPPORTED;
	}

	return TEE_SUCCESS;
}

/*
 * Returns the extra bits a secret key of @obj_type may need in the active
 * crypto driver's key container, 0 if none.
 */
static size_t get_secret_key_overhead(uint32_t obj_type __maybe_unused)
{
#ifdef CFG_CRYPTO_DRIVER
#define GET_BITS(algo_id, ops_struct) (__extension__({			    \
		const struct ops_struct *ops = drvcrypt_get_ops(algo_id);   \
		ops ? ops->secret_extra_bits : 0; }))

	switch (obj_type) {
	case TEE_TYPE_RSA_KEYPAIR:
		return GET_BITS(CRYPTO_RSA, drvcrypt_rsa);
	case TEE_TYPE_DSA_KEYPAIR:
		return GET_BITS(CRYPTO_DSA, drvcrypt_dsa);
	case TEE_TYPE_DH_KEYPAIR:
		return GET_BITS(CRYPTO_DH, drvcrypt_dh);
	case TEE_TYPE_ECDSA_KEYPAIR:
	case TEE_TYPE_ECDH_KEYPAIR:
	case TEE_TYPE_SM2_DSA_KEYPAIR:
	case TEE_TYPE_SM2_PKE_KEYPAIR:
	case TEE_TYPE_SM2_KEP_KEYPAIR:
		return GET_BITS(CRYPTO_ECC, drvcrypt_ecc);
	default:
		return 0;
	}
#undef GET_BITS
#else
	return 0;
#endif
}

static TEE_Result check_dsa_key_pair(struct bignum *g,
				     struct bignum *p,
				     struct bignum *q,
				     struct bignum *y,
				     struct bignum *x)
{
	/*
	 * All public key parameters are ATTR_REQUIRED. This is enforced by
	 * tee_svc_cryp_check_attr(). x (private key) can be NULL.
	 */
	assert(g && p && q && y);

	/* Expected: q < p, g < p, y < p */
	if (crypto_bignum_compare(q, p) >= 0 ||
	    crypto_bignum_compare(g, p) >= 0 ||
	    crypto_bignum_compare(y, p) >= 0)
		return TEE_ERROR_BAD_PARAMETERS;

	/*
	 * x may be an opaque key container (e.g. a CAAM black key blob)
	 * rather than a plain scalar whenever the active crypto driver
	 * declares a secret key overhead for DSA keypairs -- its bytes
	 * aren't a number in that case, so x < q can't be checked here.
	 * The driver validates x at first use instead.
	 */
	if (x && !get_secret_key_overhead(TEE_TYPE_DSA_KEYPAIR) &&
	    crypto_bignum_compare(x, q) >= 0)
		return TEE_ERROR_BAD_PARAMETERS;

	return TEE_SUCCESS;
}

static uint32_t mldsa_attr_bit(const struct tee_cryp_obj_type_props *props,
			       uint32_t attr_id)
{
	int idx = tee_svc_cryp_obj_find_type_attr_idx(attr_id, props);

	assert(idx >= 0);
	return BIT32(idx);
}

/*
 * A key pair is given by its seed (TEE_ATTR_MLDSA_PRIVATE_VALUE of 32
 * bytes), by its expanded private key (TEE_ATTR_MLDSA_PRIVATE_VALUE of the
 * private key size, or TEE_ATTR_MLDSA_PRIVATE_KEY), or by the seed and the
 * expanded private key. Missing values are derived, and values given along
 * with the seed must match the ones derived from it, as must a public key
 * given along with an expanded private key.
 */
static TEE_Result
populate_mldsa_keypair(struct tee_obj *o,
		       const struct tee_cryp_obj_type_props *type_props)
{
	uint32_t priv_bit = mldsa_attr_bit(type_props,
					   TEE_ATTR_MLDSA_PRIVATE_VALUE);
	uint32_t pub_bit = mldsa_attr_bit(type_props,
					  TEE_ATTR_MLDSA_PUBLIC_VALUE);
	uint32_t sk_bit = mldsa_attr_bit(type_props,
					 TEE_ATTR_MLDSA_PRIVATE_KEY);
	struct mldsa_keypair *key = o->attr;
	TEE_Result res = TEE_ERROR_GENERIC;
	uint8_t *sk = NULL;
	uint8_t *pk = NULL;

	if (!(o->have_attrs & (priv_bit | sk_bit)))
		return TEE_ERROR_BAD_PARAMETERS;

	/*
	 * A seed set by an earlier populate that failed is not one of this
	 * one's attributes
	 */
	if (!(o->have_attrs & priv_bit))
		key->has_seed = false;

	if (!key->has_seed) {
		/* Two expanded private keys */
		if ((o->have_attrs & (priv_bit | sk_bit)) ==
		    (priv_bit | sk_bit))
			return TEE_ERROR_BAD_PARAMETERS;
		if (o->have_attrs & pub_bit)
			res = crypto_acipher_mldsa_check_keypair(key);
		else
			res = crypto_acipher_mldsa_derive_public_key(key);
		goto out;
	}

	if (o->have_attrs & sk_bit) {
		sk = malloc(key->sk.len);
		if (!sk)
			return TEE_ERROR_OUT_OF_MEMORY;
		memcpy(sk, key->sk.data, key->sk.len);
	}
	if (o->have_attrs & pub_bit) {
		pk = malloc(key->pk.len);
		if (!pk) {
			res = TEE_ERROR_OUT_OF_MEMORY;
			goto out_free;
		}
		memcpy(pk, key->pk.data, key->pk.len);
	}

	res = crypto_acipher_mldsa_key_from_seed(key);
	if (!res && sk && consttime_memcmp(sk, key->sk.data, key->sk.len))
		res = TEE_ERROR_BAD_PARAMETERS;
	/* Public data, no need for a constant-time comparison */
	if (!res && pk && memcmp(pk, key->pk.data, key->pk.len))
		res = TEE_ERROR_BAD_PARAMETERS;
out_free:
	free_wipe(sk);
	free(pk);
out:
	if (res == TEE_SUCCESS) {
		o->have_attrs |= priv_bit | pub_bit | sk_bit;
		o->info.objectSize = key->param_set;
	}
	return res;
}

static uint32_t attr_bit(const struct tee_cryp_obj_type_props *type_props,
			 uint32_t attr_id)
{
	int idx = tee_svc_cryp_obj_find_type_attr_idx(attr_id, type_props);

	assert(idx >= 0);
	return BIT32(idx);
}

/*
 * An SLH-DSA key pair is given by TEE_ATTR_SLHDSA_PRIVATE_KEY, which holds
 * the public key in its second half, and its parameter set. The public seed
 * and root may be given too and must then match. The root is checked
 * against SK.seed and PK.seed.
 */
static TEE_Result
populate_slhdsa_keypair(struct tee_obj *o,
			const struct tee_cryp_obj_type_props *type_props)
{
	uint32_t seed_bit = attr_bit(type_props, TEE_ATTR_SLHDSA_PUBLIC_SEED);
	uint32_t root_bit = attr_bit(type_props, TEE_ATTR_SLHDSA_ROOT);
	struct slhdsa_keypair *key = o->attr;
	const uint8_t *sk_pk = key->sk.data + key->pk.len;
	size_t n = key->pk.len / 2;
	TEE_Result res = TEE_ERROR_GENERIC;

	/* Public data, no need for constant-time comparisons */
	if ((o->have_attrs & seed_bit) && memcmp(key->pk.data, sk_pk, n))
		return TEE_ERROR_BAD_PARAMETERS;
	if ((o->have_attrs & root_bit) &&
	    memcmp(key->pk.data + n, sk_pk + n, n))
		return TEE_ERROR_BAD_PARAMETERS;
	memcpy(key->pk.data, sk_pk, key->pk.len);

	res = crypto_acipher_slhdsa_check_keypair(key);
	if (res)
		return TEE_ERROR_BAD_PARAMETERS;

	o->have_attrs |= seed_bit | root_bit;
	o->info.objectSize = n * 8;
	return TEE_SUCCESS;
}

/*
 * GP v1.4: an ML-KEM key pair is given either by TEE_ATTR_MLKEM_SEED, with
 * TEE_ATTR_MLKEM_IS_SEED = TRUE, or by TEE_ATTR_MLKEM_PRIVATE_VALUE and
 * TEE_ATTR_MLKEM_PUBLIC_VALUE, with TEE_ATTR_MLKEM_IS_SEED = FALSE.
 * TEE_ATTR_MLKEM_IS_SEED may be left out, and so may the encapsulation key
 * of an expanded key pair, as the decapsulation key embeds it. An expanded
 * key pair is checked as FIPS 203 section 7.3 requires.
 *
 * As PKCS#11 v3.2 allows, the seed may also come with the decapsulation
 * and/or encapsulation key, which must then be the ones derived from it.
 */
static TEE_Result
populate_mlkem_keypair(struct tee_obj *o,
		       const struct tee_cryp_obj_type_props *type_props,
		       const TEE_Attribute *attrs, uint32_t attr_count)
{
	uint32_t seed_bit = attr_bit(type_props, TEE_ATTR_MLKEM_SEED);
	uint32_t is_seed_bit = attr_bit(type_props, TEE_ATTR_MLKEM_IS_SEED);
	uint32_t dk_bit = attr_bit(type_props, TEE_ATTR_MLKEM_PRIVATE_VALUE);
	uint32_t ek_bit = attr_bit(type_props, TEE_ATTR_MLKEM_PUBLIC_VALUE);
	struct mlkem_keypair *key = o->attr;
	TEE_Result res = TEE_ERROR_GENERIC;
	bool from_seed = o->have_attrs & seed_bit;
	uint8_t *dk = NULL;
	uint8_t *ek = NULL;
	size_t n = 0;

	for (n = 0; n < attr_count; n++)
		if (attrs[n].attributeID == TEE_ATTR_MLKEM_IS_SEED &&
		    attrs[n].content.value.a != from_seed)
			return TEE_ERROR_BAD_PARAMETERS;

	if (from_seed) {
		/* Keys given along with the seed must be the derived ones */
		if (o->have_attrs & dk_bit) {
			dk = malloc(key->dk.len);
			if (!dk)
				return TEE_ERROR_OUT_OF_MEMORY;
			memcpy(dk, key->dk.data, key->dk.len);
		}
		if (o->have_attrs & ek_bit) {
			ek = malloc(key->ek.len);
			if (!ek) {
				free_wipe(dk);
				return TEE_ERROR_OUT_OF_MEMORY;
			}
			memcpy(ek, key->ek.data, key->ek.len);
		}
		res = crypto_acipher_mlkem_key_from_seed(key);
		if (!res && dk &&
		    consttime_memcmp(dk, key->dk.data, key->dk.len))
			res = TEE_ERROR_BAD_PARAMETERS;
		/* Public data, no need for a constant-time comparison */
		if (!res && ek && memcmp(ek, key->ek.data, key->ek.len))
			res = TEE_ERROR_BAD_PARAMETERS;
		free_wipe(dk);
		free(ek);
	} else {
		if (!(o->have_attrs & dk_bit))
			return TEE_ERROR_BAD_PARAMETERS;
		key->has_seed = false;
		if (o->have_attrs & ek_bit)
			res = crypto_acipher_mlkem_check_keypair(key);
		else
			res = crypto_acipher_mlkem_derive_public_key(key);
	}
	if (res != TEE_SUCCESS)
		return res;

	o->have_attrs |= is_seed_bit | dk_bit | ek_bit;
	o->info.objectSize = key->param_set;
	return TEE_SUCCESS;
}

/*
 * The parameter set a populate gives a post-quantum key, which may be
 * smaller than the one the object is allocated for: the one whose sizes
 * the buffer attributes have. A seed alone does not tell, and leaves the
 * set of the object. 0 if the attributes disagree.
 */
static uint32_t pqc_populate_param_set(const struct tee_obj *o,
				       const TEE_Attribute *attrs,
				       uint32_t attr_count)
{
	static const uint32_t mldsa_sets[] = { 44, 65, 87 };
	static const uint32_t mlkem_sets[] = { 512, 768, 1024 };
	uint32_t ps = 0;
	size_t len = 0;
	size_t n = 0;
	size_t i = 0;

	for (n = 0; n < attr_count; n++) {
		uint32_t id = attrs[n].attributeID;
		uint32_t found = 0;

		if (TEE_ATTR_IS_VALUE(id))
			continue;
		len = attrs[n].content.ref.length;

		switch (o->info.objectType) {
		case TEE_TYPE_MLDSA_KEYPAIR:
		case TEE_TYPE_MLDSA_PUBLIC_KEY:
			for (i = 0; i < ARRAY_SIZE(mldsa_sets); i++) {
				uint32_t s = mldsa_sets[i];

				if ((id == TEE_ATTR_MLDSA_PUBLIC_VALUE &&
				     len == crypto_mldsa_pk_size(s)) ||
				    ((id == TEE_ATTR_MLDSA_PRIVATE_VALUE ||
				      id == TEE_ATTR_MLDSA_PRIVATE_KEY) &&
				     len == crypto_mldsa_sk_size(s)))
					found = s;
			}
			break;
		case TEE_TYPE_MLKEM_KEYPAIR:
		case TEE_TYPE_MLKEM_PUBLIC_KEY:
			for (i = 0; i < ARRAY_SIZE(mlkem_sets); i++) {
				uint32_t s = mlkem_sets[i];

				if ((id == TEE_ATTR_MLKEM_PUBLIC_VALUE &&
				     len == crypto_mlkem_ek_size(s)) ||
				    (id == TEE_ATTR_MLKEM_PRIVATE_VALUE &&
				     len == crypto_mlkem_dk_size(s)))
					found = s;
			}
			break;
		case TEE_TYPE_SLHDSA_KEYPAIR:
		case TEE_TYPE_SLHDSA_PUBLIC_KEY:
			/* 4n bytes of private key, n of seed and of root */
			if (id == TEE_ATTR_SLHDSA_PRIVATE_KEY && !(len % 4))
				len /= 4;
			if (id == TEE_ATTR_SLHDSA_PRIVATE_KEY ||
			    id == TEE_ATTR_SLHDSA_PUBLIC_SEED ||
			    id == TEE_ATTR_SLHDSA_ROOT)
				found = slhdsa_alloc_param_set(len * 8);
			break;
		default:
			return 0;
		}

		if (!found)
			continue;
		if (ps && ps != found)
			return 0;
		ps = found;
	}

	if (ps)
		return ps;
	if (o->info.objectType == TEE_TYPE_SLHDSA_KEYPAIR ||
	    o->info.objectType == TEE_TYPE_SLHDSA_PUBLIC_KEY)
		return slhdsa_alloc_param_set(o->info.maxObjectSize);
	return o->info.maxObjectSize;
}

static TEE_Result tee_svc_cryp_obj_populate_type(
		struct tee_obj *o,
		const struct tee_cryp_obj_type_props *type_props,
		const TEE_Attribute *attrs,
		uint32_t attr_count)
{
	TEE_Result res = TEE_SUCCESS;
	uint32_t have_attrs = 0;
	size_t obj_size = 0;
	size_t n = 0;
	int idx = 0;
	const struct attr_ops *ops = NULL;
	void *attr = NULL;

	/* A post-quantum key first takes the parameter set of the values */
	if (pqc_param_set(o)) {
		res = pqc_set_param_set(o, pqc_populate_param_set(o, attrs,
								  attr_count));
		if (res != TEE_SUCCESS)
			return TEE_ERROR_BAD_PARAMETERS;
	}

	for (n = 0; n < attr_count; n++) {
		idx = tee_svc_cryp_obj_find_type_attr_idx(
							attrs[n].attributeID,
							type_props);
		/* attribute not defined in current object type */
		if (idx < 0)
			return TEE_ERROR_ITEM_NOT_FOUND;

		have_attrs |= BIT32(idx);
		ops = attr_ops + type_props->type_attrs[idx].ops_index;
		attr = (uint8_t *)o->attr +
		       type_props->type_attrs[idx].raw_offs;
		if (TEE_ATTR_IS_VALUE(attrs[n].attributeID))
			res = ops->from_user(attr, &attrs[n].content.value,
					     sizeof(attrs[n].content.value));
		else
			res = ops->from_user(attr, attrs[n].content.ref.buffer,
					     attrs[n].content.ref.length);
		if (res != TEE_SUCCESS)
			return res;

		/*
		 * The attribute that gives the size of the object is
		 * flagged with TEE_TYPE_ATTR_SIZE_INDICATOR.
		 */
		if (type_props->type_attrs[idx].flags &
		    TEE_TYPE_ATTR_SIZE_INDICATOR) {
			/* There should be only one */
			if (obj_size)
				return TEE_ERROR_BAD_STATE;

			/*
			 * For ECDSA/ECDH we need to translate curve into
			 * object size
			 */
			if (attrs[n].attributeID == TEE_ATTR_ECC_CURVE) {
				res = get_ec_key_size(attrs[n].content.value.a,
						      &obj_size);
				if (res != TEE_SUCCESS)
					return res;
			} else {
				TEE_ObjectType obj_type = o->info.objectType;
				size_t sz = o->info.maxObjectSize;

				obj_size = attrs[n].content.ref.length * 8;
				/* Drop the parity bits for legacy objects */
				if (is_gp_legacy_des_key_size(obj_type, sz))
					obj_size -= obj_size / 8;
			}
			if (obj_size > o->info.maxObjectSize)
				return TEE_ERROR_BAD_STATE;
			res = check_key_size(type_props, obj_size);
			if (res != TEE_SUCCESS)
				return TEE_ERROR_BAD_PARAMETERS;
		}
	}

	if (obj_size) {
		/*
		 * If obj_size was set there is a SIZE_INDICATOR parameter that
		 * limits the size of attributes with BIGNUM_MAXBITS.
		 */

		for (n = 0; n < type_props->num_type_attrs; n++) {
			uint32_t flags = type_props->type_attrs[n].flags;
			uint32_t obj_type = o->info.objectType;
			size_t max_bits = obj_size;

			if (!(have_attrs & BIT32(n)))
				continue;
			if (!(flags & TEE_TYPE_ATTR_BIGNUM_MAXBITS))
				continue;

			/*
			 * A secret attribute may additionally carry the
			 * driver specific overhead of an opaque key
			 * container, e.g. a serialized black key blob.
			 * The container is built on the byte-aligned key
			 * material, so round the key size up to a byte
			 * boundary before adding the byte-based overhead.
			 * Otherwise curves whose bit size is not a multiple
			 * of 8 (e.g. NIST P-521) would be under-counted.
			 */
			if (flags & TEE_TYPE_ATTR_BIGNUM_SECRET)
				max_bits = ROUNDUP(max_bits, 8) +
					   get_secret_key_overhead(obj_type);

			attr = (uint8_t *)o->attr +
			       type_props->type_attrs[n].raw_offs;
			if (crypto_bignum_num_bits(*(struct bignum **)attr) >
			    max_bits)
				return TEE_ERROR_BAD_PARAMETERS;
		}
	}

	o->have_attrs = have_attrs;
	o->info.objectSize = obj_size;
	/*
	 * In GP Internal API Specification 1.0 the partity bits aren't
	 * counted when telling the size of the key in bits so remove the
	 * parity bits here.
	 */
	if (is_gp_legacy_des_key_size(o->info.objectType,
				      o->info.maxObjectSize))
		o->info.objectSize -= o->info.objectSize / 8;

	switch (o->info.objectType) {
	case TEE_TYPE_X448_KEYPAIR:
		/* No attribute gives the size, as for a generated key */
		o->info.objectSize = 448;
		return TEE_SUCCESS;
	case TEE_TYPE_ED448_PUBLIC_KEY:
	case TEE_TYPE_ED448_KEYPAIR:
		/* No attribute gives the size, as for a generated key */
		o->info.objectSize = 448;
		return TEE_SUCCESS;
	case TEE_TYPE_DSA_PUBLIC_KEY: {
		struct dsa_public_key *key = o->attr;

		return check_dsa_key_pair(key->g, key->p, key->q, key->y, NULL);
	}
	case TEE_TYPE_DSA_KEYPAIR: {
		struct dsa_keypair *key = o->attr;

		return check_dsa_key_pair(key->g, key->p, key->q, key->y, key->x);
	}
	case TEE_TYPE_MLDSA_PUBLIC_KEY: {
		struct mldsa_public_key *key = o->attr;

		o->info.objectSize = key->param_set;
		return TEE_SUCCESS;
	}
	case TEE_TYPE_MLDSA_KEYPAIR:
		return populate_mldsa_keypair(o, type_props);
	case TEE_TYPE_MLKEM_PUBLIC_KEY: {
		struct mlkem_public_key *key = o->attr;

		/* FIPS 203 section 7.2 */
		res = crypto_acipher_mlkem_check_public_key(key);
		if (res == TEE_SUCCESS)
			o->info.objectSize = key->param_set;
		return res;
	}
	case TEE_TYPE_MLKEM_KEYPAIR:
		return populate_mlkem_keypair(o, type_props, attrs, attr_count);
	case TEE_TYPE_SLHDSA_PUBLIC_KEY: {
		struct slhdsa_public_key *key = o->attr;

		o->info.objectSize = crypto_slhdsa_n(key->param_set) * 8;
		return TEE_SUCCESS;
	}
	case TEE_TYPE_SLHDSA_KEYPAIR:
		return populate_slhdsa_keypair(o, type_props);
	default:
		return TEE_SUCCESS;
	}
}

TEE_Result syscall_cryp_obj_populate(unsigned long obj,
			struct utee_attribute *usr_attrs,
			unsigned long attr_count)
{
	struct ts_session *sess = ts_get_current_session();
	TEE_Result res = TEE_SUCCESS;
	struct tee_obj *o = NULL;
	const struct tee_cryp_obj_type_props *type_props = NULL;
	TEE_Attribute *attrs = NULL;
	size_t alloc_size = 0;

	res = tee_obj_get(to_user_ta_ctx(sess->ctx), uref_to_vaddr(obj), &o);
	if (res != TEE_SUCCESS)
		return res;

	/* Must be a transient object */
	if ((o->info.handleFlags & TEE_HANDLE_FLAG_PERSISTENT) != 0)
		return TEE_ERROR_BAD_PARAMETERS;

	/* Must not be initialized already */
	if ((o->info.handleFlags & TEE_HANDLE_FLAG_INITIALIZED) != 0)
		return TEE_ERROR_BAD_PARAMETERS;

	type_props = tee_svc_find_type_props(o->info.objectType);
	if (!type_props)
		return TEE_ERROR_NOT_IMPLEMENTED;

	if (MUL_OVERFLOW(sizeof(TEE_Attribute), attr_count, &alloc_size))
		return TEE_ERROR_OVERFLOW;

	attrs = malloc(alloc_size);
	if (!attrs)
		return TEE_ERROR_OUT_OF_MEMORY;

	res = copy_in_attrs(to_user_ta_ctx(sess->ctx), usr_attrs, attr_count,
			    attrs);
	if (res != TEE_SUCCESS)
		goto out;

	res = tee_svc_cryp_check_attr(ATTR_USAGE_POPULATE, type_props,
				      attrs, attr_count);
	if (res != TEE_SUCCESS)
		goto out;

	res = tee_svc_cryp_obj_populate_type(o, type_props, attrs, attr_count);
	if (res == TEE_SUCCESS)
		o->info.handleFlags |= TEE_HANDLE_FLAG_INITIALIZED;

out:
	free_wipe(attrs);
	return res;
}

TEE_Result syscall_cryp_obj_copy(unsigned long dst, unsigned long src)
{
	struct ts_session *sess = ts_get_current_session();
	TEE_Result res = TEE_SUCCESS;
	struct tee_obj *dst_o = NULL;
	struct tee_obj *src_o = NULL;

	res = tee_obj_get(to_user_ta_ctx(sess->ctx),
			  uref_to_vaddr(dst), &dst_o);
	if (res != TEE_SUCCESS)
		return res;

	res = tee_obj_get(to_user_ta_ctx(sess->ctx),
			  uref_to_vaddr(src), &src_o);
	if (res != TEE_SUCCESS)
		return res;

	if ((src_o->info.handleFlags & TEE_HANDLE_FLAG_INITIALIZED) == 0)
		return TEE_ERROR_BAD_PARAMETERS;
	if ((dst_o->info.handleFlags & TEE_HANDLE_FLAG_PERSISTENT) != 0)
		return TEE_ERROR_BAD_PARAMETERS;
	if ((dst_o->info.handleFlags & TEE_HANDLE_FLAG_INITIALIZED) != 0)
		return TEE_ERROR_BAD_PARAMETERS;

	res = tee_obj_attr_copy_from(dst_o, src_o);
	if (res != TEE_SUCCESS)
		return res;

	dst_o->info.handleFlags |= TEE_HANDLE_FLAG_INITIALIZED;
	dst_o->info.objectSize = src_o->info.objectSize;
	if (src_o->info.handleFlags & TEE_HANDLE_FLAG_PERSISTENT) {
		tee_pobj_lock_usage(src_o->pobj);
		dst_o->info.objectUsage &= src_o->pobj->obj_info_usage;
		tee_pobj_unlock_usage(src_o->pobj);
	} else {
		dst_o->info.objectUsage &= src_o->info.objectUsage;
	}
	return TEE_SUCCESS;
}

static TEE_Result check_pub_rsa_key(struct bignum *e)
{
	size_t n = crypto_bignum_num_bytes(e);
	uint8_t bin_key[256 / 8] = { 0 };

	/*
	 * NIST SP800-56B requires public RSA key to be an odd integer in
	 * the range 65537 <= e < 2^256. AOSP requires implementations to
	 * support public exponents >= 3, which can be allowed by enabling
	 * CFG_RSA_PUB_EXPONENT_3.
	 */

	if (n > sizeof(bin_key) || n < 1)
		return TEE_ERROR_BAD_PARAMETERS;

	crypto_bignum_bn2bin(e, bin_key);

	if (!(bin_key[n - 1] & 1)) /* key must be odd */
		return TEE_ERROR_BAD_PARAMETERS;

	if (n <= 3) {
		uint32_t min_key = 65537;
		uint32_t key = 0;
		size_t m = 0;

		if (IS_ENABLED(CFG_RSA_PUB_EXPONENT_3))
			min_key = 3;

		for (m = 0; m < n; m++) {
			key <<= 8;
			key |= bin_key[m];
		}

		if (key < min_key)
			return TEE_ERROR_BAD_PARAMETERS;
	}

	return TEE_SUCCESS;
}

static TEE_Result tee_svc_obj_generate_key_rsa(
	struct tee_obj *o, const struct tee_cryp_obj_type_props *type_props,
	uint32_t key_size,
	const TEE_Attribute *params, uint32_t param_count)
{
	TEE_Result res = TEE_SUCCESS;
	struct rsa_keypair *key = o->attr;
	uint32_t e = TEE_U32_TO_BIG_ENDIAN(65537);

	/* Copy the present attributes into the obj before starting */
	res = tee_svc_cryp_obj_populate_type(o, type_props, params,
					     param_count);
	if (res != TEE_SUCCESS)
		return res;
	if (get_attribute(o, type_props, TEE_ATTR_RSA_PUBLIC_EXPONENT)) {
		res = check_pub_rsa_key(key->e);
		if (res)
			return res;
	} else {
		res = crypto_bignum_bin2bn((const uint8_t *)&e, sizeof(e),
					   key->e);
		if (res)
			return res;
	}
	res = crypto_acipher_gen_rsa_key(key, key_size);
	if (res != TEE_SUCCESS)
		return res;

	/* Set bits for all known attributes for this object type */
	o->have_attrs = (1 << type_props->num_type_attrs) - 1;

	return TEE_SUCCESS;
}

static TEE_Result tee_svc_obj_generate_key_dsa(
	struct tee_obj *o, const struct tee_cryp_obj_type_props *type_props,
	uint32_t key_size, const TEE_Attribute *params, uint32_t param_count)
{
	TEE_Result res;

	/* Copy the present attributes into the obj before starting */
	res = tee_svc_cryp_obj_populate_type(o, type_props, params,
					     param_count);
	if (res != TEE_SUCCESS)
		return res;

	res = crypto_acipher_gen_dsa_key(o->attr, key_size);
	if (res != TEE_SUCCESS)
		return res;

	/* Set bits for all known attributes for this object type */
	o->have_attrs = (1 << type_props->num_type_attrs) - 1;

	return TEE_SUCCESS;
}

static TEE_Result tee_svc_obj_generate_key_dh(
	struct tee_obj *o, const struct tee_cryp_obj_type_props *type_props,
	uint32_t key_size, const TEE_Attribute *params, uint32_t param_count)
{
	TEE_Result res;
	struct dh_keypair *tee_dh_key;
	struct bignum *dh_q = NULL;
	uint32_t dh_xbits = 0;

	/* Copy the present attributes into the obj before starting */
	res = tee_svc_cryp_obj_populate_type(o, type_props, params,
					     param_count);
	if (res != TEE_SUCCESS)
		return res;

	tee_dh_key = (struct dh_keypair *)o->attr;

	if (get_attribute(o, type_props, TEE_ATTR_DH_SUBPRIME))
		dh_q = tee_dh_key->q;
	if (get_attribute(o, type_props, TEE_ATTR_DH_X_BITS))
		dh_xbits = tee_dh_key->xbits;
	res = crypto_acipher_gen_dh_key(tee_dh_key, dh_q, dh_xbits, key_size);
	if (res != TEE_SUCCESS)
		return res;

	/* Set bits for the generated public and private key */
	set_attribute(o, type_props, TEE_ATTR_DH_PUBLIC_VALUE);
	set_attribute(o, type_props, TEE_ATTR_DH_PRIVATE_VALUE);
	set_attribute(o, type_props, TEE_ATTR_DH_X_BITS);
	return TEE_SUCCESS;
}

static TEE_Result tee_svc_obj_generate_key_ecc(
	struct tee_obj *o, const struct tee_cryp_obj_type_props *type_props,
	uint32_t key_size, const TEE_Attribute *params, uint32_t param_count)
{
	TEE_Result res;
	struct ecc_keypair *tee_ecc_key;

	/* Copy the present attributes into the obj before starting */
	res = tee_svc_cryp_obj_populate_type(o, type_props, params,
					     param_count);
	if (res != TEE_SUCCESS)
		return res;

	tee_ecc_key = (struct ecc_keypair *)o->attr;

	res = crypto_acipher_gen_ecc_key(tee_ecc_key, key_size);
	if (res != TEE_SUCCESS)
		return res;

	/* Set bits for the generated public and private key */
	set_attribute(o, type_props, TEE_ATTR_ECC_PRIVATE_VALUE);
	set_attribute(o, type_props, TEE_ATTR_ECC_PUBLIC_VALUE_X);
	set_attribute(o, type_props, TEE_ATTR_ECC_PUBLIC_VALUE_Y);
	set_attribute(o, type_props, TEE_ATTR_ECC_CURVE);
	return TEE_SUCCESS;
}

static TEE_Result
tee_svc_obj_generate_key_x25519(struct tee_obj *o,
				const struct tee_cryp_obj_type_props
							*type_props,
				uint32_t key_size,
				const TEE_Attribute *params,
				uint32_t param_count)
{
	TEE_Result res = TEE_ERROR_GENERIC;
	struct montgomery_keypair *tee_x25519_key = NULL;

	/* Copy the present attributes into the obj before starting */
	res = tee_svc_cryp_obj_populate_type(o, type_props, params,
					     param_count);
	if (res != TEE_SUCCESS)
		return res;

	tee_x25519_key = (struct montgomery_keypair *)o->attr;

	res = crypto_acipher_gen_x25519_key(tee_x25519_key, key_size);
	if (res != TEE_SUCCESS)
		return res;

	/* Set bits for the generated public and private key */
	set_attribute(o, type_props, TEE_ATTR_X25519_PRIVATE_VALUE);
	set_attribute(o, type_props, TEE_ATTR_X25519_PUBLIC_VALUE);
	return TEE_SUCCESS;
}

static TEE_Result
tee_svc_obj_generate_key_x448(struct tee_obj *o,
			      const struct tee_cryp_obj_type_props *type_props,
			      uint32_t key_size, const TEE_Attribute *params,
			      uint32_t param_count)
{
	TEE_Result res = TEE_ERROR_GENERIC;
	struct montgomery_keypair *tee_x448_key = NULL;

	/* Copy the present attributes into the obj before starting */
	res = tee_svc_cryp_obj_populate_type(o, type_props, params,
					     param_count);
	if (res != TEE_SUCCESS)
		return res;

	tee_x448_key = (struct montgomery_keypair *)o->attr;
	res = crypto_acipher_gen_x448_key(tee_x448_key, key_size);
	if (res != TEE_SUCCESS)
		return res;

	set_attribute(o, type_props, TEE_ATTR_X448_PRIVATE_VALUE);
	set_attribute(o, type_props, TEE_ATTR_X448_PUBLIC_VALUE);

	return TEE_SUCCESS;
}

static TEE_Result tee_svc_obj_generate_key_mldsa(struct tee_obj *o,
				     const struct tee_cryp_obj_type_props
							*type_props,
				     uint32_t key_size)
{
	struct mldsa_keypair *key = o->attr;
	TEE_Result res = TEE_ERROR_GENERIC;

	/* Any parameter set up to the one of the object */
	if (crypto_mldsa_keypair_set_param_set(key, key_size))
		return TEE_ERROR_NOT_SUPPORTED;

	res = crypto_acipher_gen_mldsa_key(key);
	if (res != TEE_SUCCESS)
		return res;

	set_attribute(o, type_props, TEE_ATTR_MLDSA_PRIVATE_VALUE);
	set_attribute(o, type_props, TEE_ATTR_MLDSA_PUBLIC_VALUE);
	set_attribute(o, type_props, TEE_ATTR_MLDSA_PRIVATE_KEY);
	return TEE_SUCCESS;
}

/*
 * GP v1.4 gives the size of an SLH-DSA key pair in the object type table
 * but asks for keySize 0 at key generation: 0 means the size of the object.
 * The parameter set is chosen with TEE_ATTR_HASH_TYPE and
 * TEE_ATTR_OPTIMIZATION.
 */
static TEE_Result
tee_svc_obj_generate_key_slhdsa(struct tee_obj *o,
				const struct tee_cryp_obj_type_props *type_props,
				uint32_t key_size, const TEE_Attribute *params,
				uint32_t param_count)
{
	struct slhdsa_keypair *key = o->attr;
	TEE_Result res = TEE_ERROR_GENERIC;
	const struct attr_ops *ops = NULL;
	size_t n = 0;
	int idx = 0;

	/*
	 * Any key size up to the one of the object, the SHA2 "s" set of it
	 * unless the parameters choose another
	 */
	if (crypto_slhdsa_keypair_set_param_set(key,
					slhdsa_alloc_param_set(key_size)))
		return TEE_ERROR_NOT_SUPPORTED;

	for (n = 0; n < param_count; n++) {
		idx = tee_svc_cryp_obj_find_type_attr_idx(params[n].attributeID,
							  type_props);
		if (idx < 0)
			return TEE_ERROR_BAD_PARAMETERS;
		ops = attr_ops + type_props->type_attrs[idx].ops_index;
		res = ops->from_user((uint8_t *)o->attr +
				     type_props->type_attrs[idx].raw_offs,
				     &params[n].content.value,
				     sizeof(params[n].content.value));
		if (res != TEE_SUCCESS)
			return res;
	}

	res = crypto_acipher_gen_slhdsa_key(key);
	if (res != TEE_SUCCESS)
		return res;

	o->have_attrs = BIT32(type_props->num_type_attrs) - 1;
	return TEE_SUCCESS;
}

static TEE_Result tee_svc_obj_generate_key_mlkem(struct tee_obj *o,
				     const struct tee_cryp_obj_type_props
							*type_props,
				     uint32_t key_size)
{
	struct mlkem_keypair *key = o->attr;
	TEE_Result res = TEE_ERROR_GENERIC;

	/* Any parameter set up to the one of the object */
	if (crypto_mlkem_keypair_set_param_set(key, key_size))
		return TEE_ERROR_NOT_SUPPORTED;

	res = crypto_acipher_gen_mlkem_key(key);
	if (res != TEE_SUCCESS)
		return res;

	set_attribute(o, type_props, TEE_ATTR_MLKEM_IS_SEED);
	set_attribute(o, type_props, TEE_ATTR_MLKEM_SEED);
	set_attribute(o, type_props, TEE_ATTR_MLKEM_PRIVATE_VALUE);
	set_attribute(o, type_props, TEE_ATTR_MLKEM_PUBLIC_VALUE);
	return TEE_SUCCESS;
}

static TEE_Result
tee_svc_obj_generate_key_ed25519(struct tee_obj *o,
				 const struct tee_cryp_obj_type_props
							*type_props,
				 uint32_t key_size,
				 const TEE_Attribute *params,
				 uint32_t param_count)
{
	TEE_Result res = TEE_ERROR_GENERIC;
	struct ed25519_keypair *key = NULL;

	/* Copy the present attributes into the obj before starting */
	res = tee_svc_cryp_obj_populate_type(o, type_props, params,
					     param_count);
	if (res != TEE_SUCCESS)
		return res;

	key = o->attr;

	res = crypto_acipher_gen_ed25519_key(key, key_size);
	if (res != TEE_SUCCESS)
		return res;

	/* Set bits for the generated public and private key */
	set_attribute(o, type_props, TEE_ATTR_ED25519_PRIVATE_VALUE);
	set_attribute(o, type_props, TEE_ATTR_ED25519_PUBLIC_VALUE);
	return TEE_SUCCESS;
}

static TEE_Result mldsa_get_prehash(uint32_t hash_algo,
				    enum mldsa_prehash *prehash,
				    size_t *digest_len)
{
	static const struct {
		uint32_t algo;
		enum mldsa_prehash prehash;
		uint8_t len;
	} map[] = {
		{ TEE_ALG_SHA224, MLDSA_PREHASH_SHA224, 28 },
		{ TEE_ALG_SHA256, MLDSA_PREHASH_SHA256, 32 },
		{ TEE_ALG_SHA384, MLDSA_PREHASH_SHA384, 48 },
		{ TEE_ALG_SHA512, MLDSA_PREHASH_SHA512, 64 },
		{ TEE_ALG_SHA3_224, MLDSA_PREHASH_SHA3_224, 28 },
		{ TEE_ALG_SHA3_256, MLDSA_PREHASH_SHA3_256, 32 },
		{ TEE_ALG_SHA3_384, MLDSA_PREHASH_SHA3_384, 48 },
		{ TEE_ALG_SHA3_512, MLDSA_PREHASH_SHA3_512, 64 },
		/* FIPS 204 section 5.4: 256 and 512 bits of output */
		{ TEE_ALG_SHAKE128, MLDSA_PREHASH_SHAKE128, 32 },
		{ TEE_ALG_SHAKE256, MLDSA_PREHASH_SHAKE256, 64 },
	};
	size_t n = 0;

	for (n = 0; n < ARRAY_SIZE(map); n++) {
		if (map[n].algo == hash_algo) {
			*prehash = map[n].prehash;
			*digest_len = map[n].len;
			return TEE_SUCCESS;
		}
	}

	return TEE_ERROR_BAD_PARAMETERS;
}

/*
 * Parse the OP-TEE ML-DSA operation parameters. A context string is copied
 * into a bounce buffer.
 */
static TEE_Result mldsa_parse_params(const TEE_Attribute *params,
				     size_t num_params, size_t msg_len,
				     struct mldsa_sign_params *p)
{
	TEE_Result res = TEE_ERROR_GENERIC;
	bool have_ctx = false;
	bool have_hedge = false;
	bool have_prehash = false;
	bool have_mu = false;
	size_t digest_len = 0;
	uint8_t *ctx = NULL;
	size_t n = 0;

	*p = (struct mldsa_sign_params){ };

	for (n = 0; n < num_params; n++) {
		const TEE_Attribute *a = params + n;

		switch (a->attributeID) {
		case TEE_ATTR_MLDSA_CTX:
			if (have_ctx ||
			    a->content.ref.length > MLDSA_CTX_MAX_SIZE)
				return TEE_ERROR_BAD_PARAMETERS;
			have_ctx = true;
			if (!a->content.ref.length)
				break;
			ctx = bb_alloc(a->content.ref.length);
			if (!ctx)
				return TEE_ERROR_OUT_OF_MEMORY;
			res = copy_from_user(ctx, a->content.ref.buffer,
					     a->content.ref.length);
			if (res != TEE_SUCCESS)
				return res;
			p->ctx = ctx;
			p->ctx_len = a->content.ref.length;
			break;
		case TEE_ATTR_MLDSA_HEDGE:
			if (have_hedge || a->content.value.b)
				return TEE_ERROR_BAD_PARAMETERS;
			have_hedge = true;
			switch (a->content.value.a) {
			case TEE_MLDSA_HEDGE_PREFERRED:
			case TEE_MLDSA_HEDGE_REQUIRED:
				p->deterministic = false;
				break;
			case TEE_MLDSA_HEDGE_DETERMINISTIC_REQUIRED:
				p->deterministic = true;
				break;
			default:
				return TEE_ERROR_BAD_PARAMETERS;
			}
			break;
		case TEE_ATTR_MLDSA_PREHASH:
			if (have_prehash || a->content.value.b)
				return TEE_ERROR_BAD_PARAMETERS;
			have_prehash = true;
			res = mldsa_get_prehash(a->content.value.a,
						&p->prehash, &digest_len);
			if (res != TEE_SUCCESS)
				return res;
			/* The message is the digest of the message */
			if (msg_len != digest_len)
				return TEE_ERROR_BAD_PARAMETERS;
			break;
		case TEE_ATTR_MLDSA_EXTERNAL_MU:
			if (have_mu || a->content.value.a != 1 ||
			    a->content.value.b)
				return TEE_ERROR_BAD_PARAMETERS;
			have_mu = true;
			/* The message is mu, its length checked later */
			p->external_mu = true;
			break;
		default:
			return TEE_ERROR_BAD_PARAMETERS;
		}
	}

	return TEE_SUCCESS;
}

static TEE_Result tee_svc_mldsa_sign(struct mldsa_keypair *key,
				     const TEE_Attribute *params,
				     size_t num_params, const void *msg,
				     size_t msg_len, void *sig, size_t *sig_len)
{
	size_t sz = crypto_mldsa_sig_size(key->param_set);
	struct mldsa_sign_params p = { };
	TEE_Result res = TEE_ERROR_GENERIC;
	uint8_t *buf = NULL;
	size_t len = sz;

	if (!sz)
		return TEE_ERROR_BAD_STATE;
	if (*sig_len < sz) {
		*sig_len = sz;
		return TEE_ERROR_SHORT_BUFFER;
	}

	res = mldsa_parse_params(params, num_params, msg_len, &p);
	if (res != TEE_SUCCESS)
		return res;

	/*
	 * Keep the signing workspace out of shared memory. Signatures can
	 * be larger than the bounce buffer region, so use the core heap.
	 */
	buf = malloc(sz);
	if (!buf)
		return TEE_ERROR_OUT_OF_MEMORY;

	enter_user_access();
	res = crypto_acipher_mldsa_sign(key, &p, msg, msg_len, buf, &len);
	exit_user_access();
	if (res == TEE_SUCCESS) {
		res = copy_to_user(sig, buf, len);
		*sig_len = len;
	}

	free_wipe(buf);
	return res;
}

static TEE_Result tee_svc_mldsa_verify(struct mldsa_public_key *key,
				       const TEE_Attribute *params,
				       size_t num_params, const void *msg,
				       size_t msg_len, const void *sig,
				       size_t sig_len)
{
	struct mldsa_sign_params p = { };
	TEE_Result res = TEE_ERROR_GENERIC;
	uint8_t *buf = NULL;

	res = mldsa_parse_params(params, num_params, msg_len, &p);
	if (res != TEE_SUCCESS)
		return res;

	if (sig_len != crypto_mldsa_sig_size(key->param_set))
		return TEE_ERROR_SIGNATURE_INVALID;

	/*
	 * The signature is copied to the core heap: it can be larger than the
	 * bounce buffer region.
	 */
	buf = malloc(sig_len);
	if (!buf)
		return TEE_ERROR_OUT_OF_MEMORY;
	res = copy_from_user(buf, sig, sig_len);
	if (res == TEE_SUCCESS) {
		enter_user_access();
		res = crypto_acipher_mldsa_verify(key, &p, msg, msg_len, buf,
						  sig_len);
		exit_user_access();
	}

	free(buf);
	return res;
}

/* The ML-DSA parameters without external mu, see mldsa_parse_params() */
static TEE_Result slhdsa_parse_params(const TEE_Attribute *params,
				      size_t num_params, size_t msg_len,
				      struct slhdsa_sign_params *p)
{
	struct mldsa_sign_params mp = { };
	TEE_Result res = TEE_ERROR_GENERIC;

	res = mldsa_parse_params(params, num_params, msg_len, &mp);
	if (res != TEE_SUCCESS)
		return res;
	if (mp.external_mu)
		return TEE_ERROR_BAD_PARAMETERS;

	p->ctx = mp.ctx;
	p->ctx_len = mp.ctx_len;
	p->prehash = mp.prehash;
	p->deterministic = mp.deterministic;
	return TEE_SUCCESS;
}

/*
 * SLH-DSA signs a copy of the message in core memory, into a signature in
 * core memory. The copy is bounded by CFG_CRYPTO_SLHDSA_MAX_MSG_SIZE:
 * neither GP nor PKCS#11 has a way to report a limit, so it is a
 * configured one rather than whatever the core heap has left.
 */
static TEE_Result tee_svc_slhdsa_sign(struct slhdsa_keypair *key,
				      const TEE_Attribute *params,
				      size_t num_params, const void *msg,
				      size_t msg_len, void *sig,
				      size_t *sig_len)
{
	size_t sz = crypto_slhdsa_sig_size(key->param_set);
	struct slhdsa_sign_params p = { };
	TEE_Result res = TEE_ERROR_GENERIC;
	uint8_t *m = NULL;
	uint8_t *buf = NULL;
	size_t len = sz;

	if (!sz)
		return TEE_ERROR_BAD_STATE;
	if (*sig_len < sz) {
		*sig_len = sz;
		return TEE_ERROR_SHORT_BUFFER;
	}

	res = slhdsa_parse_params(params, num_params, msg_len, &p);
	if (res != TEE_SUCCESS)
		return res;
	if (msg_len > CFG_CRYPTO_SLHDSA_MAX_MSG_SIZE)
		return TEE_ERROR_BAD_PARAMETERS;

	buf = malloc(sz);
	m = malloc(MAX(msg_len, 1U));
	if (!buf || !m) {
		res = TEE_ERROR_OUT_OF_MEMORY;
		goto out;
	}
	res = copy_from_user(m, msg, msg_len);
	if (res != TEE_SUCCESS)
		goto out;

	res = crypto_acipher_slhdsa_sign(key, &p, m, msg_len, buf, &len);
	if (res == TEE_SUCCESS) {
		res = copy_to_user(sig, buf, len);
		*sig_len = len;
	}
out:
	free(m);
	free_wipe(buf);
	return res;
}

static TEE_Result tee_svc_slhdsa_verify(struct slhdsa_public_key *key,
					const TEE_Attribute *params,
					size_t num_params, const void *msg,
					size_t msg_len, const void *sig,
					size_t sig_len)
{
	struct slhdsa_sign_params p = { };
	TEE_Result res = TEE_ERROR_GENERIC;
	uint8_t *buf = NULL;

	res = slhdsa_parse_params(params, num_params, msg_len, &p);
	if (res != TEE_SUCCESS)
		return res;

	if (sig_len != crypto_slhdsa_sig_size(key->param_set))
		return TEE_ERROR_SIGNATURE_INVALID;

	/* The signature is copied to the core heap */
	buf = malloc(sig_len);
	if (!buf)
		return TEE_ERROR_OUT_OF_MEMORY;
	res = copy_from_user(buf, sig, sig_len);
	if (res == TEE_SUCCESS) {
		enter_user_access();
		res = crypto_acipher_slhdsa_verify(key, &p, msg, msg_len, buf,
						   sig_len);
		exit_user_access();
	}

	free(buf);
	return res;
}

static TEE_Result
tee_svc_obj_generate_key_ed448(struct tee_obj *o,
			       const struct tee_cryp_obj_type_props *type_props,
			       uint32_t key_size, const TEE_Attribute *params,
			       uint32_t param_count)
{
	TEE_Result res = TEE_ERROR_GENERIC;

	/* Copy the present attributes into the obj before starting */
	res = tee_svc_cryp_obj_populate_type(o, type_props, params,
					     param_count);
	if (res != TEE_SUCCESS)
		return res;

	res = crypto_acipher_gen_ed448_key(o->attr, key_size);
	if (res != TEE_SUCCESS)
		return res;

	/* Set bits for the generated public and private key */
	set_attribute(o, type_props, TEE_ATTR_ED448_PRIVATE_VALUE);
	set_attribute(o, type_props, TEE_ATTR_ED448_PUBLIC_VALUE);
	return TEE_SUCCESS;
}

/* Also the EdDSA parameters of Ed448, GP v1.4 table 6-8 */
static TEE_Result
tee_svc_obj_ed25519_parse_params(const TEE_Attribute *params, size_t num_params,
				 bool *ph_flag, const uint8_t **ctx,
				 size_t *ctx_len)
{
	size_t n = 0;

	*ctx = NULL;

	for (n = 0; n < num_params; n++) {
		switch (params[n].attributeID) {
		case TEE_ATTR_EDDSA_PREHASH:
			if (params[n].content.value.b)
				return TEE_ERROR_BAD_PARAMETERS;
			if (!params[n].content.value.a)
				*ph_flag = false;
			else if (params[n].content.value.a == 1)
				*ph_flag = true;
			else
				return TEE_ERROR_BAD_PARAMETERS;
			break;

		case TEE_ATTR_ED25519_PH:
			/* GP v1.2: any value other than 0 selects Ed25519ph */
			*ph_flag = params[n].content.value.a;
			break;

		case TEE_ATTR_EDDSA_CTX:
			/* several provided contexts are treated as error */
			if (*ctx)
				return TEE_ERROR_BAD_PARAMETERS;

			*ctx_len = params[n].content.ref.length;
			if (*ctx_len > TEE_ED25519_CTX_MAX_LENGTH)
				return TEE_ERROR_BAD_PARAMETERS;

			if (!*ctx_len)
				break;

			*ctx = params[n].content.ref.buffer;
			if (!*ctx)
				return TEE_ERROR_BAD_PARAMETERS;
			break;

		default:
			return TEE_ERROR_BAD_PARAMETERS;
		}
	}

	return TEE_SUCCESS;
}

static TEE_Result
tee_svc_obj_ed25519_sign(struct ed25519_keypair *key,
			 const uint8_t *msg, size_t msg_len,
			 uint8_t *sig, size_t *sig_len,
			 const TEE_Attribute *params, size_t num_params)
{
	TEE_Result err = TEE_ERROR_GENERIC;
	size_t ctx_len = 0;
	const uint8_t *ctx = NULL;
	bool ph_flag = false;

	err = tee_svc_obj_ed25519_parse_params(params, num_params, &ph_flag,
					       &ctx, &ctx_len);
	if (err != TEE_SUCCESS)
		return err;

	if (ph_flag || ctx) {
		return crypto_acipher_ed25519ctx_sign(key, msg, msg_len, sig,
						      sig_len, ph_flag,
						      ctx, ctx_len);
	}

	return crypto_acipher_ed25519_sign(key, msg, msg_len, sig, sig_len);
}

static TEE_Result
tee_svc_obj_ed25519_verify(struct ed25519_public_key *key,
			   const uint8_t *msg, size_t msg_len,
			   const uint8_t *sig, size_t sig_len,
			   const TEE_Attribute *params, size_t num_params)
{
	TEE_Result err = TEE_ERROR_GENERIC;
	size_t ctx_len = 0;
	const uint8_t *ctx = NULL;
	bool ph_flag = false;

	err = tee_svc_obj_ed25519_parse_params(params, num_params, &ph_flag,
					       &ctx, &ctx_len);
	if (err)
		return err;

	if (ph_flag || ctx) {
		return crypto_acipher_ed25519ctx_verify(key, msg, msg_len, sig,
							sig_len, ph_flag,
							ctx, ctx_len);
	}

	return crypto_acipher_ed25519_verify(key, msg, msg_len, sig, sig_len);
}

/* The deprecated TEE_ATTR_ED25519_PH of GP v1.2 is only for Ed25519 */
static bool has_ed25519_ph(const TEE_Attribute *params, size_t num_params)
{
	size_t n = 0;

	for (n = 0; n < num_params; n++)
		if (params[n].attributeID == TEE_ATTR_ED25519_PH)
			return true;

	return false;
}

static TEE_Result
tee_svc_obj_ed448_sign(const struct ed448_keypair *key,
		       const uint8_t *msg, size_t msg_len,
		       uint8_t *sig, size_t *sig_len,
		       const TEE_Attribute *params, size_t num_params)
{
	TEE_Result res = TEE_ERROR_GENERIC;
	const uint8_t *ctx = NULL;
	bool ph_flag = false;
	size_t ctx_len = 0;

	if (has_ed25519_ph(params, num_params))
		return TEE_ERROR_BAD_PARAMETERS;

	res = tee_svc_obj_ed25519_parse_params(params, num_params, &ph_flag,
					       &ctx, &ctx_len);
	if (res)
		return res;

	return crypto_acipher_ed448_sign(key, ph_flag, ctx, ctx_len, msg,
					 msg_len, sig, sig_len);
}

static TEE_Result
tee_svc_obj_ed448_verify(const struct ed448_public_key *key,
			 const uint8_t *msg, size_t msg_len,
			 const uint8_t *sig, size_t sig_len,
			 const TEE_Attribute *params, size_t num_params)
{
	TEE_Result res = TEE_ERROR_GENERIC;
	const uint8_t *ctx = NULL;
	bool ph_flag = false;
	size_t ctx_len = 0;

	if (has_ed25519_ph(params, num_params))
		return TEE_ERROR_BAD_PARAMETERS;

	res = tee_svc_obj_ed25519_parse_params(params, num_params, &ph_flag,
					       &ctx, &ctx_len);
	if (res)
		return res;

	return crypto_acipher_ed448_verify(key, ph_flag, ctx, ctx_len, msg,
					   msg_len, sig, sig_len);
}

TEE_Result syscall_obj_generate_key(unsigned long obj, unsigned long key_size,
			const struct utee_attribute *usr_params,
			unsigned long param_count)
{
	struct ts_session *sess = ts_get_current_session();
	TEE_Result res = TEE_SUCCESS;
	const struct tee_cryp_obj_type_props *type_props = NULL;
	struct tee_obj *o = NULL;
	struct tee_cryp_obj_secret *key = NULL;
	size_t byte_size = 0;
	TEE_Attribute *params = NULL;
	size_t alloc_size = 0;

	res = tee_obj_get(to_user_ta_ctx(sess->ctx), uref_to_vaddr(obj), &o);
	if (res != TEE_SUCCESS)
		return res;

	/* Must be a transient object */
	if ((o->info.handleFlags & TEE_HANDLE_FLAG_PERSISTENT) != 0)
		return TEE_ERROR_BAD_STATE;

	/* Must not be initialized already */
	if ((o->info.handleFlags & TEE_HANDLE_FLAG_INITIALIZED) != 0)
		return TEE_ERROR_BAD_STATE;

	/* Find description of object */
	type_props = tee_svc_find_type_props(o->info.objectType);
	if (!type_props)
		return TEE_ERROR_NOT_SUPPORTED;

	if (o->info.objectType == TEE_TYPE_SLHDSA_KEYPAIR && !key_size)
		key_size = o->info.maxObjectSize;

	/* Check that key_size follows restrictions */
	res = check_key_size(type_props, key_size);
	if (res)
		return res;

	if (MUL_OVERFLOW(sizeof(TEE_Attribute), param_count, &alloc_size))
		return TEE_ERROR_OVERFLOW;

	params = malloc(alloc_size);
	if (!params)
		return TEE_ERROR_OUT_OF_MEMORY;
	res = copy_in_attrs(to_user_ta_ctx(sess->ctx), usr_params, param_count,
			    params);
	if (res != TEE_SUCCESS)
		goto out;

	res = tee_svc_cryp_check_attr(ATTR_USAGE_GENERATE_KEY, type_props,
				      params, param_count);
	if (res != TEE_SUCCESS)
		goto out;

	switch (o->info.objectType) {
	case TEE_TYPE_AES:
	case TEE_TYPE_DES:
	case TEE_TYPE_DES3:
	case TEE_TYPE_SM4:
	case TEE_TYPE_CHACHA20:
	case TEE_TYPE_POLY1305:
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
	case TEE_TYPE_HMAC_SM3:
	case TEE_TYPE_HKDF:
	case TEE_TYPE_GENERIC_SECRET:
		byte_size = key_size / 8;

		/*
		 * In GP Internal API Specification 1.0 the partity bits
		 * aren't counted when telling the size of the key in bits.
		 */
		if (is_gp_legacy_des_key_size(o->info.objectType, key_size))
			byte_size = (key_size + key_size / 7) / 8;

		key = (struct tee_cryp_obj_secret *)o->attr;
		if (byte_size > key->alloc_size) {
			res = TEE_ERROR_EXCESS_DATA;
			goto out;
		}

		res = crypto_rng_read((void *)(key + 1), byte_size);
		if (res != TEE_SUCCESS)
			goto out;

		key->key_size = byte_size;

		/* Set bits for all known attributes for this object type */
		o->have_attrs = (1 << type_props->num_type_attrs) - 1;

		break;

	case TEE_TYPE_RSA_KEYPAIR:
		res = tee_svc_obj_generate_key_rsa(o, type_props, key_size,
						   params, param_count);
		if (res != TEE_SUCCESS)
			goto out;
		break;

	case TEE_TYPE_DSA_KEYPAIR:
		res = tee_svc_obj_generate_key_dsa(o, type_props, key_size,
						   params, param_count);
		if (res != TEE_SUCCESS)
			goto out;
		break;

	case TEE_TYPE_DH_KEYPAIR:
		res = tee_svc_obj_generate_key_dh(o, type_props, key_size,
						  params, param_count);
		if (res != TEE_SUCCESS)
			goto out;
		break;

	case TEE_TYPE_ECDSA_KEYPAIR:
	case TEE_TYPE_ECDH_KEYPAIR:
	case TEE_TYPE_SM2_DSA_KEYPAIR:
	case TEE_TYPE_SM2_KEP_KEYPAIR:
	case TEE_TYPE_SM2_PKE_KEYPAIR:
		res = tee_svc_obj_generate_key_ecc(o, type_props, key_size,
						  params, param_count);
		if (res != TEE_SUCCESS)
			goto out;
		break;

	case TEE_TYPE_X25519_KEYPAIR:
		res = tee_svc_obj_generate_key_x25519(o, type_props, key_size,
						      params, param_count);
		if (res != TEE_SUCCESS)
			goto out;
		break;
	case TEE_TYPE_X448_KEYPAIR:
		res = tee_svc_obj_generate_key_x448(o, type_props, key_size,
						    params, param_count);
		if (res != TEE_SUCCESS)
			goto out;
		break;

	case TEE_TYPE_ED25519_KEYPAIR:
		res = tee_svc_obj_generate_key_ed25519(o, type_props, key_size,
						       params, param_count);
		if (res != TEE_SUCCESS)
			goto out;
		break;

	case TEE_TYPE_ED448_KEYPAIR:
		res = tee_svc_obj_generate_key_ed448(o, type_props, key_size,
						     params, param_count);
		if (res != TEE_SUCCESS)
			goto out;
		break;

	case TEE_TYPE_SLHDSA_KEYPAIR:
		res = tee_svc_obj_generate_key_slhdsa(o, type_props, key_size,
						      params, param_count);
		if (res != TEE_SUCCESS)
			goto out;
		break;

	case TEE_TYPE_MLDSA_KEYPAIR:
		res = tee_svc_obj_generate_key_mldsa(o, type_props, key_size);
		if (res != TEE_SUCCESS)
			goto out;
		break;

	case TEE_TYPE_MLKEM_KEYPAIR:
		res = tee_svc_obj_generate_key_mlkem(o, type_props, key_size);
		if (res != TEE_SUCCESS)
			goto out;
		break;

	default:
		res = TEE_ERROR_BAD_FORMAT;
	}

out:
	free_wipe(params);
	if (res == TEE_SUCCESS) {
		o->info.objectSize = key_size;
		o->info.handleFlags |= TEE_HANDLE_FLAG_INITIALIZED;
	}
	return res;
}

static TEE_Result tee_svc_cryp_get_state(struct ts_session *sess,
					 vaddr_t state_id,
					 struct tee_cryp_state **state)
{
	struct tee_cryp_state *s;
	struct user_ta_ctx *utc = to_user_ta_ctx(sess->ctx);

	TAILQ_FOREACH(s, &utc->cryp_states, link) {
		if (state_id == (vaddr_t)s) {
			*state = s;
			return TEE_SUCCESS;
		}
	}
	return TEE_ERROR_BAD_PARAMETERS;
}

static void cryp_state_free(struct user_ta_ctx *utc, struct tee_cryp_state *cs)
{
	struct tee_obj *o;

	if (tee_obj_get(utc, cs->key1, &o) == TEE_SUCCESS)
		tee_obj_close(utc, o);
	if (tee_obj_get(utc, cs->key2, &o) == TEE_SUCCESS)
		tee_obj_close(utc, o);

	TAILQ_REMOVE(&utc->cryp_states, cs, link);
	if (cs->ctx_finalize != NULL)
		cs->ctx_finalize(cs->ctx);

	switch (TEE_ALG_GET_CLASS(cs->algo)) {
	case TEE_OPERATION_CIPHER:
		crypto_cipher_free_ctx(cs->ctx);
		break;
	case TEE_OPERATION_AE:
		crypto_authenc_free_ctx(cs->ctx);
		break;
	case TEE_OPERATION_DIGEST:
		crypto_hash_free_ctx(cs->ctx);
		break;
	case TEE_OPERATION_MAC:
		crypto_mac_free_ctx(cs->ctx);
		break;
	default:
		assert(!cs->ctx);
	}

	free(cs);
}

static TEE_Result tee_svc_cryp_check_key_type(const struct tee_obj *o,
					      uint32_t algo,
					      TEE_OperationMode mode)
{
	uint32_t req_key_type;
	uint32_t req_key_type2 = 0;

	switch (TEE_ALG_GET_MAIN_ALG(algo)) {
	case TEE_MAIN_ALGO_MD5:
		req_key_type = TEE_TYPE_HMAC_MD5;
		break;
	case TEE_MAIN_ALGO_SHA1:
		req_key_type = TEE_TYPE_HMAC_SHA1;
		break;
	case TEE_MAIN_ALGO_SHA224:
		req_key_type = TEE_TYPE_HMAC_SHA224;
		break;
	case TEE_MAIN_ALGO_SHA256:
		req_key_type = TEE_TYPE_HMAC_SHA256;
		break;
	case TEE_MAIN_ALGO_SHA384:
		req_key_type = TEE_TYPE_HMAC_SHA384;
		break;
	case TEE_MAIN_ALGO_SHA512:
		req_key_type = TEE_TYPE_HMAC_SHA512;
		break;
	case TEE_MAIN_ALGO_SHA3_224:
		req_key_type = TEE_TYPE_HMAC_SHA3_224;
		break;
	case TEE_MAIN_ALGO_SHA3_256:
		req_key_type = TEE_TYPE_HMAC_SHA3_256;
		break;
	case TEE_MAIN_ALGO_SHA3_384:
		req_key_type = TEE_TYPE_HMAC_SHA3_384;
		break;
	case TEE_MAIN_ALGO_SHA3_512:
		req_key_type = TEE_TYPE_HMAC_SHA3_512;
		break;
	case TEE_MAIN_ALGO_SM3:
		req_key_type = TEE_TYPE_HMAC_SM3;
		break;
	case TEE_MAIN_ALGO_AES:
		req_key_type = TEE_TYPE_AES;
		break;
	case TEE_MAIN_ALGO_DES:
		req_key_type = TEE_TYPE_DES;
		break;
	case TEE_MAIN_ALGO_DES3:
		req_key_type = TEE_TYPE_DES3;
		break;
	case TEE_MAIN_ALGO_SM4:
		req_key_type = TEE_TYPE_SM4;
		break;
	case TEE_MAIN_ALGO_CHACHA20:
		req_key_type = TEE_TYPE_CHACHA20;
		break;
	case TEE_MAIN_ALGO_POLY1305:
		req_key_type = TEE_TYPE_POLY1305;
		break;
	case TEE_MAIN_ALGO_RSA:
		if (mode == TEE_MODE_ENCRYPT || mode == TEE_MODE_VERIFY)
			req_key_type = TEE_TYPE_RSA_PUBLIC_KEY;
		else if (mode == TEE_MODE_DECRYPT || mode == TEE_MODE_SIGN)
			req_key_type = TEE_TYPE_RSA_KEYPAIR;
		else
			return TEE_ERROR_BAD_PARAMETERS;
		break;
	case TEE_MAIN_ALGO_DSA:
		req_key_type = TEE_TYPE_DSA_KEYPAIR;
		if (mode == TEE_MODE_ENCRYPT || mode == TEE_MODE_VERIFY)
			req_key_type2 = TEE_TYPE_DSA_PUBLIC_KEY;
		break;
	case TEE_MAIN_ALGO_DH:
		req_key_type = TEE_TYPE_DH_KEYPAIR;
		break;
	case TEE_MAIN_ALGO_ECDSA:
		if (mode == TEE_MODE_VERIFY)
			req_key_type = TEE_TYPE_ECDSA_PUBLIC_KEY;
		else if (mode == TEE_MODE_SIGN)
			req_key_type = TEE_TYPE_ECDSA_KEYPAIR;
		else
			return TEE_ERROR_BAD_PARAMETERS;
		break;
	case TEE_MAIN_ALGO_ECDH:
		req_key_type = TEE_TYPE_ECDH_KEYPAIR;
		break;
	case TEE_MAIN_ALGO_ED25519:
		if (mode == TEE_MODE_VERIFY)
			req_key_type = TEE_TYPE_ED25519_PUBLIC_KEY;
		else if (mode == TEE_MODE_SIGN)
			req_key_type = TEE_TYPE_ED25519_KEYPAIR;
		else
			return TEE_ERROR_BAD_PARAMETERS;
		break;
	case TEE_MAIN_ALGO_ED448:
		if (mode == TEE_MODE_VERIFY)
			req_key_type = TEE_TYPE_ED448_PUBLIC_KEY;
		else if (mode == TEE_MODE_SIGN)
			req_key_type = TEE_TYPE_ED448_KEYPAIR;
		else
			return TEE_ERROR_BAD_PARAMETERS;
		break;
	case TEE_MAIN_ALGO_MLDSA:
		if (mode == TEE_MODE_VERIFY)
			req_key_type = TEE_TYPE_MLDSA_PUBLIC_KEY;
		else if (mode == TEE_MODE_SIGN)
			req_key_type = TEE_TYPE_MLDSA_KEYPAIR;
		else
			return TEE_ERROR_BAD_PARAMETERS;
		break;
	case TEE_MAIN_ALGO_SLHDSA:
		if (mode == TEE_MODE_VERIFY)
			req_key_type = TEE_TYPE_SLHDSA_PUBLIC_KEY;
		else if (mode == TEE_MODE_SIGN)
			req_key_type = TEE_TYPE_SLHDSA_KEYPAIR;
		else
			return TEE_ERROR_BAD_PARAMETERS;
		break;
	case TEE_MAIN_ALGO_MLKEM:
		if (mode == TEE_MODE_ENCAPSULATE)
			req_key_type = TEE_TYPE_MLKEM_PUBLIC_KEY;
		else if (mode == TEE_MODE_DECAPSULATE)
			req_key_type = TEE_TYPE_MLKEM_KEYPAIR;
		else
			return TEE_ERROR_BAD_PARAMETERS;
		break;
	case TEE_MAIN_ALGO_SM2_PKE:
		if (mode == TEE_MODE_ENCRYPT)
			req_key_type = TEE_TYPE_SM2_PKE_PUBLIC_KEY;
		else
			req_key_type = TEE_TYPE_SM2_PKE_KEYPAIR;
		break;
	case TEE_MAIN_ALGO_SM2_DSA_SM3:
		if (mode == TEE_MODE_VERIFY)
			req_key_type = TEE_TYPE_SM2_DSA_PUBLIC_KEY;
		else
			req_key_type = TEE_TYPE_SM2_DSA_KEYPAIR;
		break;
#if defined(CFG_CRYPTO_SM2_KEP)
	case TEE_MAIN_ALGO_SM2_KEP:
		req_key_type = TEE_TYPE_SM2_KEP_KEYPAIR;
		req_key_type2 = TEE_TYPE_SM2_KEP_PUBLIC_KEY;
		break;
#endif
#if defined(CFG_CRYPTO_HKDF)
	case TEE_MAIN_ALGO_HKDF:
		if (algo == TEE_ALG_HKDF)
			req_key_type = TEE_TYPE_HKDF;
		else
			req_key_type = TEE_TYPE_HKDF_IKM;
		break;
#endif
#if defined(CFG_CRYPTO_CONCAT_KDF)
	case TEE_MAIN_ALGO_CONCAT_KDF:
		req_key_type = TEE_TYPE_CONCAT_KDF_Z;
		break;
#endif
#if defined(CFG_CRYPTO_PBKDF2)
	case TEE_MAIN_ALGO_PBKDF2:
		req_key_type = TEE_TYPE_PBKDF2_PASSWORD;
		break;
#endif
	case TEE_MAIN_ALGO_X25519:
		req_key_type = TEE_TYPE_X25519_KEYPAIR;
		break;
	case TEE_MAIN_ALGO_X448:
		req_key_type = TEE_TYPE_X448_KEYPAIR;
		break;
	default:
		return TEE_ERROR_BAD_PARAMETERS;
	}

	if (req_key_type != o->info.objectType &&
	    req_key_type2 != o->info.objectType)
		return TEE_ERROR_BAD_PARAMETERS;
	return TEE_SUCCESS;
}

static TEE_Result check_cipher_key_usage(const struct tee_obj *o,
					 uint32_t algo,
					 TEE_OperationMode mode)
{
	uint32_t obj_usage = 0;

	if (TEE_ALG_GET_CLASS(algo) != TEE_OPERATION_CIPHER)
		return TEE_SUCCESS;

	if (o->info.handleFlags & TEE_HANDLE_FLAG_PERSISTENT) {
		tee_pobj_lock_usage(o->pobj);
		obj_usage = o->pobj->obj_info_usage;
		tee_pobj_unlock_usage(o->pobj);
	} else {
		obj_usage = o->info.objectUsage;
	}

	if ((mode == TEE_MODE_ENCRYPT &&
	     !(obj_usage & TEE_USAGE_ENCRYPT)) ||
	    (mode == TEE_MODE_DECRYPT &&
	     !(obj_usage & TEE_USAGE_DECRYPT)))
		return TEE_ERROR_BAD_PARAMETERS;

	return TEE_SUCCESS;
}

static uint32_t translate_compat_algo(uint32_t algo)
{
	switch (algo) {
	case __OPTEE_ALG_ECDSA_P192:
		return TEE_ALG_ECDSA_SHA1;
	case __OPTEE_ALG_ECDSA_P224:
		return TEE_ALG_ECDSA_SHA224;
	case __OPTEE_ALG_ECDSA_P256:
		return TEE_ALG_ECDSA_SHA256;
	case __OPTEE_ALG_ECDSA_P384:
		return TEE_ALG_ECDSA_SHA384;
	case __OPTEE_ALG_ECDSA_P521:
		return TEE_ALG_ECDSA_SHA512;
	case __OPTEE_ALG_ECDH_P192:
	case __OPTEE_ALG_ECDH_P224:
	case __OPTEE_ALG_ECDH_P256:
	case __OPTEE_ALG_ECDH_P384:
	case __OPTEE_ALG_ECDH_P521:
		return TEE_ALG_ECDH_DERIVE_SHARED_SECRET;
	default:
		return algo;
	}
}

TEE_Result syscall_cryp_state_alloc(unsigned long algo, unsigned long mode,
			unsigned long key1, unsigned long key2,
			uint32_t *state)
{
	struct ts_session *sess = ts_get_current_session();
	struct user_ta_ctx *utc = to_user_ta_ctx(sess->ctx);
	TEE_Result res = TEE_SUCCESS;
	struct tee_cryp_state *cs = NULL;
	struct tee_obj *o1 = NULL;
	struct tee_obj *o2 = NULL;

	algo = translate_compat_algo(algo);

	if (key1 != 0) {
		res = tee_obj_get(utc, uref_to_vaddr(key1), &o1);
		if (res != TEE_SUCCESS)
			return res;
		if (o1->busy)
			return TEE_ERROR_BAD_PARAMETERS;
		res = tee_svc_cryp_check_key_type(o1, algo, mode);
		if (res != TEE_SUCCESS)
			return res;
		res = check_cipher_key_usage(o1, algo, mode);
		if (res != TEE_SUCCESS)
			return res;
	}
	if (key2 != 0) {
		res = tee_obj_get(utc, uref_to_vaddr(key2), &o2);
		if (res != TEE_SUCCESS)
			return res;
		if (o2->busy)
			return TEE_ERROR_BAD_PARAMETERS;
		res = tee_svc_cryp_check_key_type(o2, algo, mode);
		if (res != TEE_SUCCESS)
			return res;
		res = check_cipher_key_usage(o2, algo, mode);
		if (res != TEE_SUCCESS)
			return res;
	}

	cs = calloc(1, sizeof(struct tee_cryp_state));
	if (!cs)
		return TEE_ERROR_OUT_OF_MEMORY;
	TAILQ_INSERT_TAIL(&utc->cryp_states, cs, link);
	cs->algo = algo;
	cs->mode = mode;
	cs->state = CRYP_STATE_UNINITIALIZED;

	switch (TEE_ALG_GET_CLASS(algo)) {
	case TEE_OPERATION_CIPHER:
		if ((TEE_ALG_GET_CHAIN_MODE(algo) == TEE_CHAIN_MODE_XTS &&
		     (key1 == 0 || key2 == 0)) ||
		    (TEE_ALG_GET_CHAIN_MODE(algo) != TEE_CHAIN_MODE_XTS &&
		    (key1 == 0 || key2 != 0))) {
			res = TEE_ERROR_BAD_PARAMETERS;
		} else {
			res = crypto_cipher_alloc_ctx(&cs->ctx, algo);
			if (res != TEE_SUCCESS)
				break;
		}
		break;
	case TEE_OPERATION_AE:
		if (key1 == 0 || key2 != 0) {
			res = TEE_ERROR_BAD_PARAMETERS;
		} else {
			res = crypto_authenc_alloc_ctx(&cs->ctx, algo);
			if (res != TEE_SUCCESS)
				break;
		}
		break;
	case TEE_OPERATION_MAC:
		if (key1 == 0 || key2 != 0) {
			res = TEE_ERROR_BAD_PARAMETERS;
		} else {
			res = crypto_mac_alloc_ctx(&cs->ctx, algo);
			if (res != TEE_SUCCESS)
				break;
		}
		break;
	case TEE_OPERATION_DIGEST:
		if (key1 != 0 || key2 != 0) {
			res = TEE_ERROR_BAD_PARAMETERS;
		} else {
			res = crypto_hash_alloc_ctx(&cs->ctx, algo);
			if (res != TEE_SUCCESS)
				break;
		}
		break;
	case TEE_OPERATION_ASYMMETRIC_CIPHER:
	case TEE_OPERATION_ASYMMETRIC_SIGNATURE:
		if (algo == TEE_ALG_RSASSA_PKCS1_V1_5 &&
		    !IS_ENABLED(CFG_CRYPTO_RSASSA_NA1)) {
			res = TEE_ERROR_NOT_SUPPORTED;
			break;
		}
		if (key1 == 0 || key2 != 0)
			res = TEE_ERROR_BAD_PARAMETERS;
		break;
	case TEE_OPERATION_KEY_DERIVATION:
		if (algo == TEE_ALG_SM2_KEP) {
			if (key1 == 0 || key2 == 0)
				res = TEE_ERROR_BAD_PARAMETERS;
		} else {
			if (key1 == 0 || key2 != 0)
				res = TEE_ERROR_BAD_PARAMETERS;
		}
		break;
	case TEE_OPERATION_ENCAPSULATE:
		/* Also TEE_OPERATION_DECAPSULATE, which is selected by mode */
		if ((mode != TEE_MODE_ENCAPSULATE &&
		     mode != TEE_MODE_DECAPSULATE) || key1 == 0 || key2 != 0)
			res = TEE_ERROR_BAD_PARAMETERS;
		break;
	default:
		res = TEE_ERROR_NOT_SUPPORTED;
		break;
	}
	if (res != TEE_SUCCESS)
		goto out;

	res = copy_kaddr_to_uref(state, cs);
	if (res != TEE_SUCCESS)
		goto out;

	/* Register keys */
	if (o1 != NULL) {
		o1->busy = true;
		cs->key1 = (vaddr_t)o1;
	}
	if (o2 != NULL) {
		o2->busy = true;
		cs->key2 = (vaddr_t)o2;
	}

out:
	if (res != TEE_SUCCESS)
		cryp_state_free(utc, cs);
	return res;
}

TEE_Result syscall_cryp_state_copy(unsigned long dst, unsigned long src)
{
	struct ts_session *sess = ts_get_current_session();
	TEE_Result res = TEE_SUCCESS;
	struct tee_cryp_state *cs_dst = NULL;
	struct tee_cryp_state *cs_src = NULL;

	res = tee_svc_cryp_get_state(sess, uref_to_vaddr(dst), &cs_dst);
	if (res != TEE_SUCCESS)
		return res;

	res = tee_svc_cryp_get_state(sess, uref_to_vaddr(src), &cs_src);
	if (res != TEE_SUCCESS)
		return res;
	if (cs_dst->algo != cs_src->algo || cs_dst->mode != cs_src->mode)
		return TEE_ERROR_BAD_PARAMETERS;

	switch (TEE_ALG_GET_CLASS(cs_src->algo)) {
	case TEE_OPERATION_CIPHER:
		crypto_cipher_copy_state(cs_dst->ctx, cs_src->ctx);
		break;
	case TEE_OPERATION_AE:
		crypto_authenc_copy_state(cs_dst->ctx, cs_src->ctx);
		break;
	case TEE_OPERATION_DIGEST:
		crypto_hash_copy_state(cs_dst->ctx, cs_src->ctx);
		break;
	case TEE_OPERATION_MAC:
		crypto_mac_copy_state(cs_dst->ctx, cs_src->ctx);
		break;
	default:
		return TEE_ERROR_BAD_STATE;
	}

	cs_dst->state = cs_src->state;
	cs_dst->ctx_finalize = cs_src->ctx_finalize;

	return TEE_SUCCESS;
}

void tee_svc_cryp_free_states(struct user_ta_ctx *utc)
{
	struct tee_cryp_state_head *states = &utc->cryp_states;

	while (!TAILQ_EMPTY(states))
		cryp_state_free(utc, TAILQ_FIRST(states));
}

TEE_Result syscall_cryp_state_free(unsigned long state)
{
	struct ts_session *sess = ts_get_current_session();
	TEE_Result res = TEE_SUCCESS;
	struct tee_cryp_state *cs = NULL;

	res = tee_svc_cryp_get_state(sess, uref_to_vaddr(state), &cs);
	if (res != TEE_SUCCESS)
		return res;
	cryp_state_free(to_user_ta_ctx(sess->ctx), cs);
	return TEE_SUCCESS;
}

TEE_Result syscall_hash_init(unsigned long state,
			     const void *iv __maybe_unused,
			     size_t iv_len __maybe_unused)
{
	struct ts_session *sess = ts_get_current_session();
	TEE_Result res = TEE_SUCCESS;
	struct tee_cryp_state *cs = NULL;

	res = tee_svc_cryp_get_state(sess, uref_to_vaddr(state), &cs);
	if (res != TEE_SUCCESS)
		return res;

	switch (TEE_ALG_GET_CLASS(cs->algo)) {
	case TEE_OPERATION_DIGEST:
		res = crypto_hash_init(cs->ctx);
		if (res != TEE_SUCCESS)
			return res;
		break;
	case TEE_OPERATION_MAC:
		{
			struct tee_obj *o;
			struct tee_cryp_obj_secret *key;

			res = tee_obj_get(to_user_ta_ctx(sess->ctx),
					  cs->key1, &o);
			if (res != TEE_SUCCESS)
				return res;
			if ((o->info.handleFlags &
			     TEE_HANDLE_FLAG_INITIALIZED) == 0)
				return TEE_ERROR_BAD_PARAMETERS;

			key = (struct tee_cryp_obj_secret *)o->attr;
			res = crypto_mac_init(cs->ctx, (void *)(key + 1),
					      key->key_size);
			if (res != TEE_SUCCESS)
				return res;
			break;
		}
	default:
		return TEE_ERROR_BAD_PARAMETERS;
	}

	cs->state = CRYP_STATE_INITIALIZED;

	return TEE_SUCCESS;
}

TEE_Result syscall_hash_update(unsigned long state, const void *chunk,
			size_t chunk_size)
{
	struct ts_session *sess = ts_get_current_session();
	struct tee_cryp_state *cs = NULL;
	TEE_Result res = TEE_SUCCESS;

	/* No data, but size provided isn't valid parameters. */
	if (!chunk && chunk_size)
		return TEE_ERROR_BAD_PARAMETERS;

	/* Zero length hash is valid, but nothing we need to do. */
	if (!chunk_size)
		return TEE_SUCCESS;

	chunk = memtag_strip_tag_const(chunk);

	res = vm_check_access_rights(&to_user_ta_ctx(sess->ctx)->uctx,
				     TEE_MEMORY_ACCESS_READ |
				     TEE_MEMORY_ACCESS_ANY_OWNER,
				     (uaddr_t)chunk, chunk_size);
	if (res != TEE_SUCCESS)
		return res;

	res = tee_svc_cryp_get_state(sess, uref_to_vaddr(state), &cs);
	if (res != TEE_SUCCESS)
		return res;

	if (cs->state != CRYP_STATE_INITIALIZED)
		return TEE_ERROR_BAD_STATE;

	switch (TEE_ALG_GET_CLASS(cs->algo)) {
	case TEE_OPERATION_DIGEST:
		enter_user_access();
		res = crypto_hash_update(cs->ctx, chunk, chunk_size);
		exit_user_access();
		if (res != TEE_SUCCESS)
			return res;
		break;
	case TEE_OPERATION_MAC:
		enter_user_access();
		res = crypto_mac_update(cs->ctx, chunk, chunk_size);
		exit_user_access();
		if (res != TEE_SUCCESS)
			return res;
		break;
	default:
		return TEE_ERROR_BAD_PARAMETERS;
	}

	return TEE_SUCCESS;
}

static bool is_xof_algo(uint32_t algo)
{
	return algo == TEE_ALG_SHAKE128 || algo == TEE_ALG_SHAKE256;
}

TEE_Result syscall_hash_final(unsigned long state, const void *chunk,
			size_t chunk_size, void *hash, uint64_t *hash_len)
{
	struct ts_session *sess = ts_get_current_session();
	struct tee_cryp_state *cs = NULL;
	TEE_Result res2 = TEE_SUCCESS;
	TEE_Result res = TEE_SUCCESS;
	size_t hash_size = 0;
	size_t hlen = 0;

	/* No data, but size provided isn't valid parameters. */
	if (!chunk && chunk_size)
		return TEE_ERROR_BAD_PARAMETERS;

	chunk = memtag_strip_tag_const(chunk);
	hash = memtag_strip_tag(hash);

	res = vm_check_access_rights(&to_user_ta_ctx(sess->ctx)->uctx,
				     TEE_MEMORY_ACCESS_READ |
				     TEE_MEMORY_ACCESS_ANY_OWNER,
				     (uaddr_t)chunk, chunk_size);
	if (res != TEE_SUCCESS)
		return res;

	res = get_user_u64_as_size_t(&hlen, hash_len);
	if (res != TEE_SUCCESS)
		return res;

	res = vm_check_access_rights(&to_user_ta_ctx(sess->ctx)->uctx,
				     TEE_MEMORY_ACCESS_READ |
				     TEE_MEMORY_ACCESS_WRITE |
				     TEE_MEMORY_ACCESS_ANY_OWNER,
				     (uaddr_t)hash, hlen);
	if (res != TEE_SUCCESS)
		return res;

	res = tee_svc_cryp_get_state(sess, uref_to_vaddr(state), &cs);
	if (res != TEE_SUCCESS)
		return res;

	if (cs->state != CRYP_STATE_INITIALIZED)
		return TEE_ERROR_BAD_STATE;

	switch (TEE_ALG_GET_CLASS(cs->algo)) {
	case TEE_OPERATION_DIGEST:
		if (is_xof_algo(cs->algo)) {
			if (chunk_size) {
				enter_user_access();
				res = crypto_hash_update(cs->ctx, chunk,
							 chunk_size);
				exit_user_access();
				if (res)
					return res;
			}

			/*
			 * hash_size is supposed to be unchanged for XOF
			 * algorithms so return directly.
			 */
			enter_user_access();
			res = crypto_hash_final(cs->ctx, hash, hlen);
			exit_user_access();
			return res;
		}

		res = tee_alg_get_digest_size(cs->algo, &hash_size);
		if (res != TEE_SUCCESS)
			return res;
		if (hlen < hash_size) {
			res = TEE_ERROR_SHORT_BUFFER;
			goto out;
		}

		if (chunk_size) {
			enter_user_access();
			res = crypto_hash_update(cs->ctx, chunk, chunk_size);
			exit_user_access();
			if (res != TEE_SUCCESS)
				return res;
		}

		enter_user_access();
		res = crypto_hash_final(cs->ctx, hash, hash_size);
		exit_user_access();
		if (res != TEE_SUCCESS)
			return res;
		break;

	case TEE_OPERATION_MAC:
		res = tee_alg_get_digest_size(cs->algo, &hash_size);
		if (res != TEE_SUCCESS)
			return res;
		if (hlen < hash_size) {
			res = TEE_ERROR_SHORT_BUFFER;
			goto out;
		}

		if (chunk_size) {
			enter_user_access();
			res = crypto_mac_update(cs->ctx, chunk, chunk_size);
			exit_user_access();
			if (res != TEE_SUCCESS)
				return res;
		}

		enter_user_access();
		res = crypto_mac_final(cs->ctx, hash, hash_size);
		exit_user_access();
		if (res != TEE_SUCCESS)
			return res;
		break;

	default:
		return TEE_ERROR_BAD_PARAMETERS;
	}
out:
	res2 = put_user_u64(hash_len, hash_size);
	if (res2 != TEE_SUCCESS)
		return res2;
	return res;
}

TEE_Result syscall_cipher_init(unsigned long state, const void *iv,
			size_t iv_len)
{
	struct ts_session *sess = ts_get_current_session();
	struct user_ta_ctx *utc = to_user_ta_ctx(sess->ctx);
	struct tee_cryp_obj_secret *key1 = NULL;
	struct tee_cryp_state *cs = NULL;
	TEE_Result res = TEE_SUCCESS;
	struct tee_obj *o = NULL;
	void *iv_bbuf = NULL;

	res = tee_svc_cryp_get_state(sess, uref_to_vaddr(state), &cs);
	if (res != TEE_SUCCESS)
		return res;

	if (TEE_ALG_GET_CLASS(cs->algo) != TEE_OPERATION_CIPHER)
		return TEE_ERROR_BAD_STATE;

	res = tee_obj_get(utc, cs->key1, &o);
	if (res != TEE_SUCCESS)
		return res;
	if ((o->info.handleFlags & TEE_HANDLE_FLAG_INITIALIZED) == 0)
		return TEE_ERROR_BAD_PARAMETERS;

	key1 = o->attr;

	res = bb_memdup_user(iv, iv_len, &iv_bbuf);
	if (res)
		return res;

	if (tee_obj_get(utc, cs->key2, &o) == TEE_SUCCESS) {
		struct tee_cryp_obj_secret *key2 = o->attr;

		if ((o->info.handleFlags & TEE_HANDLE_FLAG_INITIALIZED) == 0)
			return TEE_ERROR_BAD_PARAMETERS;

		res = crypto_cipher_init(cs->ctx, cs->mode,
					 (uint8_t *)(key1 + 1), key1->key_size,
					 (uint8_t *)(key2 + 1), key2->key_size,
					 iv_bbuf, iv_len);
	} else {
		res = crypto_cipher_init(cs->ctx, cs->mode,
					 (uint8_t *)(key1 + 1), key1->key_size,
					 NULL, 0, iv_bbuf, iv_len);
	}
	if (res != TEE_SUCCESS)
		return res;

	cs->ctx_finalize = crypto_cipher_final;
	cs->state = CRYP_STATE_INITIALIZED;

	return TEE_SUCCESS;
}

static TEE_Result tee_svc_cipher_update_helper(unsigned long state,
			bool last_block, const void *src, size_t src_len,
			void *dst, uint64_t *dst_len)
{
	struct ts_session *sess = ts_get_current_session();
	struct tee_cryp_state *cs = NULL;
	TEE_Result res = TEE_SUCCESS;
	size_t dlen = 0;

	res = tee_svc_cryp_get_state(sess, uref_to_vaddr(state), &cs);
	if (res != TEE_SUCCESS)
		return res;

	if (cs->state != CRYP_STATE_INITIALIZED)
		return TEE_ERROR_BAD_STATE;

	src = memtag_strip_tag_const(src);
	dst = memtag_strip_tag(dst);

	res = vm_check_access_rights(&to_user_ta_ctx(sess->ctx)->uctx,
				     TEE_MEMORY_ACCESS_READ |
				     TEE_MEMORY_ACCESS_ANY_OWNER,
				     (uaddr_t)src, src_len);
	if (res != TEE_SUCCESS)
		return res;

	if (!dst_len) {
		dlen = 0;
	} else {
		struct user_mode_ctx *uctx = &to_user_ta_ctx(sess->ctx)->uctx;
		uint32_t flags = TEE_MEMORY_ACCESS_READ |
				 TEE_MEMORY_ACCESS_WRITE |
				 TEE_MEMORY_ACCESS_ANY_OWNER;

		res = get_user_u64_as_size_t(&dlen, dst_len);
		if (res != TEE_SUCCESS)
			return res;

		res = vm_check_access_rights(uctx, flags, (uaddr_t)dst, dlen);
		if (res != TEE_SUCCESS)
			return res;
	}

	if (dlen < src_len) {
		res = TEE_ERROR_SHORT_BUFFER;
		goto out;
	}

	if (src_len > 0) {
		/* Permit src_len == 0 to finalize the operation */
		enter_user_access();
		res = tee_do_cipher_update(cs->ctx, cs->algo, cs->mode,
					   last_block, src, src_len, dst);
		exit_user_access();
	}

	if (last_block && cs->ctx_finalize != NULL) {
		cs->ctx_finalize(cs->ctx);
		cs->ctx_finalize = NULL;
	}

out:
	if ((res == TEE_SUCCESS || res == TEE_ERROR_SHORT_BUFFER) &&
	    dst_len != NULL) {
		TEE_Result res2;

		res2 = put_user_u64(dst_len, src_len);
		if (res2 != TEE_SUCCESS)
			res = res2;
	}

	return res;
}

TEE_Result syscall_cipher_update(unsigned long state, const void *src,
			size_t src_len, void *dst, uint64_t *dst_len)
{
	return tee_svc_cipher_update_helper(state, false /* last_block */,
					    src, src_len, dst, dst_len);
}

TEE_Result syscall_cipher_final(unsigned long state, const void *src,
			size_t src_len, void *dst, uint64_t *dst_len)
{
	return tee_svc_cipher_update_helper(state, true /* last_block */,
					    src, src_len, dst, dst_len);
}

#if defined(CFG_CRYPTO_HKDF)
/*
 * TEE_ATTR_HKDF_HASH_ALGORITHM holds a GP digest algorithm identifier,
 * tee_cryp_hkdf() takes the main hash of the HMAC and digest identifiers.
 */
static TEE_Result hkdf_gp_hash(uint32_t algo, uint32_t *hash_id)
{
	switch (algo) {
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
	case TEE_ALG_SM3:
		*hash_id = TEE_ALG_GET_MAIN_ALG(algo);
		return TEE_SUCCESS;
	default:
		return TEE_ERROR_BAD_PARAMETERS;
	}
}

/*
 * TEE_ALG_HKDF (GP v1.3) takes the hash from TEE_ATTR_HKDF_HASH_ALGORITHM,
 * SHA-256 if absent, and the output length from TEE_ATTR_KDF_KEY_SIZE,
 * default_okm_len (the maximum size of the derived key) if absent. The
 * OP-TEE extension algorithms TEE_ALG_HKDF_<hash>_DERIVE_KEY fix the hash
 * and require the length.
 */
static TEE_Result get_hkdf_params(uint32_t algo, const TEE_Attribute *params,
				  uint32_t param_count,
				  void **salt, size_t *salt_len, void **info,
				  size_t *info_len, size_t *okm_len,
				  uint32_t *hash_id, size_t default_okm_len)
{
	TEE_Result res = TEE_SUCCESS;
	size_t n;
	enum { SALT = 0x1, LENGTH = 0x2, INFO = 0x4, HASH = 0x8 };
	uint8_t found = 0;

	*salt = *info = NULL;
	*salt_len = *info_len = *okm_len = 0;

	if (algo == TEE_ALG_HKDF) {
		*hash_id = TEE_MAIN_ALGO_SHA256;
	} else {
		*hash_id = TEE_ALG_GET_DIGEST_HASH(algo);
		found |= HASH;
	}

	for (n = 0; n < param_count; n++) {
		const TEE_Attribute *p = &params[n];

		switch (p->attributeID) {
		case __OPTEE_TEE_ATTR_HKDF_SALT:
		case TEE_ATTR_HKDF_SALT:
			if (!(found & SALT)) {
				*salt_len = p->content.ref.length;
				res = bb_memdup_user(p->content.ref.buffer,
						     *salt_len, salt);
				if (res)
					return res;

				found |= SALT;
			}
			break;
		case TEE_ATTR_KDF_KEY_SIZE:
		case TEE_ATTR_HKDF_OKM_LENGTH:
			if (!(found & LENGTH)) {
				*okm_len = p->content.value.a;
				found |= LENGTH;
			}
			break;
		case __OPTEE_ATTR_HKDF_INFO:
		case TEE_ATTR_HKDF_INFO:
			if (!(found & INFO)) {
				*info_len = p->content.ref.length;
				res = bb_memdup_user(p->content.ref.buffer,
						     *info_len, info);
				if (res)
					return res;

				found |= INFO;
			}
			break;
		case TEE_ATTR_HKDF_HASH_ALGORITHM:
			if (!(found & HASH)) {
				res = hkdf_gp_hash(p->content.value.a, hash_id);
				if (res)
					return res;
				found |= HASH;
			}
			break;
		default:
			/* Unexpected attribute */
			return TEE_ERROR_BAD_PARAMETERS;
		}

	}

	if (!(found & LENGTH)) {
		if (algo != TEE_ALG_HKDF)
			return TEE_ERROR_BAD_PARAMETERS;
		*okm_len = default_okm_len;
	}

	return TEE_SUCCESS;
}
#endif

#if defined(CFG_CRYPTO_CONCAT_KDF)
static TEE_Result get_concat_kdf_params(const TEE_Attribute *params,
					uint32_t param_count,
					void **other_info,
					size_t *other_info_len,
					size_t *derived_key_len)
{
	size_t n;
	enum { LENGTH = 0x1, INFO = 0x2 };
	uint8_t found = 0;

	*other_info = NULL;
	*other_info_len = *derived_key_len = 0;

	for (n = 0; n < param_count; n++) {
		const TEE_Attribute *p = &params[n];

		switch (p->attributeID) {
		case TEE_ATTR_CONCAT_KDF_OTHER_INFO:
			if (!(found & INFO)) {
				TEE_Result res = TEE_SUCCESS;

				*other_info_len = p->content.ref.length;
				res = bb_memdup_user(p->content.ref.buffer,
						     *other_info_len,
						     other_info);
				if (res)
					return res;

				found |= INFO;
			}
			break;
		case TEE_ATTR_CONCAT_KDF_DKM_LENGTH:
			if (!(found & LENGTH)) {
				*derived_key_len = p->content.value.a;
				found |= LENGTH;
			}
			break;
		default:
			/* Unexpected attribute */
			return TEE_ERROR_BAD_PARAMETERS;
		}
	}

	if (!(found & LENGTH))
		return TEE_ERROR_BAD_PARAMETERS;

	return TEE_SUCCESS;
}
#endif

#if defined(CFG_CRYPTO_PBKDF2)
static TEE_Result get_pbkdf2_params(const TEE_Attribute *params,
				   uint32_t param_count, void **salt,
				   size_t *salt_len, size_t *derived_key_len,
				   size_t *iteration_count)
{
	size_t n;
	enum { SALT = 0x1, LENGTH = 0x2, COUNT = 0x4 };
	uint8_t found = 0;

	*salt = NULL;
	*salt_len = *derived_key_len = *iteration_count = 0;

	for (n = 0; n < param_count; n++) {
		const TEE_Attribute *p = &params[n];

		switch (p->attributeID) {
		case TEE_ATTR_PBKDF2_SALT:
			if (!(found & SALT)) {
				TEE_Result res = TEE_SUCCESS;

				/*
				 * In the heap, not in the bounce buffer of
				 * the call: a salt may be longer than it
				 */
				*salt_len = p->content.ref.length;
				*salt = malloc(MAX(*salt_len, 1U));
				if (!*salt)
					return TEE_ERROR_OUT_OF_MEMORY;
				res = copy_from_user(*salt,
						     p->content.ref.buffer,
						     *salt_len);
				if (res)
					return res;

				found |= SALT;
			}
			break;
		case TEE_ATTR_PBKDF2_DKM_LENGTH:
			if (!(found & LENGTH)) {
				*derived_key_len = p->content.value.a;
				found |= LENGTH;
			}
			break;
		case TEE_ATTR_PBKDF2_ITERATION_COUNT:
			if (!(found & COUNT)) {
				*iteration_count = p->content.value.a;
				found |= COUNT;
			}
			break;
		default:
			/* Unexpected attribute */
			return TEE_ERROR_BAD_PARAMETERS;
		}
	}

	if ((found & (LENGTH|COUNT)) != (LENGTH|COUNT))
		return TEE_ERROR_BAD_PARAMETERS;

	return TEE_SUCCESS;
}
#endif

#if defined(CFG_CRYPTO_SM2_KEP)
static TEE_Result get_sm2_kep_params(const TEE_Attribute *params,
				     uint32_t param_count,
				     struct ecc_public_key *peer_key,
				     struct ecc_public_key *peer_eph_key,
				     struct sm2_kep_parms *kep_parms)
{
	TEE_Result res = TEE_ERROR_GENERIC;
	size_t n;
	enum {
		IS_INITIATOR,
		PEER_KEY_X,
		PEER_KEY_Y,
		PEER_EPH_KEY_X,
		PEER_EPH_KEY_Y,
		INITIATOR_ID,
		RESPONDER_ID,
	};
	uint8_t mandatory = BIT(IS_INITIATOR) | BIT(PEER_KEY_X) |
		BIT(PEER_KEY_Y) | BIT(PEER_EPH_KEY_X) | BIT(PEER_EPH_KEY_Y) |
		BIT(INITIATOR_ID) | BIT(RESPONDER_ID);
	uint8_t found = 0;

	res = crypto_acipher_alloc_ecc_public_key(peer_key,
						  TEE_TYPE_SM2_KEP_PUBLIC_KEY,
						  256);
	if (res)
		return res;

	res = crypto_acipher_alloc_ecc_public_key(peer_eph_key,
						  TEE_TYPE_SM2_KEP_PUBLIC_KEY,
						  256);
	if (res)
		goto out_p;

	peer_key->curve = TEE_ECC_CURVE_SM2;
	peer_eph_key->curve = TEE_ECC_CURVE_SM2;

	for (n = 0; n < param_count; n++) {
		const TEE_Attribute *p = &params[n];
		void *bbuf = NULL;

		switch (p->attributeID) {
		case TEE_ATTR_SM2_KEP_USER:
			kep_parms->is_initiator = !p->content.value.a;
			found |= BIT(IS_INITIATOR);
			break;
		case TEE_ATTR_ECC_PUBLIC_VALUE_X:
			res = bb_memdup_user(p->content.ref.buffer,
					     p->content.ref.length,
					     &bbuf);
			if (res)
				return res;

			crypto_bignum_bin2bn(bbuf,
					     p->content.ref.length,
					     peer_key->x);
			found |= BIT(PEER_KEY_X);
			bb_free(bbuf, p->content.ref.length);
			break;
		case TEE_ATTR_ECC_PUBLIC_VALUE_Y:
			res = bb_memdup_user(p->content.ref.buffer,
					     p->content.ref.length,
					     &bbuf);
			if (res)
				return res;

			crypto_bignum_bin2bn(bbuf,
					     p->content.ref.length,
					     peer_key->y);
			found |= BIT(PEER_KEY_Y);
			bb_free(bbuf, p->content.ref.length);
			break;
		case __OPTEE_SM2_KEP_ATTR_ECC_EPHEMERAL_PUBLIC_VALUE_X:
		case TEE_ATTR_ECC_EPHEMERAL_PUBLIC_VALUE_X:
			res = bb_memdup_user(p->content.ref.buffer,
					     p->content.ref.length,
					     &bbuf);
			if (res)
				return res;

			crypto_bignum_bin2bn(bbuf,
					     p->content.ref.length,
					     peer_eph_key->x);
			found |= BIT(PEER_EPH_KEY_X);
			bb_free(bbuf, p->content.ref.length);
			break;
		case __OPTEE_SM2_KEP_ATTR_ECC_EPHEMERAL_PUBLIC_VALUE_Y:
		case TEE_ATTR_ECC_EPHEMERAL_PUBLIC_VALUE_Y:
			res = bb_memdup_user(p->content.ref.buffer,
					     p->content.ref.length,
					     &bbuf);
			if (res)
				return res;

			crypto_bignum_bin2bn(bbuf,
					     p->content.ref.length,
					     peer_eph_key->y);
			found |= BIT(PEER_EPH_KEY_Y);
			bb_free(bbuf, p->content.ref.length);
			break;
		case TEE_ATTR_SM2_ID_INITIATOR:
			res = bb_memdup_user(p->content.ref.buffer,
					     p->content.ref.length,
					     &bbuf);
			if (res)
				return res;

			kep_parms->initiator_id = bbuf;
			kep_parms->initiator_id_len = p->content.ref.length;
			found |= BIT(INITIATOR_ID);
			break;
		case TEE_ATTR_SM2_ID_RESPONDER:
			res = bb_memdup_user(p->content.ref.buffer,
					     p->content.ref.length,
					     &bbuf);
			if (res)
				return res;

			kep_parms->responder_id = bbuf;
			kep_parms->responder_id_len = p->content.ref.length;
			found |= BIT(RESPONDER_ID);
			break;
		case TEE_ATTR_SM2_KEP_CONFIRMATION_IN:
			res = bb_memdup_user(p->content.ref.buffer,
					     p->content.ref.length,
					     &bbuf);
			if (res)
				return res;

			kep_parms->conf_in = bbuf;
			kep_parms->conf_in_len = p->content.ref.length;
			break;
		case TEE_ATTR_SM2_KEP_CONFIRMATION_OUT:
			res = bb_memdup_user(p->content.ref.buffer,
					     p->content.ref.length,
					     &bbuf);
			if (res)
				return res;

			kep_parms->conf_out = bbuf;
			kep_parms->conf_out_len = p->content.ref.length;
			break;
		default:
			/* Unexpected attribute */
			res = TEE_ERROR_BAD_PARAMETERS;
			goto out;
		}
	}

	if ((found & mandatory) != mandatory) {
		res = TEE_ERROR_BAD_PARAMETERS;
		goto out;
	}

	return TEE_SUCCESS;
out:
	crypto_acipher_free_ecc_public_key(peer_eph_key);
out_p:
	crypto_acipher_free_ecc_public_key(peer_key);
	return res;
}
#endif

TEE_Result syscall_cryp_derive_key(unsigned long state,
			const struct utee_attribute *usr_params,
			unsigned long param_count, unsigned long derived_key)
{
	struct ts_session *sess = ts_get_current_session();
	struct user_ta_ctx *utc = to_user_ta_ctx(sess->ctx);
	TEE_Result res = TEE_ERROR_NOT_SUPPORTED;
	struct tee_obj *ko = NULL;
	struct tee_obj *so = NULL;
	struct tee_cryp_state *cs = NULL;
	struct tee_cryp_obj_secret *sk = NULL;
	const struct tee_cryp_obj_type_props *type_props = NULL;
	TEE_Attribute *params = NULL;
	size_t alloc_size = 0;

	res = tee_svc_cryp_get_state(sess, uref_to_vaddr(state), &cs);
	if (res != TEE_SUCCESS)
		return res;

	if (MUL_OVERFLOW(sizeof(TEE_Attribute), param_count, &alloc_size))
		return TEE_ERROR_OVERFLOW;

	params = malloc(alloc_size);
	if (!params)
		return TEE_ERROR_OUT_OF_MEMORY;
	res = copy_in_attrs(utc, usr_params, param_count, params);
	if (res != TEE_SUCCESS)
		goto out;

	/* Get key set in operation */
	res = tee_obj_get(utc, cs->key1, &ko);
	if (res != TEE_SUCCESS)
		goto out;

	res = tee_obj_get(utc, uref_to_vaddr(derived_key), &so);
	if (res != TEE_SUCCESS)
		goto out;

	/* Find description of object */
	type_props = tee_svc_find_type_props(so->info.objectType);
	if (!type_props) {
		res = TEE_ERROR_NOT_SUPPORTED;
		goto out;
	}

	/*
	 * The key type must be a simple symmetric key since sk represents
	 * such a key type.
	 */
	if (type_props->type_attrs != tee_cryp_obj_secret_value_attrs) {
		res = TEE_ERROR_NOT_SUPPORTED;
		goto out;
	}

	/* Find information needed about the object to initialize */
	sk = so->attr;

	if (cs->algo == TEE_ALG_DH_DERIVE_SHARED_SECRET) {
		struct bignum *pub = NULL;
		struct bignum *ss = NULL;
		size_t bin_size = 0;
		void *bbuf = NULL;

		if (param_count != 1 ||
		    params[0].attributeID != TEE_ATTR_DH_PUBLIC_VALUE) {
			res = TEE_ERROR_BAD_PARAMETERS;
			goto out;
		}

		bin_size = params[0].content.ref.length;

		if (MUL_OVERFLOW(bin_size, 8, &alloc_size)) {
			res = TEE_ERROR_OVERFLOW;
			goto out;
		}

		res = bb_memdup_user(params[0].content.ref.buffer, bin_size,
				     &bbuf);
		if (res)
			goto out;

		pub = crypto_bignum_allocate(alloc_size);
		ss = crypto_bignum_allocate(alloc_size);
		if (!pub || !ss) {
			res = TEE_ERROR_OUT_OF_MEMORY;
			goto dh_out;
		}
		crypto_bignum_bin2bn(bbuf, bin_size, pub);
		res = crypto_acipher_dh_shared_secret(ko->attr,
						      pub, ss);
		if (res)
			goto dh_out;
		if (crypto_bignum_num_bytes(ss) > sk->alloc_size) {
			res = TEE_ERROR_BAD_PARAMETERS;
			goto dh_out;
		}
		sk->key_size = crypto_bignum_num_bytes(ss);
		crypto_bignum_bn2bin(ss, (uint8_t *)(sk + 1));
		so->info.handleFlags |= TEE_HANDLE_FLAG_INITIALIZED;
		set_attribute(so, type_props, TEE_ATTR_SECRET_VALUE);
dh_out:
		crypto_bignum_free(&pub);
		crypto_bignum_free(&ss);
	} else if (cs->algo == TEE_ALG_ECDH_DERIVE_SHARED_SECRET) {
		uint32_t curve = ((struct ecc_keypair *)ko->attr)->curve;
		struct ecc_public_key key_public = { };
		uint8_t *pt_secret = NULL;
		unsigned long pt_secret_len = 0;
		uint32_t key_type = TEE_TYPE_ECDH_PUBLIC_KEY;
		void *x_bbuf = NULL;
		void *y_bbuf = NULL;

		if (param_count != 2 ||
		    params[0].attributeID != TEE_ATTR_ECC_PUBLIC_VALUE_X ||
		    params[1].attributeID != TEE_ATTR_ECC_PUBLIC_VALUE_Y) {
			res = TEE_ERROR_BAD_PARAMETERS;
			goto out;
		}

		switch (curve) {
		case TEE_ECC_CURVE_NIST_P192:
			alloc_size = 192;
			break;
		case TEE_ECC_CURVE_NIST_P224:
			alloc_size = 224;
			break;
		case TEE_ECC_CURVE_NIST_P256:
			alloc_size = 256;
			break;
		case TEE_ECC_CURVE_NIST_P384:
			alloc_size = 384;
			break;
		case TEE_ECC_CURVE_NIST_P521:
			alloc_size = 521;
			break;
		case TEE_ECC_CURVE_BSI_P256r1:
		case TEE_ECC_CURVE_SEC_P256k1:
			alloc_size = 256;
			break;
		case TEE_ECC_CURVE_BSI_P384r1:
			alloc_size = 384;
			break;
		case TEE_ECC_CURVE_BSI_P512r1:
			alloc_size = 512;
			break;
		default:
			res = TEE_ERROR_NOT_IMPLEMENTED;
			goto out;
		}

		res = bb_memdup_user(params[0].content.ref.buffer,
				     params[0].content.ref.length,
				     &x_bbuf);
		if (res)
			goto out;

		res = bb_memdup_user(params[1].content.ref.buffer,
				     params[1].content.ref.length,
				     &y_bbuf);
		if (res)
			goto out;

		/* Create the public key */
		res = crypto_acipher_alloc_ecc_public_key(&key_public, key_type,
							  alloc_size);
		if (res != TEE_SUCCESS)
			goto out;
		key_public.curve = curve;
		crypto_bignum_bin2bn(x_bbuf, params[0].content.ref.length,
				     key_public.x);
		crypto_bignum_bin2bn(y_bbuf, params[1].content.ref.length,
				     key_public.y);

		res = crypto_acipher_verify_ecc_public_key(&key_public);
		if (res == TEE_ERROR_BAD_PARAMETERS)
			res = TEE_ERROR_INVALID_PUBLIC_KEY;
		if (res != TEE_SUCCESS)
			goto ecdh_out;

		pt_secret = (uint8_t *)(sk + 1);
		pt_secret_len = sk->alloc_size;
		res = crypto_acipher_ecc_shared_secret(ko->attr, &key_public,
						       pt_secret,
						       &pt_secret_len);

		if (res == TEE_SUCCESS) {
			sk->key_size = pt_secret_len;
			so->info.handleFlags |= TEE_HANDLE_FLAG_INITIALIZED;
			set_attribute(so, type_props, TEE_ATTR_SECRET_VALUE);
		}

ecdh_out:
		/* free the public key */
		crypto_acipher_free_ecc_public_key(&key_public);
	}
#if defined(CFG_CRYPTO_HKDF)
	else if (TEE_ALG_GET_MAIN_ALG(cs->algo) == TEE_MAIN_ALGO_HKDF) {
		void *salt, *info;
		size_t salt_len, info_len, okm_len;
		uint32_t hash_id = 0;
		struct tee_cryp_obj_secret *ik = ko->attr;
		const uint8_t *ikm = (const uint8_t *)(ik + 1);

		res = get_hkdf_params(cs->algo, params, param_count, &salt,
				      &salt_len, &info, &info_len, &okm_len,
				      &hash_id, so->info.maxObjectSize / 8);
		if (res != TEE_SUCCESS)
			goto out;

		/* Requested size must fit into the output object's buffer */
		if (okm_len > sk->alloc_size) {
			res = TEE_ERROR_BAD_PARAMETERS;
			goto out;
		}

		/*
		 * TEE_ALG_HKDF derives any simple symmetric key type (GP
		 * v1.4 Table 6-10): a size that type takes
		 */
		if (so->info.objectType != TEE_TYPE_GENERIC_SECRET &&
		    check_key_size(type_props, okm_len * 8)) {
			res = TEE_ERROR_BAD_PARAMETERS;
			goto out;
		}

		res = tee_cryp_hkdf(hash_id, ikm, ik->key_size, salt, salt_len,
				    info, info_len, (uint8_t *)(sk + 1),
				    okm_len);
		if (res == TEE_SUCCESS) {
			sk->key_size = okm_len;
			so->info.handleFlags |= TEE_HANDLE_FLAG_INITIALIZED;
			set_attribute(so, type_props, TEE_ATTR_SECRET_VALUE);
		}
	}
#endif
#if defined(CFG_CRYPTO_CONCAT_KDF)
	else if (TEE_ALG_GET_MAIN_ALG(cs->algo) == TEE_MAIN_ALGO_CONCAT_KDF) {
		void *info;
		size_t info_len, derived_key_len;
		uint32_t hash_id = TEE_ALG_GET_DIGEST_HASH(cs->algo);
		struct tee_cryp_obj_secret *ss = ko->attr;
		const uint8_t *shared_secret = (const uint8_t *)(ss + 1);

		res = get_concat_kdf_params(params, param_count, &info,
					    &info_len, &derived_key_len);
		if (res != TEE_SUCCESS)
			goto out;

		/* Requested size must fit into the output object's buffer */
		if (derived_key_len > sk->alloc_size) {
			res = TEE_ERROR_BAD_PARAMETERS;
			goto out;
		}

		res = tee_cryp_concat_kdf(hash_id, shared_secret, ss->key_size,
					  info, info_len, (uint8_t *)(sk + 1),
					  derived_key_len);
		if (res == TEE_SUCCESS) {
			sk->key_size = derived_key_len;
			so->info.handleFlags |= TEE_HANDLE_FLAG_INITIALIZED;
			set_attribute(so, type_props, TEE_ATTR_SECRET_VALUE);
		}
	}
#endif
#if defined(CFG_CRYPTO_PBKDF2)
	else if (TEE_ALG_GET_MAIN_ALG(cs->algo) == TEE_MAIN_ALGO_PBKDF2) {
		void *salt = NULL;
		size_t salt_len, iteration_count, derived_key_len;
		uint32_t hash_id = TEE_ALG_GET_DIGEST_HASH(cs->algo);
		struct tee_cryp_obj_secret *ss = ko->attr;
		const uint8_t *password = (const uint8_t *)(ss + 1);

		res = get_pbkdf2_params(params, param_count, &salt, &salt_len,
					&derived_key_len, &iteration_count);
		/* Requested size must fit into the output object's buffer */
		if (res == TEE_SUCCESS && derived_key_len > sk->alloc_size)
			res = TEE_ERROR_BAD_PARAMETERS;
		if (res == TEE_SUCCESS)
			res = tee_cryp_pbkdf2(hash_id, password, ss->key_size,
					      salt, salt_len, iteration_count,
					      (uint8_t *)(sk + 1),
					      derived_key_len);
		free(salt);
		if (res != TEE_SUCCESS)
			goto out;

		sk->key_size = derived_key_len;
		so->info.handleFlags |= TEE_HANDLE_FLAG_INITIALIZED;
		set_attribute(so, type_props, TEE_ATTR_SECRET_VALUE);
	}
#endif
#if defined(CFG_CRYPTO_SM2_KEP)
	else if (cs->algo == TEE_ALG_SM2_KEP) {
		struct ecc_public_key peer_eph_key = { };
		struct ecc_public_key peer_key = { };
		struct sm2_kep_parms kep_parms = {
			.out = (uint8_t *)(sk + 1),
			.out_len = so->info.maxObjectSize,
		};
		struct tee_obj *ko2 = NULL;

		if (kep_parms.out_len > sk->alloc_size) {
			res = TEE_ERROR_BAD_PARAMETERS;
			goto out;
		}

		res = tee_obj_get(utc, cs->key2, &ko2);
		if (res != TEE_SUCCESS)
			goto out;

		res = get_sm2_kep_params(params, param_count, &peer_key,
					 &peer_eph_key, &kep_parms);
		if (res != TEE_SUCCESS)
			goto out;

		/*
		 * key1 is our private keypair, key2 is our ephemeral public key
		 */
		res = crypto_acipher_sm2_kep_derive(ko->attr, /* key1 */
						    ko2->attr, /* key2 */
						    &peer_key, &peer_eph_key,
						    &kep_parms);

		if (res == TEE_SUCCESS) {
			sk->key_size = kep_parms.out_len;
			so->info.handleFlags |= TEE_HANDLE_FLAG_INITIALIZED;
			set_attribute(so, type_props, TEE_ATTR_SECRET_VALUE);
		}
		crypto_acipher_free_ecc_public_key(&peer_key);
		crypto_acipher_free_ecc_public_key(&peer_eph_key);
	}
#endif
#if defined(CFG_CRYPTO_X25519)
	else if (cs->algo == TEE_ALG_X25519) {
		uint8_t *x25519_pub_key = NULL;
		uint8_t *pt_secret = NULL;
		unsigned long pt_secret_len = 0;
		void *bbuf = NULL;

		if (param_count != 1 ||
		    params[0].attributeID != TEE_ATTR_X25519_PUBLIC_VALUE) {
			res = TEE_ERROR_BAD_PARAMETERS;
			goto out;
		}

		/* X25519 public key size is 32 bytes */
		if (params[0].content.ref.length != KEY_SIZE_BYTES_25519) {
			res = TEE_ERROR_BAD_PARAMETERS;
			goto out;
		}

		res = bb_memdup_user(params[0].content.ref.buffer,
				     params[0].content.ref.length,
				     &bbuf);
		if (res)
			goto out;

		/* Set the public key */
		x25519_pub_key = bbuf;

		pt_secret = (uint8_t *)(sk + 1);
		pt_secret_len = sk->alloc_size;
		res = crypto_acipher_x25519_shared_secret(ko->attr,
							  x25519_pub_key,
							  pt_secret,
							  &pt_secret_len);

		/* RFC 7748: a low order point gives an all zero secret */
		if (res == TEE_ERROR_SECURITY)
			res = TEE_ERROR_INVALID_PUBLIC_KEY;

		if (res == TEE_SUCCESS) {
			sk->key_size = pt_secret_len;
			so->info.handleFlags |= TEE_HANDLE_FLAG_INITIALIZED;
			set_attribute(so, type_props, TEE_ATTR_SECRET_VALUE);
		}
	}
#endif
#if defined(CFG_CRYPTO_X448)
	else if (cs->algo == TEE_ALG_X448) {
		uint8_t *x448_pub_key = NULL;
		uint8_t *pt_secret = NULL;
		unsigned long pt_secret_len = 0;
		void *bbuf = NULL;

		if (param_count != 1 ||
		    params[0].attributeID != TEE_ATTR_X448_PUBLIC_VALUE) {
			res = TEE_ERROR_BAD_PARAMETERS;
			goto out;
		}

		/* X448 public key size is 56 bytes */
		if (params[0].content.ref.length != KEY_SIZE_BYTES_448) {
			res = TEE_ERROR_BAD_PARAMETERS;
			goto out;
		}

		res = bb_memdup_user(params[0].content.ref.buffer,
				     params[0].content.ref.length,
				     &bbuf);
		if (res)
			goto out;

		/* Set the public key */
		x448_pub_key = bbuf;

		pt_secret = (uint8_t *)(sk + 1);
		pt_secret_len = sk->alloc_size;
		res = crypto_acipher_x448_shared_secret(ko->attr,
							x448_pub_key,
							pt_secret,
							&pt_secret_len);

		/* RFC 7748: a low order point gives an all zero secret */
		if (res == TEE_ERROR_SECURITY)
			res = TEE_ERROR_INVALID_PUBLIC_KEY;

		if (res == TEE_SUCCESS) {
			sk->key_size = pt_secret_len;
			so->info.handleFlags |= TEE_HANDLE_FLAG_INITIALIZED;
			set_attribute(so, type_props, TEE_ATTR_SECRET_VALUE);
		}
	}
#endif
	else
		res = TEE_ERROR_NOT_SUPPORTED;

out:
	free_wipe(params);
	return res;
}

/*
 * The session key of TEE_EncapsulateKey() and TEE_DecapsulateKey(): an
 * uninitialized transient secret key object of key_size bits, which must be
 * the size of the shared secret.
 */
static TEE_Result get_session_key(struct user_ta_ctx *utc, unsigned long obj,
				  unsigned long key_size, size_t ss_size,
				  struct tee_obj **so)
{
	const struct tee_cryp_obj_type_props *type_props = NULL;
	struct tee_cryp_obj_secret *sk = NULL;
	TEE_Result res = TEE_ERROR_GENERIC;

	res = tee_obj_get(utc, uref_to_vaddr(obj), so);
	if (res != TEE_SUCCESS)
		return res;

	if ((*so)->info.handleFlags & (TEE_HANDLE_FLAG_INITIALIZED |
				       TEE_HANDLE_FLAG_PERSISTENT))
		return TEE_ERROR_BAD_PARAMETERS;

	type_props = tee_svc_find_type_props((*so)->info.objectType);
	if (!type_props ||
	    type_props->type_attrs != tee_cryp_obj_secret_value_attrs)
		return TEE_ERROR_BAD_PARAMETERS;

	if (key_size != ss_size * 8 ||
	    check_key_size(type_props, key_size) ||
	    key_size > (*so)->info.maxObjectSize)
		return TEE_ERROR_BAD_PARAMETERS;

	sk = (*so)->attr;
	if (sk->alloc_size < ss_size)
		return TEE_ERROR_BAD_PARAMETERS;

	return TEE_SUCCESS;
}

static void set_session_key(struct tee_obj *so, const uint8_t *ss,
			    size_t ss_size)
{
	const struct tee_cryp_obj_type_props *type_props = NULL;
	struct tee_cryp_obj_secret *sk = so->attr;

	type_props = tee_svc_find_type_props(so->info.objectType);
	memcpy(sk + 1, ss, ss_size);
	sk->key_size = ss_size;
	so->info.objectSize = ss_size * 8;
	so->info.handleFlags |= TEE_HANDLE_FLAG_INITIALIZED;
	set_attribute(so, type_props, TEE_ATTR_SECRET_VALUE);
}

static TEE_Result get_kem_state(struct ts_session *sess, unsigned long state,
				uint32_t mode, struct tee_cryp_state **cs,
				struct tee_obj **ko)
{
	struct user_ta_ctx *utc = to_user_ta_ctx(sess->ctx);
	TEE_Result res = TEE_ERROR_GENERIC;

	res = tee_svc_cryp_get_state(sess, uref_to_vaddr(state), cs);
	if (res != TEE_SUCCESS)
		return res;
	if ((*cs)->algo != TEE_ALG_MLKEM || (*cs)->mode != mode)
		return TEE_ERROR_BAD_PARAMETERS;

	res = tee_obj_get(utc, (*cs)->key1, ko);
	if (res != TEE_SUCCESS)
		return res;
	if (!((*ko)->info.handleFlags & TEE_HANDLE_FLAG_INITIALIZED))
		return TEE_ERROR_BAD_PARAMETERS;

	return tee_svc_cryp_check_key_type(*ko, (*cs)->algo, (*cs)->mode);
}

TEE_Result syscall_asymm_encapsulate(unsigned long state,
				     const struct utee_attribute *usr_params
								__unused,
				     unsigned long num_params,
				     unsigned long key_size, void *ct,
				     uint64_t *ct_len, unsigned long obj)
{
	struct ts_session *sess = ts_get_current_session();
	struct user_ta_ctx *utc = to_user_ta_ctx(sess->ctx);
	uint8_t ss[MLKEM_SHARED_SECRET_SIZE] = { };
	struct tee_cryp_state *cs = NULL;
	struct mlkem_public_key *key = NULL;
	TEE_Result res = TEE_ERROR_GENERIC;
	struct tee_obj *ko = NULL;
	struct tee_obj *so = NULL;
	uint8_t *buf = NULL;
	size_t dlen = 0;
	size_t sz = 0;

	res = get_kem_state(sess, state, TEE_MODE_ENCAPSULATE, &cs, &ko);
	if (res != TEE_SUCCESS)
		return res;
	key = ko->attr;

	/* ML-KEM takes no operation parameters */
	if (num_params)
		return TEE_ERROR_BAD_PARAMETERS;

	res = get_session_key(utc, obj, key_size, sizeof(ss), &so);
	if (res != TEE_SUCCESS)
		return res;

	ct = memtag_strip_tag(ct);
	res = get_user_u64_as_size_t(&dlen, ct_len);
	if (res != TEE_SUCCESS)
		return res;

	sz = crypto_mlkem_ct_size(key->param_set);
	if (!sz)
		return TEE_ERROR_BAD_STATE;
	if (dlen < sz) {
		res = TEE_ERROR_SHORT_BUFFER;
		goto out;
	}

	res = vm_check_access_rights(&utc->uctx,
				     TEE_MEMORY_ACCESS_WRITE |
				     TEE_MEMORY_ACCESS_ANY_OWNER,
				     (uaddr_t)ct, sz);
	if (res != TEE_SUCCESS)
		return res;

	buf = malloc(sz);
	if (!buf)
		return TEE_ERROR_OUT_OF_MEMORY;

	res = crypto_acipher_mlkem_encaps(key, buf, &sz, ss);
	if (res == TEE_ERROR_BAD_PARAMETERS)
		res = TEE_ERROR_INVALID_PUBLIC_KEY;
	if (res == TEE_SUCCESS)
		res = copy_to_user(ct, buf, sz);
	if (res == TEE_SUCCESS)
		set_session_key(so, ss, sizeof(ss));

	free(buf);
	memzero_explicit(ss, sizeof(ss));
out:
	if (res == TEE_SUCCESS || res == TEE_ERROR_SHORT_BUFFER) {
		TEE_Result res2 = put_user_u64(ct_len, sz);

		if (res2 != TEE_SUCCESS)
			return res2;
	}
	return res;
}

TEE_Result syscall_asymm_decapsulate(unsigned long state,
				     const struct utee_attribute *usr_params
								__unused,
				     unsigned long num_params,
				     unsigned long key_size, const void *ct,
				     size_t ct_len, unsigned long obj)
{
	struct ts_session *sess = ts_get_current_session();
	struct user_ta_ctx *utc = to_user_ta_ctx(sess->ctx);
	uint8_t ss[MLKEM_SHARED_SECRET_SIZE] = { };
	struct tee_cryp_state *cs = NULL;
	struct mlkem_keypair *key = NULL;
	TEE_Result res = TEE_ERROR_GENERIC;
	struct tee_obj *ko = NULL;
	struct tee_obj *so = NULL;
	uint8_t *buf = NULL;

	res = get_kem_state(sess, state, TEE_MODE_DECAPSULATE, &cs, &ko);
	if (res != TEE_SUCCESS)
		return res;
	key = ko->attr;

	/* ML-KEM takes no operation parameters */
	if (num_params)
		return TEE_ERROR_BAD_PARAMETERS;

	res = get_session_key(utc, obj, key_size, sizeof(ss), &so);
	if (res != TEE_SUCCESS)
		return res;

	/*
	 * Implicit rejection: any ciphertext of the right length yields a
	 * key. Only a wrong length is reported.
	 */
	if (ct_len != crypto_mlkem_ct_size(key->param_set))
		return TEE_ERROR_CIPHERTEXT_INVALID;

	/* The ciphertext is copied to the core heap */
	buf = malloc(ct_len);
	if (!buf)
		return TEE_ERROR_OUT_OF_MEMORY;
	res = copy_from_user(buf, memtag_strip_tag_const(ct), ct_len);
	if (res == TEE_SUCCESS)
		res = crypto_acipher_mlkem_decaps(key, buf, ct_len, ss);
	if (res == TEE_SUCCESS)
		set_session_key(so, ss, sizeof(ss));

	free(buf);
	memzero_explicit(ss, sizeof(ss));
	return res;
}

TEE_Result syscall_cryp_random_number_generate(void *buf, size_t blen)
{
	TEE_Result res = TEE_SUCCESS;
	size_t bb_len = blen;
	uint8_t *ubuf = buf;
	void *bbuf = NULL;
	size_t n = 0;

	bbuf = bb_alloc_capped(&bb_len);
	if (!bbuf)
		return TEE_ERROR_OUT_OF_MEMORY;

	while (blen) {
		n = MIN(blen, bb_len);
		res = crypto_rng_read(bbuf, n);
		if (res != TEE_SUCCESS)
			break;
		res = copy_to_user(ubuf, bbuf, n);
		if (res != TEE_SUCCESS)
			break;
		ubuf += n;
		blen -= n;
	}

	bb_free_wipe(bbuf, bb_len);
	return res;
}

/*
 * AES-CCM (RFC 3610): the nonce has 15 - L bytes, where the L bytes hold
 * the payload length, 2 <= L <= 8. A nonce outside 7..13 bytes, or one
 * that leaves too few bytes for the payload length, cannot be used as
 * given: an implementation that shortened it would encrypt under another
 * nonce.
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

TEE_Result syscall_authenc_init(unsigned long state, const void *nonce,
				size_t nonce_len, size_t tag_len,
				size_t aad_len, size_t payload_len)
{
	struct ts_session *sess = ts_get_current_session();
	struct tee_cryp_obj_secret *key = NULL;
	struct tee_cryp_state *cs = NULL;
	TEE_Result res = TEE_SUCCESS;
	struct tee_obj *o = NULL;
	void *nonce_bbuf = NULL;

	res = tee_svc_cryp_get_state(sess, uref_to_vaddr(state), &cs);
	if (res != TEE_SUCCESS)
		return res;

	if (cs->algo == TEE_ALG_AES_CCM &&
	    !ccm_nonce_fits(nonce_len, payload_len))
		return TEE_ERROR_BAD_PARAMETERS;

	res = tee_obj_get(to_user_ta_ctx(sess->ctx), cs->key1, &o);
	if (res != TEE_SUCCESS)
		return res;
	if ((o->info.handleFlags & TEE_HANDLE_FLAG_INITIALIZED) == 0)
		return TEE_ERROR_BAD_PARAMETERS;

	key = o->attr;

	res = bb_memdup_user(nonce, nonce_len, &nonce_bbuf);
	if (res)
		return res;

	res = crypto_authenc_init(cs->ctx, cs->mode, (uint8_t *)(key + 1),
				  key->key_size, nonce_bbuf, nonce_len, tag_len,
				  aad_len, payload_len);
	if (res != TEE_SUCCESS)
		return res;

	cs->ctx_finalize = crypto_authenc_final;
	cs->state = CRYP_STATE_INITIALIZED;

	return TEE_SUCCESS;
}

TEE_Result syscall_authenc_update_aad(unsigned long state,
				      const void *aad_data, size_t aad_data_len)
{
	struct ts_session *sess = ts_get_current_session();
	TEE_Result res = TEE_SUCCESS;
	struct tee_cryp_state *cs = NULL;

	aad_data = memtag_strip_tag_const(aad_data);

	res = vm_check_access_rights(&to_user_ta_ctx(sess->ctx)->uctx,
				     TEE_MEMORY_ACCESS_READ |
				     TEE_MEMORY_ACCESS_ANY_OWNER,
				     (uaddr_t)aad_data, aad_data_len);
	if (res != TEE_SUCCESS)
		return res;

	res = tee_svc_cryp_get_state(sess, uref_to_vaddr(state), &cs);
	if (res != TEE_SUCCESS)
		return res;

	if (cs->state != CRYP_STATE_INITIALIZED)
		return TEE_ERROR_BAD_STATE;

	if (TEE_ALG_GET_CLASS(cs->algo) != TEE_OPERATION_AE)
		return TEE_ERROR_BAD_STATE;

	enter_user_access();
	res = crypto_authenc_update_aad(cs->ctx, cs->mode, aad_data,
					aad_data_len);
	exit_user_access();
	if (res != TEE_SUCCESS)
		return res;

	return TEE_SUCCESS;
}

TEE_Result syscall_authenc_update_payload(unsigned long state,
					  const void *src_data,
					  size_t src_len, void *dst_data,
					  uint64_t *dst_len)
{
	struct ts_session *sess = ts_get_current_session();
	struct tee_cryp_state *cs = NULL;
	TEE_Result res = TEE_SUCCESS;
	size_t dlen = 0;

	res = tee_svc_cryp_get_state(sess, uref_to_vaddr(state), &cs);
	if (res != TEE_SUCCESS)
		return res;

	if (cs->state != CRYP_STATE_INITIALIZED)
		return TEE_ERROR_BAD_STATE;

	if (TEE_ALG_GET_CLASS(cs->algo) != TEE_OPERATION_AE)
		return TEE_ERROR_BAD_STATE;

	src_data = memtag_strip_tag_const(src_data);
	dst_data = memtag_strip_tag(dst_data);

	res = vm_check_access_rights(&to_user_ta_ctx(sess->ctx)->uctx,
				     TEE_MEMORY_ACCESS_READ |
				     TEE_MEMORY_ACCESS_ANY_OWNER,
				     (uaddr_t)src_data, src_len);
	if (res != TEE_SUCCESS)
		return res;

	res = get_user_u64_as_size_t(&dlen, dst_len);
	if (res != TEE_SUCCESS)
		return res;

	res = vm_check_access_rights(&to_user_ta_ctx(sess->ctx)->uctx,
				     TEE_MEMORY_ACCESS_READ |
				     TEE_MEMORY_ACCESS_WRITE |
				     TEE_MEMORY_ACCESS_ANY_OWNER,
				     (uaddr_t)dst_data, dlen);
	if (res != TEE_SUCCESS)
		return res;

	if (dlen < src_len) {
		res = TEE_ERROR_SHORT_BUFFER;
		goto out;
	}

	enter_user_access();
	res = crypto_authenc_update_payload(cs->ctx, cs->mode, src_data,
					    src_len, dst_data, &dlen);
	exit_user_access();
out:
	if (res == TEE_SUCCESS || res == TEE_ERROR_SHORT_BUFFER) {
		TEE_Result res2 = put_user_u64(dst_len, dlen);

		if (res2 != TEE_SUCCESS)
			res = res2;
	}

	return res;
}

TEE_Result syscall_authenc_enc_final(unsigned long state, const void *src_data,
				     size_t src_len, void *dst_data,
				     uint64_t *dst_len, void *tag,
				     uint64_t *tag_len)
{
	struct ts_session *sess = ts_get_current_session();
	struct user_mode_ctx *uctx = &to_user_ta_ctx(sess->ctx)->uctx;
	struct tee_cryp_state *cs = NULL;
	TEE_Result res = TEE_SUCCESS;
	size_t dlen = 0;
	size_t tlen = 0;

	res = tee_svc_cryp_get_state(sess, uref_to_vaddr(state), &cs);
	if (res != TEE_SUCCESS)
		return res;

	if (cs->state != CRYP_STATE_INITIALIZED)
		return TEE_ERROR_BAD_STATE;

	if (cs->mode != TEE_MODE_ENCRYPT)
		return TEE_ERROR_BAD_PARAMETERS;

	if (TEE_ALG_GET_CLASS(cs->algo) != TEE_OPERATION_AE)
		return TEE_ERROR_BAD_STATE;

	src_data = memtag_strip_tag_const(src_data);
	dst_data = memtag_strip_tag(dst_data);
	tag = memtag_strip_tag(tag);

	res = vm_check_access_rights(uctx,
				     TEE_MEMORY_ACCESS_READ |
				     TEE_MEMORY_ACCESS_ANY_OWNER,
				     (uaddr_t)src_data, src_len);
	if (res != TEE_SUCCESS)
		return res;

	if (!dst_len) {
		dlen = 0;
	} else {
		res = get_user_u64_as_size_t(&dlen, dst_len);
		if (res != TEE_SUCCESS)
			return res;

		res = vm_check_access_rights(uctx,
					     TEE_MEMORY_ACCESS_READ |
					     TEE_MEMORY_ACCESS_WRITE |
					     TEE_MEMORY_ACCESS_ANY_OWNER,
					     (uaddr_t)dst_data, dlen);
		if (res != TEE_SUCCESS)
			return res;
	}

	if (dlen < src_len) {
		res = TEE_ERROR_SHORT_BUFFER;
		goto out;
	}

	res = get_user_u64_as_size_t(&tlen, tag_len);
	if (res != TEE_SUCCESS)
		return res;

	res = vm_check_access_rights(uctx,
				     TEE_MEMORY_ACCESS_READ |
				     TEE_MEMORY_ACCESS_WRITE |
				     TEE_MEMORY_ACCESS_ANY_OWNER,
				     (uaddr_t)tag, tlen);
	if (res != TEE_SUCCESS)
		return res;

	enter_user_access();
	res = crypto_authenc_enc_final(cs->ctx, src_data, src_len, dst_data,
				       &dlen, tag, &tlen);
	exit_user_access();

out:
	if (res == TEE_SUCCESS || res == TEE_ERROR_SHORT_BUFFER) {
		TEE_Result res2 = TEE_SUCCESS;

		if (dst_len != NULL) {
			res2 = put_user_u64(dst_len, dlen);
			if (res2 != TEE_SUCCESS)
				return res2;
		}

		res2 = put_user_u64(tag_len, tlen);
		if (res2 != TEE_SUCCESS)
			return res2;
	}

	return res;
}

TEE_Result syscall_authenc_dec_final(unsigned long state,
			const void *src_data, size_t src_len, void *dst_data,
			uint64_t *dst_len, const void *tag, size_t tag_len)
{
	struct ts_session *sess = ts_get_current_session();
	struct user_mode_ctx *uctx = &to_user_ta_ctx(sess->ctx)->uctx;
	struct tee_cryp_state *cs = NULL;
	TEE_Result res = TEE_SUCCESS;
	size_t dlen = 0;

	res = tee_svc_cryp_get_state(sess, uref_to_vaddr(state), &cs);
	if (res != TEE_SUCCESS)
		return res;

	if (cs->state != CRYP_STATE_INITIALIZED)
		return TEE_ERROR_BAD_STATE;

	if (cs->mode != TEE_MODE_DECRYPT)
		return TEE_ERROR_BAD_PARAMETERS;

	if (TEE_ALG_GET_CLASS(cs->algo) != TEE_OPERATION_AE)
		return TEE_ERROR_BAD_STATE;

	src_data = memtag_strip_tag_const(src_data);
	dst_data = memtag_strip_tag(dst_data);
	tag = memtag_strip_tag_const(tag);

	res = vm_check_access_rights(uctx,
				     TEE_MEMORY_ACCESS_READ |
				     TEE_MEMORY_ACCESS_ANY_OWNER,
				     (uaddr_t)src_data, src_len);
	if (res != TEE_SUCCESS)
		return res;

	if (!dst_len) {
		dlen = 0;
	} else {
		res = get_user_u64_as_size_t(&dlen, dst_len);
		if (res != TEE_SUCCESS)
			return res;

		res = vm_check_access_rights(uctx,
					     TEE_MEMORY_ACCESS_READ |
					     TEE_MEMORY_ACCESS_WRITE |
					     TEE_MEMORY_ACCESS_ANY_OWNER,
					     (uaddr_t)dst_data, dlen);
		if (res != TEE_SUCCESS)
			return res;
	}

	if (dlen < src_len) {
		res = TEE_ERROR_SHORT_BUFFER;
		goto out;
	}

	/* Despite TEE Internal Core API up to v1.3, tag is [inbuf], not [in] */
	res = vm_check_access_rights(uctx,
				     TEE_MEMORY_ACCESS_READ |
				     TEE_MEMORY_ACCESS_ANY_OWNER,
				     (uaddr_t)tag, tag_len);
	if (res != TEE_SUCCESS)
		return res;

	enter_user_access();
	res = crypto_authenc_dec_final(cs->ctx, src_data, src_len, dst_data,
				       &dlen, tag, tag_len);
	exit_user_access();

out:
	if ((res == TEE_SUCCESS || res == TEE_ERROR_SHORT_BUFFER) &&
	    dst_len != NULL) {
		TEE_Result res2 = put_user_u64(dst_len, dlen);

		if (res2 != TEE_SUCCESS)
			return res2;
	}

	return res;
}

static int pkcs1_get_salt_len(const TEE_Attribute *params, uint32_t num_params,
			      size_t default_len)
{
	size_t n;

	assert(default_len < INT_MAX);

	for (n = 0; n < num_params; n++) {
		if (params[n].attributeID == TEE_ATTR_RSA_PSS_SALT_LENGTH) {
			if (params[n].content.value.a < INT_MAX)
				return params[n].content.value.a;
			break;
		}
	}
	/*
	 * If salt length isn't provided use the default value which is
	 * the length of the digest.
	 */
	return default_len;
}

TEE_Result syscall_asymm_operate(unsigned long state,
			const struct utee_attribute *usr_params,
			size_t num_params, const void *src_data, size_t src_len,
			void *dst_data, uint64_t *dst_len)
{
	struct ts_session *sess = ts_get_current_session();
	struct user_ta_ctx *utc = to_user_ta_ctx(sess->ctx);
	TEE_Result res = TEE_SUCCESS;
	struct tee_cryp_state *cs = NULL;
	size_t dlen = 0;
	struct tee_obj *o = NULL;
	void *label = NULL;
	size_t label_len = 0;
	size_t n = 0;
	int salt_len = 0;
	TEE_Attribute *params = NULL;
	size_t alloc_size = 0;
	uint32_t mgf_algo = 0;

	res = tee_svc_cryp_get_state(sess, uref_to_vaddr(state), &cs);
	if (res != TEE_SUCCESS)
		return res;
	if (TEE_ALG_GET_CLASS(cs->algo) == TEE_OPERATION_ASYMMETRIC_SIGNATURE &&
	    cs->mode != TEE_MODE_SIGN)
		return TEE_ERROR_BAD_PARAMETERS;

	src_data = memtag_strip_tag_const(src_data);
	dst_data = memtag_strip_tag(dst_data);

	res = vm_check_access_rights(&utc->uctx,
				     TEE_MEMORY_ACCESS_READ |
				     TEE_MEMORY_ACCESS_ANY_OWNER,
				     (uaddr_t)src_data, src_len);
	if (res != TEE_SUCCESS)
		return res;

	res = get_user_u64_as_size_t(&dlen, dst_len);
	if (res != TEE_SUCCESS)
		return res;

	res = vm_check_access_rights(&utc->uctx,
				     TEE_MEMORY_ACCESS_READ |
				     TEE_MEMORY_ACCESS_WRITE |
				     TEE_MEMORY_ACCESS_ANY_OWNER,
				     (uaddr_t)dst_data, dlen);
	if (res != TEE_SUCCESS)
		return res;

	if (MUL_OVERFLOW(sizeof(TEE_Attribute), num_params, &alloc_size))
		return TEE_ERROR_OVERFLOW;

	params = malloc(alloc_size);
	if (!params)
		return TEE_ERROR_OUT_OF_MEMORY;
	res = copy_in_attrs(utc, usr_params, num_params, params);
	if (res != TEE_SUCCESS)
		goto out;

	res = tee_obj_get(utc, cs->key1, &o);
	if (res != TEE_SUCCESS)
		goto out;
	if ((o->info.handleFlags & TEE_HANDLE_FLAG_INITIALIZED) == 0) {
		res = TEE_ERROR_GENERIC;
		goto out;
	}
	res = tee_svc_cryp_check_key_type(o, cs->algo, cs->mode);
	if (res != TEE_SUCCESS)
		goto out;

	switch (cs->algo) {
	case TEE_ALG_RSA_NOPAD:
		if (cs->mode == TEE_MODE_ENCRYPT) {
			enter_user_access();
			res = crypto_acipher_rsanopad_encrypt(o->attr, src_data,
							      src_len, dst_data,
							      &dlen);
			exit_user_access();
		} else if (cs->mode == TEE_MODE_DECRYPT) {
			enter_user_access();
			res = crypto_acipher_rsanopad_decrypt(o->attr, src_data,
							      src_len, dst_data,
							      &dlen);
			exit_user_access();
		} else {
			/*
			 * We will panic because "the mode is not compatible
			 * with the function"
			 */
			res = TEE_ERROR_GENERIC;
		}
		break;

	case TEE_ALG_SM2_PKE:
		if (cs->mode == TEE_MODE_ENCRYPT) {
			enter_user_access();
			res = crypto_acipher_sm2_pke_encrypt(o->attr, src_data,
							     src_len, dst_data,
							     &dlen);
			exit_user_access();
		} else if (cs->mode == TEE_MODE_DECRYPT) {
			enter_user_access();
			res = crypto_acipher_sm2_pke_decrypt(o->attr, src_data,
							     src_len, dst_data,
							     &dlen);
			exit_user_access();
		} else {
			res = TEE_ERROR_GENERIC;
		}
		break;

	case TEE_ALG_RSAES_PKCS1_V1_5:
	case TEE_ALG_RSAES_PKCS1_OAEP_MGF1_MD5:
	case TEE_ALG_RSAES_PKCS1_OAEP_MGF1_SHA1:
	case TEE_ALG_RSAES_PKCS1_OAEP_MGF1_SHA224:
	case TEE_ALG_RSAES_PKCS1_OAEP_MGF1_SHA256:
	case TEE_ALG_RSAES_PKCS1_OAEP_MGF1_SHA384:
	case TEE_ALG_RSAES_PKCS1_OAEP_MGF1_SHA512:
		for (n = 0; n < num_params; n++) {
			if (params[n].attributeID == TEE_ATTR_RSA_OAEP_LABEL) {
				label = params[n].content.ref.buffer;
				label_len = params[n].content.ref.length;
				continue;
			}

			if (cs->algo == TEE_ALG_RSAES_PKCS1_V1_5)
				continue;

			if (params[n].attributeID ==
			    TEE_ATTR_RSA_OAEP_MGF_HASH) {
				mgf_algo = params[n].content.value.a;
				continue;
			}

			/* GP v1.3.1 form: the algorithm in a buffer */
			if (params[n].attributeID ==
			    __OPTEE_ATTR_RSA_OAEP_MGF_HASH) {
				void *buf = params[n].content.ref.buffer;

				if (params[n].content.ref.length !=
				    sizeof(mgf_algo)) {
					res = TEE_ERROR_BAD_PARAMETERS;
					goto out;
				}

				res = copy_from_user(&mgf_algo, buf,
						     sizeof(mgf_algo));
				if (res)
					goto out;
			}
		}

		if (!mgf_algo)
			mgf_algo = TEE_INTERNAL_HASH_TO_ALGO(cs->algo);

		if (cs->mode == TEE_MODE_ENCRYPT) {
			struct rsa_public_key *key = o->attr;
			size_t modulus_size = crypto_bignum_num_bytes(key->n);
			uint8_t *output = bb_alloc(modulus_size);

			if (!output) {
				res = TEE_ERROR_OUT_OF_MEMORY;
				break;
			}

			dlen = MIN(dlen, modulus_size);
			enter_user_access();
			res = crypto_acipher_rsaes_encrypt(cs->algo, o->attr,
							   label, label_len,
							   mgf_algo,
							   src_data, src_len,
							   output, &dlen);
			exit_user_access();
			if (res == TEE_SUCCESS)
				res = copy_to_user(dst_data, output, dlen);

			bb_free(output, modulus_size);
		} else if (cs->mode == TEE_MODE_DECRYPT) {
			enter_user_access();
			res = crypto_acipher_rsaes_decrypt(
					cs->algo, o->attr, label, label_len,
					mgf_algo,
					src_data, src_len, dst_data, &dlen);
			exit_user_access();
		} else {
			res = TEE_ERROR_BAD_PARAMETERS;
		}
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
	{
		struct rsa_keypair *key = NULL;
		size_t bbuf_size = 0;
		uint8_t *bbuf = NULL;

		if (cs->mode != TEE_MODE_SIGN) {
			res = TEE_ERROR_BAD_PARAMETERS;
			break;
		}

		key = o->attr;
		bbuf_size = crypto_bignum_num_bytes(key->n);

		/* Keep the signing workspace out of shared memory. */
		bbuf = bb_alloc(bbuf_size);
		if (!bbuf) {
			res = TEE_ERROR_OUT_OF_MEMORY;
			break;
		}

		dlen = MIN(dlen, bbuf_size);
		salt_len = pkcs1_get_salt_len(params, num_params, src_len);
		enter_user_access();
		res = crypto_acipher_rsassa_sign(cs->algo, o->attr, salt_len,
						 src_data, src_len, bbuf,
						 &dlen);
		exit_user_access();
		if (res == TEE_SUCCESS)
			res = copy_to_user(dst_data, bbuf, dlen);

		bb_free(bbuf, bbuf_size);
		break;
	}

	case TEE_ALG_DSA_SHA1:
	case TEE_ALG_DSA_SHA224:
	case TEE_ALG_DSA_SHA256:
		enter_user_access();
		res = crypto_acipher_dsa_sign(cs->algo, o->attr, src_data,
					      src_len, dst_data, &dlen);
		exit_user_access();
		break;

	case TEE_ALG_ED25519:
		enter_user_access();
		res = tee_svc_obj_ed25519_sign(o->attr, src_data, src_len,
					       dst_data, &dlen, params,
					       num_params);
		exit_user_access();
		break;

	case TEE_ALG_ED448:
		enter_user_access();
		res = tee_svc_obj_ed448_sign(o->attr, src_data, src_len,
					     dst_data, &dlen, params,
					     num_params);
		exit_user_access();
		break;

	case TEE_ALG_MLDSA:
		res = tee_svc_mldsa_sign(o->attr, params, num_params,
					 src_data, src_len, dst_data, &dlen);
		break;

	case TEE_ALG_SLHDSA:
		res = tee_svc_slhdsa_sign(o->attr, params, num_params,
					  src_data, src_len, dst_data, &dlen);
		break;

	case TEE_ALG_ECDSA_SHA1:
	case TEE_ALG_ECDSA_SHA224:
	case TEE_ALG_ECDSA_SHA256:
	case TEE_ALG_ECDSA_SHA384:
	case TEE_ALG_ECDSA_SHA512:
	case TEE_ALG_SM2_DSA_SM3:
		enter_user_access();
		res = crypto_acipher_ecc_sign(cs->algo, o->attr, src_data,
					      src_len, dst_data, &dlen);
		exit_user_access();
		break;
	default:
		res = TEE_ERROR_BAD_PARAMETERS;
		break;
	}

out:
	free_wipe(params);

	if (res == TEE_SUCCESS || res == TEE_ERROR_SHORT_BUFFER) {
		TEE_Result res2 = put_user_u64(dst_len, dlen);

		if (res2 != TEE_SUCCESS)
			return res2;
	}

	return res;
}

TEE_Result syscall_asymm_verify(unsigned long state,
			const struct utee_attribute *usr_params,
			size_t num_params, const void *data, size_t data_len,
			const void *sig, size_t sig_len)
{
	struct ts_session *sess = ts_get_current_session();
	struct user_ta_ctx *utc = to_user_ta_ctx(sess->ctx);
	struct tee_cryp_state *cs = NULL;
	TEE_Result res = TEE_SUCCESS;
	TEE_Attribute *params = NULL;
	struct tee_obj *o = NULL;
	size_t hash_size = 0;
	uint32_t hash_algo = 0;
	int salt_len = 0;
	size_t alloc_size = 0;

	res = tee_svc_cryp_get_state(sess, uref_to_vaddr(state), &cs);
	if (res != TEE_SUCCESS)
		return res;

	if (cs->mode != TEE_MODE_VERIFY)
		return TEE_ERROR_BAD_PARAMETERS;

	data = memtag_strip_tag_const(data);
	sig = memtag_strip_tag_const(sig);

	res = vm_check_access_rights(&utc->uctx,
				     TEE_MEMORY_ACCESS_READ |
				     TEE_MEMORY_ACCESS_ANY_OWNER,
				     (uaddr_t)data, data_len);
	if (res != TEE_SUCCESS)
		return res;

	res = vm_check_access_rights(&utc->uctx,
				     TEE_MEMORY_ACCESS_READ |
				     TEE_MEMORY_ACCESS_ANY_OWNER,
				     (uaddr_t)sig, sig_len);
	if (res != TEE_SUCCESS)
		return res;

	if (MUL_OVERFLOW(sizeof(TEE_Attribute), num_params, &alloc_size))
		return TEE_ERROR_OVERFLOW;

	params = malloc(alloc_size);
	if (!params)
		return TEE_ERROR_OUT_OF_MEMORY;
	res = copy_in_attrs(utc, usr_params, num_params, params);
	if (res != TEE_SUCCESS)
		goto out;

	res = tee_obj_get(utc, cs->key1, &o);
	if (res != TEE_SUCCESS)
		goto out;
	if ((o->info.handleFlags & TEE_HANDLE_FLAG_INITIALIZED) == 0) {
		res = TEE_ERROR_BAD_PARAMETERS;
		goto out;
	}
	res = tee_svc_cryp_check_key_type(o, cs->algo, cs->mode);
	if (res != TEE_SUCCESS)
		goto out;

	switch (TEE_ALG_GET_MAIN_ALG(cs->algo)) {
	case TEE_MAIN_ALGO_RSA:
		if (cs->algo != TEE_ALG_RSASSA_PKCS1_V1_5) {
			hash_algo = TEE_DIGEST_HASH_TO_ALGO(cs->algo);
			res = tee_alg_get_digest_size(hash_algo, &hash_size);
			if (res != TEE_SUCCESS)
				break;
			if (data_len != hash_size) {
				res = TEE_ERROR_BAD_PARAMETERS;
				break;
			}
			salt_len = pkcs1_get_salt_len(params, num_params,
						      hash_size);
		}
		enter_user_access();
		res = crypto_acipher_rsassa_verify(cs->algo, o->attr, salt_len,
						   data, data_len, sig,
						   sig_len);
		exit_user_access();
		break;

	case TEE_MAIN_ALGO_DSA:
		hash_algo = TEE_DIGEST_HASH_TO_ALGO(cs->algo);
		res = tee_alg_get_digest_size(hash_algo, &hash_size);
		if (res != TEE_SUCCESS)
			break;

		if (data_len != hash_size) {
			struct dsa_public_key *key = o->attr;

			/*
			 * Depending on the DSA algorithm (NIST), the
			 * digital signature output size may be truncated
			 * to the size of a key pair (Q prime size). Q
			 * prime size must be less or equal than the hash
			 * output length of the hash algorithm involved.
			 *
			 * We're checking here in order to be able to
			 * return this particular error code, which will
			 * cause TEE_AsymmetricVerifyDigest() to panic as
			 * required by GP. crypto_acipher_dsa_verify() is
			 * implemented in the glue layer of the crypto
			 * library and it might be a bit harder to catch
			 * this particular case there or lead to duplicated
			 * code in different crypto glue layers.
			 *
			 * The GP spec says that we SHOULD panic if
			 * data_len != hash_size, but that would break a
			 * few of the DSA tests in xtest where the
			 * hash_size is larger than possible data_len. So
			 * the compromise is in case data_len != hash_size
			 * check that it's not smaller than what makes
			 * sense.
			 */
			if (data_len != crypto_bignum_num_bytes(key->q)) {
				res = TEE_ERROR_BAD_PARAMETERS;
				break;
			}
		}
		enter_user_access();
		res = crypto_acipher_dsa_verify(cs->algo, o->attr, data,
						data_len, sig, sig_len);
		exit_user_access();
		break;

	case TEE_MAIN_ALGO_ED25519:
		enter_user_access();
		res = tee_svc_obj_ed25519_verify(o->attr, data,
						 data_len, sig, sig_len,
						 params, num_params);
		exit_user_access();
		break;

	case TEE_MAIN_ALGO_ED448:
		enter_user_access();
		res = tee_svc_obj_ed448_verify(o->attr, data, data_len, sig,
					       sig_len, params, num_params);
		exit_user_access();
		break;

	case TEE_MAIN_ALGO_MLDSA:
		res = tee_svc_mldsa_verify(o->attr, params, num_params, data,
					   data_len, sig, sig_len);
		break;

	case TEE_MAIN_ALGO_SLHDSA:
		res = tee_svc_slhdsa_verify(o->attr, params, num_params, data,
					    data_len, sig, sig_len);
		break;

	case TEE_MAIN_ALGO_ECDSA:
	case TEE_MAIN_ALGO_SM2_DSA_SM3:
		enter_user_access();
		res = crypto_acipher_ecc_verify(cs->algo, o->attr, data,
						data_len, sig, sig_len);
		exit_user_access();
		break;

	default:
		res = TEE_ERROR_NOT_SUPPORTED;
	}

out:
	free_wipe(params);
	return res;
}
