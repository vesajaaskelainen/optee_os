// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2014, STMicroelectronics International N.V.
 * Copyright (c) 2020-2022 Linaro Limited
 */

#include <assert.h>
#include <compiler.h>
#include <kernel/chip_services.h>
#include <kernel/pseudo_ta.h>
#include <kernel/tee_common.h>
#include <kernel/tee_common_otp.h>
#include <kernel/tee_ta_manager.h>
#include <kernel/tee_time.h>
#include <kernel/trace_ta.h>
#include <kernel/user_access.h>
#include <kernel/virtualization.h>
#include <memtag.h>
#include <mm/core_memprot.h>
#include <mm/mobj.h>
#include <mm/tee_mm.h>
#include <mm/vm.h>
#include <printk.h>
#include <stdlib_ext.h>
#include <string.h>
#include <tee_api_types.h>
#include <tee/tee_cryp_utl.h>
#include <tee/tee_svc.h>
#include <trace.h>
#include <user_ta_header.h>
#include <utee_types.h>
#include <util.h>

vaddr_t tee_svc_uref_base;

void syscall_log(const void *buf, size_t len)
{
	if (IS_ENABLED(CFG_TEE_CORE_TA_TRACE)) {
		char *kbuf = NULL;
		size_t sz = 0;

		if (!len || ADD_OVERFLOW(len, 1, &sz))
			return;

		kbuf = malloc(sz);
		if (!kbuf)
			return;

		if (copy_from_user(kbuf, buf, len) == TEE_SUCCESS) {
			kbuf[len] = '\0';
			trace_ext_puts(kbuf);
		}

		free_wipe(kbuf);
	}
}

TEE_Result syscall_not_supported(void)
{
	return TEE_ERROR_NOT_SUPPORTED;
}

/* Configuration properties */

/*
 * gpd.tee.apiversion (deprecated since v1.1.2): "Major.Minor" of the
 * implemented specification, as gpd.tee.internalCore.version
 */
static_assert(TEE_CORE_API_MAJOR_VERSION < 10 &&
	      TEE_CORE_API_MINOR_VERSION < 10);
static const char api_vers[] = {
	'0' + TEE_CORE_API_MAJOR_VERSION, '.',
	'0' + TEE_CORE_API_MINOR_VERSION, '\0'
};

/* Implementation description (implementation-dependent) */
static const char descr[] = TO_STR(CFG_TEE_IMPL_DESCR);

/*
 * The name of this TEE for TEEC_InitializeContext(): the one name libteec
 * accepts besides NULL
 */
static const char tee_name[] = "optee-tz";

/*
 * TA persistent time protection level
 * 100: Persistent time based on an REE-controlled real-time clock
 * and on the TEE Trusted Storage for the storage of origins (default).
 * 1000: Persistent time based on a TEE-controlled real-time clock
 * and the TEE Trusted Storage.
 * The real-time clock MUST be out of reach of software attacks
 * from the REE.
 */
static const uint32_t ta_time_prot_lvl = 100;

/* Elliptic Curve Cryptographic support */
#ifdef CFG_CRYPTO_ECC
static const bool crypto_ecc_en = 1;
#else
static const bool crypto_ecc_en;
#endif

/*
 * Curve families of GP TEE Internal Core API v1.2 (Table 6-14 in v1.4):
 * true when every element of the family is supported.
 * NIST: P-192 to P-521, as the deprecated gpd.tee.cryptography.ecc.
 * OCTA: SM2, and all of SM3 and SM4.
 * IETF (25519 and 448, with Ed448), BSI-R / BSI-T (Brainpool) and SEC
 * (secp256k1) are not complete.
 */
static const bool crypto_nist_en = IS_ENABLED(CFG_CRYPTO_ECC);
static const bool crypto_octa_en =
	IS_ENABLED(CFG_CRYPTO_SM2_PKE) && IS_ENABLED(CFG_CRYPTO_SM2_DSA) &&
	IS_ENABLED(CFG_CRYPTO_SM2_KEP) && IS_ENABLED(CFG_CRYPTO_SM3) &&
	IS_ENABLED(CFG_CRYPTO_HMAC) && IS_ENABLED(CFG_CRYPTO_SM4) &&
	IS_ENABLED(CFG_CRYPTO_ECB) && IS_ENABLED(CFG_CRYPTO_CBC) &&
	IS_ENABLED(CFG_CRYPTO_CTR);

/* GP TEE Internal Core API v1.4: ML-KEM and ML-DSA */
static const bool crypto_nistpqc_crystals_en =
	IS_ENABLED(CFG_CRYPTO_MLKEM) && IS_ENABLED(CFG_CRYPTO_MLDSA);

/* GP TEE Internal Core API v1.4: SLH-DSA */
static const bool crypto_nistpqc_slhdsa_en = IS_ENABLED(CFG_CRYPTO_SLHDSA);

/*
 * GP TEE Internal Core API v1.4: Falcon, FrodoKEM, NTRU and the stateful
 * hash-based signatures LMS, XMSS and WOTS are not supported
 */
static const bool crypto_not_supported;

/* The most data TEE_CipherUpdate() returns beyond the input, in bytes */
static const uint32_t crypto_max_retained_data = TEE_MAX_RETAINED_DATA;

/*
 * Trusted storage anti rollback protection level of the private storage,
 * the only Trusted Storage Space OP-TEE provides. Reported as
 * gpd.tee.trustedStorage.private.rollbackProtection (GP v1.3), and as the
 * deprecated antiRollback.protectionLevel (v1.2) and
 * rollbackDetection.protectionLevel (v1.1).
 * 100: Antirollback enforced at REE level
 * 1000: Antirollback TEE-controlled hardware
 */
#ifdef CFG_RPMB_FS
static const uint32_t ts_antiroll_prot_lvl = 1000;
#else
static const uint32_t ts_antiroll_prot_lvl = 100;
#endif

/* Trusted OS implementation version */
static const char trustedos_impl_version[] = TO_STR(TEE_IMPL_VERSION);

/* Trusted OS implementation version (binary value) */
static const uint32_t trustedos_impl_bin_version; /* 0 by default */

/* Trusted OS implementation manufacturer name */
static const char trustedos_manufacturer[] = TO_STR(CFG_TEE_MANUFACTURER);

/* Trusted firmware version */
static const char fw_impl_version[] = TO_STR(CFG_TEE_FW_IMPL_VERSION);

/* Trusted firmware version (binary value) */
static const uint32_t fw_impl_bin_version; /* 0 by default */

/* Trusted firmware manufacturer name */
static const char fw_manufacturer[] = TO_STR(CFG_TEE_FW_MANUFACTURER);

static TEE_Result get_prop_tee_dev_id(struct ts_session *sess __unused,
				      void *buf, size_t *blen)
{
	TEE_Result res;
	TEE_UUID uuid;
	const size_t nslen = 5;
	uint8_t data[5 + FVR_DIE_ID_NUM_REGS * sizeof(uint32_t)] = {
	    'O', 'P', 'T', 'E', 'E' };

	if (*blen < sizeof(uuid)) {
		*blen = sizeof(uuid);
		return TEE_ERROR_SHORT_BUFFER;
	}
	*blen = sizeof(uuid);

	if (tee_otp_get_die_id(data + nslen, sizeof(data) - nslen))
		return TEE_ERROR_BAD_STATE;

	res = tee_hash_createdigest(TEE_ALG_SHA256, data, sizeof(data),
				    (uint8_t *)&uuid, sizeof(uuid));
	if (res != TEE_SUCCESS)
		return TEE_ERROR_BAD_STATE;

	/*
	 * Changes the random value into and UUID as specifiec
	 * in RFC 4122. The magic values are from the example
	 * code in the RFC.
	 *
	 * TEE_UUID is defined slightly different from the RFC,
	 * but close enough for our purpose.
	 */

	uuid.timeHiAndVersion &= 0x0fff;
	uuid.timeHiAndVersion |= 5 << 12;

	/* uuid.clock_seq_hi_and_reserved in the RFC */
	uuid.clockSeqAndNode[0] &= 0x3f;
	uuid.clockSeqAndNode[0] |= 0x80;

	return copy_to_user(buf, &uuid, sizeof(TEE_UUID));
}

/*
 * gpd.tee.implementationStack (GP TEE Internal Core API v1.4, 4.7.0) is a
 * CBOR gp_tee_pathList (4.1.5) from this TEE down to the initial root of
 * trust. This is the minimal stack the specification allows: one
 * gp_tee_pathItem for OP-TEE, named as gpd.tee.name, with no parent, hash
 * or certificate, the boot firmware below it being part of the initial
 * root of trust:
 *
 *   [ { 0: 0, 1: "optee-tz" } ]	(type: path, itemName)
 */
#define IMPL_STACK_NAME_LEN	(sizeof(tee_name) - 1)
#define IMPL_STACK_HDR_LEN	6
#define IMPL_STACK_LEN		(IMPL_STACK_HDR_LEN + IMPL_STACK_NAME_LEN)

/* The name fits a one-byte CBOR text string header */
static_assert(IMPL_STACK_NAME_LEN < 24);

static void get_impl_stack(uint8_t stack[IMPL_STACK_LEN])
{
	stack[0] = 0x81;	/* array(1) */
	stack[1] = 0xa2;	/* map(2) */
	stack[2] = 0x00;	/* 0: type */
	stack[3] = 0x00;	/* path */
	stack[4] = 0x01;	/* 1: itemName */
	stack[5] = 0x60 | IMPL_STACK_NAME_LEN;	/* text(n) */
	memcpy(stack + IMPL_STACK_HDR_LEN, tee_name, IMPL_STACK_NAME_LEN);
}

static TEE_Result get_prop_tee_impl_stack(struct ts_session *sess __unused,
					  void *buf, size_t *blen)
{
	uint8_t stack[IMPL_STACK_LEN] = { };

	if (*blen < sizeof(stack)) {
		*blen = sizeof(stack);
		return TEE_ERROR_SHORT_BUFFER;
	}
	*blen = sizeof(stack);

	get_impl_stack(stack);

	return copy_to_user(buf, stack, sizeof(stack));
}

/* gpd.tee.implementationStackHash: SHA-256 of gpd.tee.implementationStack */
static TEE_Result
get_prop_tee_impl_stack_hash(struct ts_session *sess __unused, void *buf,
			     size_t *blen)
{
	uint8_t stack[IMPL_STACK_LEN] = { };
	uint8_t hash[TEE_SHA256_HASH_SIZE] = { };

	if (*blen < sizeof(hash)) {
		*blen = sizeof(hash);
		return TEE_ERROR_SHORT_BUFFER;
	}
	*blen = sizeof(hash);

	get_impl_stack(stack);
	if (tee_hash_createdigest(TEE_ALG_SHA256, stack, sizeof(stack), hash,
				  sizeof(hash)))
		return TEE_ERROR_BAD_STATE;

	return copy_to_user(buf, hash, sizeof(hash));
}

/*
 * gpd.client.path (GP TEE Internal Core API v1.4, 4.6.1) is a CBOR
 * gp_tee_pathList (4.1.5) from this TEE to the client Execution
 * Environment, in the minimal form of gpd.tee.implementationStack: one
 * gp_tee_pathItem for OP-TEE, then one for the client:
 *
 * - a TA of this TEE, named by its UUID, OP-TEE being its parent:
 *   [ { 0: 0, 1: "optee-tz" },
 *     { 0: 0, 1: "8aaaf200-2450-11e4-abe2-0002a5d5c51b", 2: "optee-tz" } ]
 * - the normal world, which OP-TEE cannot name further and did not
 *   install, so without a parent:
 *   [ { 0: 0, 1: "optee-tz" }, { 0: 0, 1: "ree" } ]
 * - with CFG_NS_VIRTUALIZATION, the hypervisor as "ree", then the guest it
 *   started, by the ID the hypervisor gave it, which a guest cannot choose:
 *   [ { 0: 0, 1: "optee-tz" }, { 0: 0, 1: "ree" },
 *     { 0: 0, 1: "ree-guest-2", 2: "ree" } ]
 *   The ID tells apart the guests running at the same time; a guest gets
 *   a new one each time it is started, so it is no lasting identity.
 */
#define CLIENT_PATH_MAX_LEN	96

struct cbor_buf {
	uint8_t *data;
	size_t len;
};

static void cbor_put(struct cbor_buf *b, uint8_t byte)
{
	assert(b->len < CLIENT_PATH_MAX_LEN);
	b->data[b->len++] = byte;
}

/* A text string of up to 255 bytes */
static void cbor_put_text(struct cbor_buf *b, const char *text)
{
	size_t len = strlen(text);
	size_t n = 0;

	assert(len <= UINT8_MAX);
	if (len < 24) {
		cbor_put(b, 0x60 | len);
	} else {
		cbor_put(b, 0x78);
		cbor_put(b, len);
	}
	for (n = 0; n < len; n++)
		cbor_put(b, text[n]);
}

/* The UUID in the form of RFC 9562, lower case */
static void uuid_to_str(const TEE_UUID *uuid, char *str, size_t size)
{
	size_t len = 0;
	size_t n = 0;

	len = snprintk(str, size, "%08"PRIx32"-%04"PRIx16"-%04"PRIx16"-",
		       uuid->timeLow, uuid->timeMid, uuid->timeHiAndVersion);
	for (n = 0; n < sizeof(uuid->clockSeqAndNode) && len < size; n++) {
		if (n == 2)
			len += snprintk(str + len, size - len, "-");
		len += snprintk(str + len, size - len, "%02"PRIx8,
				uuid->clockSeqAndNode[n]);
	}
}

static size_t get_client_path(struct ts_session *sess,
			      uint8_t path[CLIENT_PATH_MAX_LEN])
{
	const TEE_Identity *id = &to_ta_session(sess)->clnt_id;
	struct cbor_buf b = { .data = path };
	char name[40] = { };

	if (id->login != TEE_LOGIN_TRUSTED_APP &&
	    IS_ENABLED(CFG_NS_VIRTUALIZATION))
		cbor_put(&b, 0x83);	/* array(3) */
	else
		cbor_put(&b, 0x82);	/* array(2) */

	cbor_put(&b, 0xa2);	/* map(2) */
	cbor_put(&b, 0x00);	/* 0: type */
	cbor_put(&b, 0x00);	/* path */
	cbor_put(&b, 0x01);	/* 1: itemName */
	cbor_put_text(&b, tee_name);

	if (id->login == TEE_LOGIN_TRUSTED_APP) {
		uuid_to_str(&id->uuid, name, sizeof(name));
		cbor_put(&b, 0xa3);	/* map(3) */
		cbor_put(&b, 0x00);	/* 0: type */
		cbor_put(&b, 0x00);	/* path */
		cbor_put(&b, 0x01);	/* 1: itemName */
		cbor_put_text(&b, name);
		cbor_put(&b, 0x02);	/* 2: parentName */
		cbor_put_text(&b, tee_name);
	} else {
		cbor_put(&b, 0xa2);	/* map(2) */
		cbor_put(&b, 0x00);	/* 0: type */
		cbor_put(&b, 0x00);	/* path */
		cbor_put(&b, 0x01);	/* 1: itemName */
		cbor_put_text(&b, "ree");
	}

	if (id->login != TEE_LOGIN_TRUSTED_APP &&
	    IS_ENABLED(CFG_NS_VIRTUALIZATION)) {
		snprintk(name, sizeof(name), "ree-guest-%"PRIu16,
			 virt_get_current_guest_id());
		cbor_put(&b, 0xa3);	/* map(3) */
		cbor_put(&b, 0x00);	/* 0: type */
		cbor_put(&b, 0x00);	/* path */
		cbor_put(&b, 0x01);	/* 1: itemName */
		cbor_put_text(&b, name);
		cbor_put(&b, 0x02);	/* 2: parentName */
		cbor_put_text(&b, "ree");
	}

	return b.len;
}

static TEE_Result get_prop_client_path(struct ts_session *sess, void *buf,
				       size_t *blen)
{
	uint8_t path[CLIENT_PATH_MAX_LEN] = { };
	size_t len = get_client_path(sess, path);

	if (*blen < len) {
		*blen = len;
		return TEE_ERROR_SHORT_BUFFER;
	}
	*blen = len;

	return copy_to_user(buf, path, len);
}

/* gpd.client.pathHash: SHA-256 of gpd.client.path */
static TEE_Result get_prop_client_path_hash(struct ts_session *sess,
					    void *buf, size_t *blen)
{
	uint8_t path[CLIENT_PATH_MAX_LEN] = { };
	uint8_t hash[TEE_SHA256_HASH_SIZE] = { };
	size_t len = 0;

	if (*blen < sizeof(hash)) {
		*blen = sizeof(hash);
		return TEE_ERROR_SHORT_BUFFER;
	}
	*blen = sizeof(hash);

	len = get_client_path(sess, path);
	if (tee_hash_createdigest(TEE_ALG_SHA256, path, len, hash,
				  sizeof(hash)))
		return TEE_ERROR_BAD_STATE;

	return copy_to_user(buf, hash, sizeof(hash));
}

static TEE_Result
get_prop_tee_sys_time_prot_level(struct ts_session *sess __unused,
				 void *buf, size_t *blen)
{
	uint32_t prot;

	if (*blen < sizeof(prot)) {
		*blen = sizeof(prot);
		return TEE_ERROR_SHORT_BUFFER;
	}
	*blen = sizeof(prot);
	prot = tee_time_get_sys_time_protection_level();
	return copy_to_user(buf, &prot, sizeof(prot));
}

static TEE_Result get_prop_client_id(struct ts_session *sess,
				     void *buf, size_t *blen)
{
	if (*blen < sizeof(TEE_Identity)) {
		*blen = sizeof(TEE_Identity);
		return TEE_ERROR_SHORT_BUFFER;
	}
	*blen = sizeof(TEE_Identity);
	return copy_to_user(buf, &to_ta_session(sess)->clnt_id,
			    sizeof(TEE_Identity));
}

static TEE_Result get_prop_client_endian(struct ts_session *sess __unused,
					 void *buf, size_t *blen)
{
	const uint32_t endian = 0; /* assume little-endian */

	if (*blen < sizeof(endian)) {
		*blen = sizeof(endian);
		return TEE_ERROR_SHORT_BUFFER;
	}
	*blen = sizeof(endian);
	return copy_to_user(buf, &endian, sizeof(endian));
}

static TEE_Result get_prop_ta_app_id(struct ts_session *sess,
				     void *buf, size_t *blen)
{
	if (*blen < sizeof(TEE_UUID)) {
		*blen = sizeof(TEE_UUID);
		return TEE_ERROR_SHORT_BUFFER;
	}
	*blen = sizeof(TEE_UUID);
	return copy_to_user(buf, &sess->ctx->uuid, sizeof(TEE_UUID));
}

#ifdef CFG_TA_BTI
static TEE_Result
get_prop_feat_bti_implemented(struct ts_session *sess __unused, void *buf,
			      size_t *blen)
{
	bool bti_impl = false;

	if (*blen < sizeof(bti_impl)) {
		*blen = sizeof(bti_impl);
		return TEE_ERROR_SHORT_BUFFER;
	}
	*blen = sizeof(bti_impl);
	bti_impl = feat_bti_is_implemented();

	return copy_to_user(buf, &bti_impl, sizeof(bti_impl));
}
#endif

#ifdef CFG_TA_PAUTH
static TEE_Result
get_prop_feat_pauth_implemented(struct ts_session *sess __unused, void *buf,
				size_t *blen)
{
	bool pauth_impl = false;

	if (*blen < sizeof(pauth_impl)) {
		*blen = sizeof(pauth_impl);
		return TEE_ERROR_SHORT_BUFFER;
	}
	*blen = sizeof(pauth_impl);
	pauth_impl = feat_pauth_is_implemented();

	return copy_to_user(buf, &pauth_impl, sizeof(pauth_impl));
}
#endif

#if MEMTAG_IS_ENABLED
static TEE_Result
get_prop_feat_memtag_implemented(struct ts_session *sess __unused, void *buf,
				 size_t *blen)
{
	uint32_t v = 0;

	if (*blen < sizeof(v)) {
		*blen = sizeof(v);
		return TEE_ERROR_SHORT_BUFFER;
	}
	*blen = sizeof(v);
	if (memtag_is_enabled())
		v = feat_mte_implemented();

	return copy_to_user(buf, &v, sizeof(v));
}
#endif

/* Properties of the set TEE_PROPSET_CURRENT_CLIENT */
const struct tee_props tee_propset_client[] = {
	{
		.name = "gpd.client.identity",
		.prop_type = USER_TA_PROP_TYPE_IDENTITY,
		.get_prop_func = get_prop_client_id
	},
	{
		.name = "gpd.client.endian",
		.prop_type = USER_TA_PROP_TYPE_U32,
		.get_prop_func = get_prop_client_endian
	},
	{
		.name = "gpd.client.pathHash",
		.prop_type = USER_TA_PROP_TYPE_BINARY_BLOCK,
		.get_prop_func = get_prop_client_path_hash
	},
	{
		.name = "gpd.client.path",
		.prop_type = USER_TA_PROP_TYPE_BINARY_BLOCK,
		.get_prop_func = get_prop_client_path
	},
};

/* Properties of the set TEE_PROPSET_CURRENT_TA */
const struct tee_props tee_propset_ta[] = {
	{
		.name = "gpd.ta.appID",
		.prop_type = USER_TA_PROP_TYPE_UUID,
		.get_prop_func = get_prop_ta_app_id
	},

	/*
	 * Following properties are processed directly in libutee:
	 *	TA_PROP_STR_SINGLE_INSTANCE
	 *	TA_PROP_STR_MULTI_SESSION
	 *	TA_PROP_STR_KEEP_ALIVE
	 *	TA_PROP_STR_DATA_SIZE
	 *	TA_PROP_STR_STACK_SIZE
	 *	TA_PROP_STR_VERSION
	 *	TA_PROP_STR_DESCRIPTION
	 *	USER_TA_PROP_TYPE_STRING,
	 *	TA_DESCRIPTION
	 */
};

/* Properties of the set TEE_PROPSET_TEE_IMPLEMENTATION */
const struct tee_props tee_propset_tee[] = {
	{
		.name = "gpd.tee.apiversion",
		.prop_type = USER_TA_PROP_TYPE_STRING,
		.data = api_vers,
		.len = sizeof(api_vers),
	},
	{
		.name = "gpd.tee.description",
		.prop_type = USER_TA_PROP_TYPE_STRING,
		.data = descr, .len = sizeof(descr)
	},
	{
		.name = "gpd.tee.name",
		.prop_type = USER_TA_PROP_TYPE_STRING,
		.data = tee_name, .len = sizeof(tee_name)
	},
	{
		.name = "gpd.tee.deviceID",
		.prop_type = USER_TA_PROP_TYPE_UUID,
		.get_prop_func = get_prop_tee_dev_id
	},
	{
		.name = "gpd.tee.implementationStack",
		.prop_type = USER_TA_PROP_TYPE_BINARY_BLOCK,
		.get_prop_func = get_prop_tee_impl_stack
	},
	{
		.name = "gpd.tee.implementationStackHash",
		.prop_type = USER_TA_PROP_TYPE_BINARY_BLOCK,
		.get_prop_func = get_prop_tee_impl_stack_hash
	},
	{
		.name = "gpd.tee.systemTime.protectionLevel",
		.prop_type = USER_TA_PROP_TYPE_U32,
		.get_prop_func = get_prop_tee_sys_time_prot_level
	},
	{
		.name = "gpd.tee.TAPersistentTime.protectionLevel",
		.prop_type = USER_TA_PROP_TYPE_U32,
		.data = &ta_time_prot_lvl,
		.len = sizeof(ta_time_prot_lvl)
	},
	{
		.name = "gpd.tee.cryptography.ecc",
		.prop_type = USER_TA_PROP_TYPE_BOOL,
		.data = &crypto_ecc_en,
		.len = sizeof(crypto_ecc_en)
	},
	{
		.name = "gpd.tee.cryptography.nist",
		.prop_type = USER_TA_PROP_TYPE_BOOL,
		.data = &crypto_nist_en,
		.len = sizeof(crypto_nist_en)
	},
	{
		.name = "gpd.tee.cryptography.bsi-r",
		.prop_type = USER_TA_PROP_TYPE_BOOL,
		.data = &crypto_not_supported,
		.len = sizeof(crypto_not_supported)
	},
	{
		.name = "gpd.tee.cryptography.bsi-t",
		.prop_type = USER_TA_PROP_TYPE_BOOL,
		.data = &crypto_not_supported,
		.len = sizeof(crypto_not_supported)
	},
	{
		.name = "gpd.tee.cryptography.ietf",
		.prop_type = USER_TA_PROP_TYPE_BOOL,
		.data = &crypto_not_supported,
		.len = sizeof(crypto_not_supported)
	},
	{
		.name = "gpd.tee.cryptography.octa",
		.prop_type = USER_TA_PROP_TYPE_BOOL,
		.data = &crypto_octa_en,
		.len = sizeof(crypto_octa_en)
	},
	{
		.name = "gpd.tee.cryptography.sec",
		.prop_type = USER_TA_PROP_TYPE_BOOL,
		.data = &crypto_not_supported,
		.len = sizeof(crypto_not_supported)
	},
	{
		.name = "gpd.tee.cryptography.NISTpqc.crystals",
		.prop_type = USER_TA_PROP_TYPE_BOOL,
		.data = &crypto_nistpqc_crystals_en,
		.len = sizeof(crypto_nistpqc_crystals_en)
	},
	{
		.name = "gpd.tee.cryptography.falcon",
		.prop_type = USER_TA_PROP_TYPE_BOOL,
		.data = &crypto_not_supported,
		.len = sizeof(crypto_not_supported)
	},
	{
		.name = "gpd.tee.cryptography.NISTpqc.SLHDSA",
		.prop_type = USER_TA_PROP_TYPE_BOOL,
		.data = &crypto_nistpqc_slhdsa_en,
		.len = sizeof(crypto_nistpqc_slhdsa_en)
	},
	{
		.name = "gpd.tee.cryptography.statefulVerification",
		.prop_type = USER_TA_PROP_TYPE_BOOL,
		.data = &crypto_not_supported,
		.len = sizeof(crypto_not_supported)
	},
	{
		.name = "gpd.tee.cryptography.statefulSignatures",
		.prop_type = USER_TA_PROP_TYPE_BOOL,
		.data = &crypto_not_supported,
		.len = sizeof(crypto_not_supported)
	},
	{
		.name = "gpd.tee.cryptography.FrodoKEM",
		.prop_type = USER_TA_PROP_TYPE_BOOL,
		.data = &crypto_not_supported,
		.len = sizeof(crypto_not_supported)
	},
	{
		.name = "gpd.tee.cryptography.NTRU",
		.prop_type = USER_TA_PROP_TYPE_BOOL,
		.data = &crypto_not_supported,
		.len = sizeof(crypto_not_supported)
	},
	{
		.name = "gpd.tee.cryptography.maxRetainedData",
		.prop_type = USER_TA_PROP_TYPE_U32,
		.data = &crypto_max_retained_data,
		.len = sizeof(crypto_max_retained_data)
	},
	{
		.name = "gpd.tee.trustedStorage.private.rollbackProtection",
		.prop_type = USER_TA_PROP_TYPE_U32,
		.data = &ts_antiroll_prot_lvl,
		.len = sizeof(ts_antiroll_prot_lvl)
	},
	{
		.name = "gpd.tee.trustedStorage.antiRollback.protectionLevel",
		.prop_type = USER_TA_PROP_TYPE_U32,
		.data = &ts_antiroll_prot_lvl,
		.len = sizeof(ts_antiroll_prot_lvl)
	},
	{
		.name = "gpd.tee.trustedStorage.rollbackDetection.protectionLevel",
		.prop_type = USER_TA_PROP_TYPE_U32,
		.data = &ts_antiroll_prot_lvl,
		.len = sizeof(ts_antiroll_prot_lvl)
	},
	{
		.name = "gpd.tee.trustedos.implementation.version",
		.prop_type = USER_TA_PROP_TYPE_STRING,
		.data = trustedos_impl_version,
		.len = sizeof(trustedos_impl_version)
	},
	{
		.name = "gpd.tee.trustedos.implementation.binaryversion",
		.prop_type = USER_TA_PROP_TYPE_U32,
		.data = &trustedos_impl_bin_version,
		.len = sizeof(trustedos_impl_bin_version)
	},
	{
		.name = "gpd.tee.trustedos.manufacturer",
		.prop_type = USER_TA_PROP_TYPE_STRING,
		.data = trustedos_manufacturer,
		.len = sizeof(trustedos_manufacturer)
	},
	{
		.name = "gpd.tee.firmware.implementation.version",
		.prop_type = USER_TA_PROP_TYPE_STRING,
		.data = fw_impl_version,
		.len = sizeof(fw_impl_version)
	},
	{
		.name = "gpd.tee.firmware.implementation.binaryversion",
		.prop_type = USER_TA_PROP_TYPE_U32,
		.data = &fw_impl_bin_version,
		.len = sizeof(fw_impl_bin_version)
	},
	{
		.name = "gpd.tee.firmware.manufacturer",
		.prop_type = USER_TA_PROP_TYPE_STRING,
		.data = fw_manufacturer,
		.len = sizeof(fw_manufacturer)
	},
#ifdef CFG_TA_BTI
	{
		.name = "org.trustedfirmware.optee.cpu.feat_bti_implemented",
		.prop_type = USER_TA_PROP_TYPE_BOOL,
		.get_prop_func = get_prop_feat_bti_implemented
	},
#endif
#ifdef CFG_TA_PAUTH
	{
		.name = "org.trustedfirmware.optee.cpu.feat_pauth_implemented",
		.prop_type = USER_TA_PROP_TYPE_BOOL,
		.get_prop_func = get_prop_feat_pauth_implemented
	},
#endif
#if MEMTAG_IS_ENABLED
	{
		.name = "org.trustedfirmware.optee.cpu.feat_memtag_implemented",
		.prop_type = USER_TA_PROP_TYPE_U32,
		.get_prop_func = get_prop_feat_memtag_implemented
	}
#endif

	/*
	 * Following properties are processed directly in libutee:
	 *	gpd.tee.arith.maxBigIntSize
	 */
};

__weak const struct tee_vendor_props vendor_props_client;
__weak const struct tee_vendor_props vendor_props_ta;
__weak const struct tee_vendor_props vendor_props_tee;

static void get_prop_set(unsigned long prop_set,
			 const struct tee_props **props,
			 size_t *size,
			 const struct tee_props **vendor_props,
			 size_t *vendor_size)
{
	if ((TEE_PropSetHandle)prop_set == TEE_PROPSET_CURRENT_CLIENT) {
		*props = tee_propset_client;
		*size = ARRAY_SIZE(tee_propset_client);
		*vendor_props = vendor_props_client.props;
		*vendor_size = vendor_props_client.len;
	} else if ((TEE_PropSetHandle)prop_set == TEE_PROPSET_CURRENT_TA) {
		*props = tee_propset_ta;
		*size = ARRAY_SIZE(tee_propset_ta);
		*vendor_props = vendor_props_ta.props;
		*vendor_size = vendor_props_ta.len;
	} else if ((TEE_PropSetHandle)prop_set ==
		   TEE_PROPSET_TEE_IMPLEMENTATION) {
		*props = tee_propset_tee;
		*size = ARRAY_SIZE(tee_propset_tee);
		*vendor_props = vendor_props_tee.props;
		*vendor_size = vendor_props_tee.len;
	} else {
		*props = NULL;
		*size = 0;
		*vendor_props = NULL;
		*vendor_size = 0;
	}
}

static const struct tee_props *get_prop_struct(unsigned long prop_set,
					       unsigned long index)
{
	const struct tee_props *props;
	const struct tee_props *vendor_props;
	size_t size;
	size_t vendor_size;

	get_prop_set(prop_set, &props, &size, &vendor_props, &vendor_size);

	if (index < size)
		return &(props[index]);
	index -= size;

	if (index < vendor_size)
		return &(vendor_props[index]);

	return NULL;
}

/*
 * prop_set is part of TEE_PROPSET_xxx
 * index is the index in the Property Set to retrieve
 * if name is not NULL, the name of "index" property is returned
 * if buf is not NULL, the property is returned
 */
TEE_Result syscall_get_property(unsigned long prop_set,
				unsigned long index,
				void *name, uint32_t *name_len,
				void *buf, uint32_t *blen,
				uint32_t *prop_type)
{
	struct ts_session *sess = ts_get_current_session();
	TEE_Result res = TEE_SUCCESS;
	TEE_Result res2 = TEE_SUCCESS;
	const struct tee_props *prop = NULL;
	uint32_t klen = 0;
	size_t klen_size = 0;
	uint32_t elen = 0;

	prop = get_prop_struct(prop_set, index);
	if (!prop)
		return TEE_ERROR_ITEM_NOT_FOUND;

	/* Get the property type */
	if (prop_type) {
		res = copy_to_user(prop_type, &prop->prop_type,
				   sizeof(*prop_type));
		if (res != TEE_SUCCESS)
			return res;
	}

	/* Get the property */
	if (buf && blen) {
		res = copy_from_user(&klen, blen, sizeof(klen));
		if (res != TEE_SUCCESS)
			return res;

		if (prop->get_prop_func) {
			klen_size = klen;
			res = prop->get_prop_func(sess, buf, &klen_size);
			klen = klen_size;
			res2 = copy_to_user(blen, &klen, sizeof(*blen));
		} else {
			if (klen < prop->len)
				res = TEE_ERROR_SHORT_BUFFER;
			else
				res = copy_to_user(buf, prop->data, prop->len);
			res2 = copy_to_user(blen, &prop->len, sizeof(*blen));
		}
		if (res2 != TEE_SUCCESS)
			return res2;
		if (res != TEE_SUCCESS)
			return res;
	}

	/* Get the property name */
	if (name && name_len) {
		res = copy_from_user(&klen, name_len, sizeof(klen));
		if (res != TEE_SUCCESS)
			return res;

		elen = strlen(prop->name) + 1;

		if (klen < elen)
			res = TEE_ERROR_SHORT_BUFFER;
		else
			res = copy_to_user(name, prop->name, elen);
		res2 = copy_to_user(name_len, &elen, sizeof(*name_len));
		if (res2 != TEE_SUCCESS)
			return res2;
		if (res != TEE_SUCCESS)
			return res;
	}

	return res;
}

/*
 * prop_set is part of TEE_PROPSET_xxx
 */
TEE_Result syscall_get_property_name_to_index(unsigned long prop_set,
					      void *name,
					      unsigned long name_len,
					      uint32_t *index)
{
	TEE_Result res = TEE_SUCCESS;
	const struct tee_props *props = NULL;
	size_t size = 0;
	const struct tee_props *vendor_props = NULL;
	size_t vendor_size = 0;
	char *kname = NULL;
	uint32_t i = 0;

	get_prop_set(prop_set, &props, &size, &vendor_props, &vendor_size);
	if (!props)
		return TEE_ERROR_ITEM_NOT_FOUND;

	if (!name || !name_len) {
		res = TEE_ERROR_BAD_PARAMETERS;
		goto out;
	}

	kname = malloc(name_len);
	if (!kname)
		return TEE_ERROR_OUT_OF_MEMORY;
	res = copy_from_user(kname, name, name_len);
	if (res != TEE_SUCCESS)
		goto out;
	kname[name_len - 1] = 0;

	res = TEE_ERROR_ITEM_NOT_FOUND;
	for (i = 0; i < size; i++) {
		if (!strcmp(kname, props[i].name)) {
			res = copy_to_user(index, &i, sizeof(*index));
			goto out;
		}
	}
	for (i = size; i < size + vendor_size; i++) {
		if (!strcmp(kname, vendor_props[i - size].name)) {
			res = copy_to_user(index, &i, sizeof(*index));
			goto out;
		}
	}

out:
	free_wipe(kname);
	return res;
}

static TEE_Result utee_param_to_param(struct user_ta_ctx *utc,
				      struct tee_ta_param *p,
				      struct utee_params *up)
{
	TEE_Result res = TEE_SUCCESS;
	size_t n = 0;
	uint64_t types = 0;
	struct utee_params *up_bbuf = NULL;

	res = BB_MEMDUP_USER(up, sizeof(*up), &up_bbuf);
	if (res)
		goto out;

	types = up_bbuf->types;

	p->types = types;
	for (n = 0; n < TEE_NUM_PARAMS; n++) {
		uintptr_t a = up_bbuf->vals[n * 2];
		size_t b = up_bbuf->vals[n * 2 + 1];
		uint32_t flags = TEE_MEMORY_ACCESS_READ |
				 TEE_MEMORY_ACCESS_ANY_OWNER;

		switch (TEE_PARAM_TYPE_GET(types, n)) {
		case TEE_PARAM_TYPE_MEMREF_OUTPUT:
		case TEE_PARAM_TYPE_MEMREF_INOUT:
			flags |= TEE_MEMORY_ACCESS_WRITE;
			fallthrough;
		case TEE_PARAM_TYPE_MEMREF_INPUT:
			p->u[n].mem.offs = memtag_strip_tag_vaddr((void *)a);
			p->u[n].mem.size = b;

			if (!p->u[n].mem.offs) {
				/* Allow NULL memrefs if of size 0 */
				if (p->u[n].mem.size) {
					res = TEE_ERROR_BAD_PARAMETERS;
					goto out;
				}
				p->u[n].mem.mobj = NULL;
				break;
			}

			p->u[n].mem.mobj = &mobj_virt;

			res = vm_check_access_rights(&utc->uctx, flags, a, b);
			if (res)
				goto out;
			break;
		case TEE_PARAM_TYPE_VALUE_INPUT:
		case TEE_PARAM_TYPE_VALUE_INOUT:
			p->u[n].val.a = a;
			p->u[n].val.b = b;
			break;
		default:
			memset(&p->u[n], 0, sizeof(p->u[n]));
			break;
		}
	}

out:
	bb_free(up_bbuf, sizeof(struct utee_params));
	return res;
}

/*
 * TA invokes some TA with parameter.
 * If some parameters are memory references:
 * - either the memref is inside TA private RAM: TA is not allowed to expose
 *   its private RAM: use a temporary memory buffer and copy the data.
 * - or the memref is not in the TA private RAM:
 *   - if the memref was mapped to the TA, TA is allowed to expose it.
 *   - if so, converts memref virtual address into a physical address.
 */
static TEE_Result tee_svc_copy_param(struct ts_session *sess,
				     struct ts_session *called_sess,
				     struct utee_params *callee_params,
				     struct tee_ta_param *param)
{
	struct user_ta_ctx *utc = to_user_ta_ctx(sess->ctx);
	TEE_Result res = TEE_SUCCESS;
	void *va = NULL;
	size_t n = 0;
	size_t s = 0;

	callee_params = memtag_strip_tag(callee_params);

	/* fill 'param' input struct with caller params description buffer */
	if (!callee_params) {
		memset(param, 0, sizeof(*param));
	} else {
		uint32_t flags = TEE_MEMORY_ACCESS_READ |
				 TEE_MEMORY_ACCESS_WRITE |
				 TEE_MEMORY_ACCESS_ANY_OWNER;

		res = vm_check_access_rights(&utc->uctx, flags,
					     (uaddr_t)callee_params,
					     sizeof(struct utee_params));
		if (res != TEE_SUCCESS)
			return res;
		res = utee_param_to_param(utc, param, callee_params);
		if (res != TEE_SUCCESS)
			return res;
	}

	if (called_sess && is_pseudo_ta_ctx(called_sess->ctx)) {
		/* pseudo TA borrows the mapping of the calling TA */
		return TEE_SUCCESS;
	}

	/* All mobj in param are of type MOJB_TYPE_VIRT */

	for (n = 0; n < TEE_NUM_PARAMS; n++) {
		switch (TEE_PARAM_TYPE_GET(param->types, n)) {
		case TEE_PARAM_TYPE_MEMREF_INPUT:
		case TEE_PARAM_TYPE_MEMREF_OUTPUT:
		case TEE_PARAM_TYPE_MEMREF_INOUT:
			va = (void *)param->u[n].mem.offs;
			s = param->u[n].mem.size;
			if (!s) {
				param->u[n].mem.mobj = NULL;
				break;
			}
			if (!va)
				return TEE_ERROR_BAD_PARAMETERS;

			/* uTA cannot expose its private memory */
			if (vm_buf_is_inside_um_private(&utc->uctx, va, s))
				return TEE_ERROR_BAD_PARAMETERS;

			res = vm_buf_to_mboj_offs(&utc->uctx, va, s,
						  &param->u[n].mem.mobj,
						  &param->u[n].mem.offs);
			if (res != TEE_SUCCESS)
				return res;
			break;
		default:
			break;
		}
	}

	return TEE_SUCCESS;
}

/*
 * Back from execution of service: update parameters passed from TA:
 * If some parameters were memory references:
 * - either the memref was temporary: copy back data and update size
 * - or it was the original TA memref: update only the size value.
 */
static TEE_Result tee_svc_update_out_param(
		struct tee_ta_param *param,
		struct utee_params *usr_param)
{
	size_t n = 0;
	uint64_t *vals = usr_param->vals;
	uint64_t sz = 0;

	for (n = 0; n < TEE_NUM_PARAMS; n++) {
		TEE_Result res = TEE_SUCCESS;
		uint64_t val_buf[2] = { };

		switch (TEE_PARAM_TYPE_GET(param->types, n)) {
		case TEE_PARAM_TYPE_MEMREF_OUTPUT:
		case TEE_PARAM_TYPE_MEMREF_INOUT:
			sz = param->u[n].mem.size;

			res = PUT_USER_SCALAR(sz, &usr_param->vals[n * 2 + 1]);
			if (res)
				return res;

			break;

		case TEE_PARAM_TYPE_VALUE_OUTPUT:
		case TEE_PARAM_TYPE_VALUE_INOUT:
			val_buf[0] = param->u[n].val.a;
			val_buf[1] = param->u[n].val.b;

			res = copy_to_user(&vals[n * 2], val_buf,
					   2 * sizeof(uint64_t));
			if (res)
				return res;

			break;

		default:
			continue;
		}
	}

	return TEE_SUCCESS;
}

/* Called when a TA calls an OpenSession on another TA */
TEE_Result syscall_open_ta_session(const TEE_UUID *dest,
			unsigned long cancel_req_to,
			struct utee_params *usr_param, uint32_t *ta_sess,
			uint32_t *ret_orig)
{
	struct ts_session *sess = ts_get_current_session();
	struct user_ta_ctx *utc = to_user_ta_ctx(sess->ctx);
	TEE_Result res = TEE_SUCCESS;
	uint32_t ret_o = TEE_ORIGIN_TEE;
	uint32_t sess_id = 0;
	TEE_UUID *uuid = malloc(sizeof(TEE_UUID));
	struct tee_ta_param *param = malloc(sizeof(struct tee_ta_param));
	TEE_Identity *clnt_id = malloc(sizeof(TEE_Identity));

	if (uuid == NULL || param == NULL || clnt_id == NULL) {
		res = TEE_ERROR_OUT_OF_MEMORY;
		goto out_free_only;
	}

	memset(param, 0, sizeof(struct tee_ta_param));

	res = copy_from_user_private(uuid, dest, sizeof(TEE_UUID));
	if (res != TEE_SUCCESS)
		goto function_exit;

	clnt_id->login = TEE_LOGIN_TRUSTED_APP;
	memcpy(&clnt_id->uuid, &sess->ctx->uuid, sizeof(TEE_UUID));

	res = tee_svc_copy_param(sess, NULL, usr_param, param);
	if (res != TEE_SUCCESS)
		goto function_exit;

	res = tee_ta_open_session(&ret_o, &sess_id, &utc->open_sessions, uuid,
				  clnt_id, cancel_req_to, param);
	vm_set_ctx(&utc->ta_ctx.ts_ctx);
	if (res != TEE_SUCCESS)
		goto function_exit;

	res = tee_svc_update_out_param(param, usr_param);

function_exit:
	if (res == TEE_SUCCESS)
		copy_to_user_private(ta_sess, &sess_id, sizeof(sess_id));
	copy_to_user_private(ret_orig, &ret_o, sizeof(ret_o));

out_free_only:
	free_wipe(param);
	free_wipe(uuid);
	free_wipe(clnt_id);
	return res;
}

TEE_Result syscall_close_ta_session(unsigned long ta_sess)
{
	struct ts_session *sess = ts_get_current_session();
	struct user_ta_ctx *utc = to_user_ta_ctx(sess->ctx);
	TEE_Identity clnt_id = { };

	clnt_id.login = TEE_LOGIN_TRUSTED_APP;
	memcpy(&clnt_id.uuid, &sess->ctx->uuid, sizeof(TEE_UUID));

	return tee_ta_close_session(ta_sess, &utc->open_sessions, &clnt_id);
}

TEE_Result syscall_invoke_ta_command(unsigned long ta_sess,
			unsigned long cancel_req_to, unsigned long cmd_id,
			struct utee_params *usr_param, uint32_t *ret_orig)
{
	struct ts_session *sess = ts_get_current_session();
	struct user_ta_ctx *utc = to_user_ta_ctx(sess->ctx);
	TEE_Result res = TEE_SUCCESS;
	TEE_Result res2 = TEE_SUCCESS;
	uint32_t ret_o = TEE_ORIGIN_TEE;
	struct tee_ta_param param = { 0 };
	TEE_Identity clnt_id = { };
	struct tee_ta_session *called_sess = NULL;

	called_sess = tee_ta_get_session((uint32_t)ta_sess, true,
				&utc->open_sessions);
	if (!called_sess)
		return TEE_ERROR_BAD_PARAMETERS;

	clnt_id.login = TEE_LOGIN_TRUSTED_APP;
	memcpy(&clnt_id.uuid, &sess->ctx->uuid, sizeof(TEE_UUID));

	res = tee_svc_copy_param(sess, &called_sess->ts_sess, usr_param,
				 &param);
	if (res != TEE_SUCCESS)
		goto function_exit;

	res = tee_ta_invoke_command(&ret_o, called_sess, &clnt_id,
				    cancel_req_to, cmd_id, &param);
	if (res == TEE_ERROR_TARGET_DEAD)
		goto function_exit;

	res2 = tee_svc_update_out_param(&param, usr_param);
	if (res2 != TEE_SUCCESS) {
		/*
		 * Spec for TEE_InvokeTACommand() says:
		 * "If the return origin is different from
		 * TEE_ORIGIN_TRUSTED_APP, then the function has failed
		 * before it could reach the destination Trusted
		 * Application."
		 *
		 * But if we can't update params to the caller we have no
		 * choice we need to return some error to indicate that
		 * parameters aren't updated as expected.
		 */
		ret_o = TEE_ORIGIN_TEE;
		res = res2;
	}

function_exit:
	tee_ta_put_session(called_sess);
	copy_to_user_private(ret_orig, &ret_o, sizeof(ret_o));
	return res;
}

TEE_Result syscall_check_access_rights(unsigned long flags, const void *buf,
				       size_t len)
{
	struct ts_session *s = ts_get_current_session();

	return vm_check_access_rights(&to_user_ta_ctx(s->ctx)->uctx, flags,
				      memtag_strip_tag_vaddr(buf), len);
}

TEE_Result syscall_get_cancellation_flag(uint32_t *cancel)
{
	struct ts_session *s = ts_get_current_session();
	uint32_t c = 0;

	c = tee_ta_session_is_cancelled(to_ta_session(s), NULL);

	return copy_to_user(cancel, &c, sizeof(c));
}

TEE_Result syscall_unmask_cancellation(uint32_t *old_mask)
{
	struct ts_session *s = ts_get_current_session();
	struct tee_ta_session *sess = NULL;
	uint32_t m = 0;

	sess = to_ta_session(s);
	m = sess->cancel_mask;
	sess->cancel_mask = false;
	return copy_to_user(old_mask, &m, sizeof(m));
}

TEE_Result syscall_mask_cancellation(uint32_t *old_mask)
{
	struct ts_session *s = ts_get_current_session();
	struct tee_ta_session *sess = NULL;
	uint32_t m = 0;

	sess = to_ta_session(s);
	m = sess->cancel_mask;
	sess->cancel_mask = true;
	return copy_to_user(old_mask, &m, sizeof(m));
}

TEE_Result syscall_wait(unsigned long timeout)
{
	struct ts_session *s = ts_get_current_session();
	TEE_Result res = TEE_SUCCESS;
	uint32_t mytime = 0;
	TEE_Time base_time = { };
	TEE_Time current_time = { };

	res = tee_time_get_sys_time(&base_time);
	if (res != TEE_SUCCESS)
		return res;

	while (true) {
		res = tee_time_get_sys_time(&current_time);
		if (res != TEE_SUCCESS)
			return res;

		if (tee_ta_session_is_cancelled(to_ta_session(s),
						&current_time))
			return TEE_ERROR_CANCEL;

		mytime = (current_time.seconds - base_time.seconds) * 1000 +
		    (int)current_time.millis - (int)base_time.millis;
		if (mytime >= timeout)
			return TEE_SUCCESS;

		tee_time_wait(timeout - mytime);
	}

	return res;
}

TEE_Result syscall_get_time(unsigned long cat, TEE_Time *mytime)
{
	struct ts_session *s = ts_get_current_session();
	TEE_Result res = TEE_SUCCESS;
	TEE_Result res2 = TEE_SUCCESS;
	TEE_Time t = { };

	switch (cat) {
	case UTEE_TIME_CAT_SYSTEM:
		res = tee_time_get_sys_time(&t);
		break;
	case UTEE_TIME_CAT_TA_PERSISTENT:
		res = tee_time_get_ta_time((const void *)&s->ctx->uuid, &t);
		break;
	case UTEE_TIME_CAT_REE:
		res = tee_time_get_ree_time(&t);
		break;
	default:
		res = TEE_ERROR_BAD_PARAMETERS;
		break;
	}

	if (res == TEE_SUCCESS || res == TEE_ERROR_OVERFLOW) {
		res2 = copy_to_user_private(mytime, &t, sizeof(t));
		if (res2 != TEE_SUCCESS)
			res = res2;
	}

	return res;
}

TEE_Result syscall_set_ta_time(const TEE_Time *mytime)
{
	struct ts_session *s = ts_get_current_session();
	TEE_Result res = TEE_SUCCESS;
	TEE_Time t = { };

	res = copy_from_user_private(&t, mytime, sizeof(t));
	if (res != TEE_SUCCESS)
		return res;

	return tee_time_set_ta_time((const void *)&s->ctx->uuid, &t);
}
