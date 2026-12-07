// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2026, Vaisala Oyj
 */

#include <pkcs11_ta.h>
#include <string_ext.h>
#include <tee_internal_api.h>
#include <tee_internal_api_extensions.h>
#include <util.h>

#include "attributes.h"
#include "pkcs11_attributes.h"
#include "pkcs11_helpers.h"
#include "pkcs11_token.h"
#include "processing.h"

/*
 * AES key wrap of NIST SP 800-38F: KW (RFC 3394) and KWP (RFC 5649), as
 * CKM_AES_KEY_WRAP, CKM_AES_KEY_WRAP_KWP and CKM_AES_KEY_WRAP_PKCS7 (KW
 * of the data with PKCS #7 padding to whole semiblocks) of PKCS#11 v3.2
 * section 6.16, single part only.
 *
 * The wrapping function W() and its inverse run on an AES-ECB operation
 * of the TEE. They work on a copy in TA memory: the input is read once
 * and nothing is written to the output buffer, which the client can
 * read and write, before the result is complete, as intermediate
 * values written there would let the client choose the blocks the key
 * encrypts or read unwrapped data before its integrity is checked.
 */

#define KW_SEMIBLOCK		8
#define KWP_ICV_SIZE		4

/* The default initial values of SP 800-38F sections 6.2 and 6.3 */
static const uint8_t kw_default_icv[KW_SEMIBLOCK] = {
	0xa6, 0xa6, 0xa6, 0xa6, 0xa6, 0xa6, 0xa6, 0xa6
};

static const uint8_t kwp_default_icv[KWP_ICV_SIZE] = {
	0xa6, 0x59, 0x59, 0xa6
};

/*
 * @icv: the initial value, of KW_SEMIBLOCK bytes for KW and PKCS #7,
 *	 KWP_ICV_SIZE bytes for KWP
 */
struct aes_kw_ctx {
	uint8_t icv[KW_SEMIBLOCK];
};

bool processing_is_aes_kw(enum pkcs11_mechanism_id proc_id)
{
	return proc_id == PKCS11_CKM_AES_KEY_WRAP ||
	       proc_id == PKCS11_CKM_AES_KEY_WRAP_KWP ||
	       proc_id == PKCS11_CKM_AES_KEY_WRAP_PKCS7;
}

enum pkcs11_rc tee_init_aes_kw_operation(struct active_processing *proc,
					 enum pkcs11_mechanism_id proc_id,
					 const void *params, size_t size)
{
	struct aes_kw_ctx *ctx = NULL;
	size_t icv_size = KW_SEMIBLOCK;
	const uint8_t *icv = kw_default_icv;

	if (proc_id == PKCS11_CKM_AES_KEY_WRAP_KWP) {
		icv_size = KWP_ICV_SIZE;
		icv = kwp_default_icv;
	}

	/* No parameter for the default value, else the initial value */
	if (size) {
		if (size != icv_size)
			return PKCS11_CKR_MECHANISM_PARAM_INVALID;
		icv = params;
	}

	ctx = TEE_Malloc(sizeof(*ctx), TEE_MALLOC_FILL_ZERO);
	if (!ctx)
		return PKCS11_CKR_DEVICE_MEMORY;

	TEE_MemMove(ctx->icv, icv, icv_size);
	proc->extra_ctx = ctx;

	TEE_CipherInit(proc->tee_op_handle, NULL, 0);

	return PKCS11_CKR_OK;
}

static TEE_Result aes_block(TEE_OperationHandle op, uint8_t *block)
{
	uint8_t out[TEE_AES_BLOCK_SIZE] = { };
	size_t out_size = sizeof(out);
	TEE_Result res = TEE_ERROR_GENERIC;

	res = TEE_CipherUpdate(op, block, TEE_AES_BLOCK_SIZE, out, &out_size);
	if (!res && out_size != TEE_AES_BLOCK_SIZE)
		res = TEE_ERROR_GENERIC;
	if (!res)
		TEE_MemMove(block, out, TEE_AES_BLOCK_SIZE);
	TEE_MemFill(out, 0, sizeof(out));

	return res;
}

static void xor_counter(uint8_t *a, uint64_t t)
{
	size_t n = 0;

	for (n = 0; n < KW_SEMIBLOCK; n++)
		a[KW_SEMIBLOCK - 1 - n] ^= t >> (8 * n);
}

/*
 * W() of SP 800-38F section 6.1, in place: @buf holds A and the @n
 * semiblocks R[1..n], n >= 2, and receives the n + 1 semiblocks of C.
 */
static TEE_Result kw_wrap(TEE_OperationHandle op, uint8_t *buf, size_t n)
{
	uint8_t b[TEE_AES_BLOCK_SIZE] = { };
	TEE_Result res = TEE_SUCCESS;
	uint64_t t = 0;
	size_t i = 0;
	size_t j = 0;

	TEE_MemMove(b, buf, KW_SEMIBLOCK);
	for (j = 0; j < 6 && !res; j++) {
		for (i = 1; i <= n; i++) {
			uint8_t *r = buf + i * KW_SEMIBLOCK;

			TEE_MemMove(b + KW_SEMIBLOCK, r, KW_SEMIBLOCK);
			res = aes_block(op, b);
			if (res)
				break;
			t = (uint64_t)n * j + i;
			xor_counter(b, t);
			TEE_MemMove(r, b + KW_SEMIBLOCK, KW_SEMIBLOCK);
		}
	}
	TEE_MemMove(buf, b, KW_SEMIBLOCK);
	TEE_MemFill(b, 0, sizeof(b));

	return res;
}

/* W^-1() of SP 800-38F section 6.1, in place, with @n as in kw_wrap() */
static TEE_Result kw_unwrap(TEE_OperationHandle op, uint8_t *buf, size_t n)
{
	uint8_t b[TEE_AES_BLOCK_SIZE] = { };
	TEE_Result res = TEE_SUCCESS;
	uint64_t t = 0;
	size_t i = 0;
	size_t j = 0;

	TEE_MemMove(b, buf, KW_SEMIBLOCK);
	for (j = 6; j > 0 && !res; j--) {
		for (i = n; i > 0; i--) {
			uint8_t *r = buf + i * KW_SEMIBLOCK;

			t = (uint64_t)n * (j - 1) + i;
			xor_counter(b, t);
			TEE_MemMove(b + KW_SEMIBLOCK, r, KW_SEMIBLOCK);
			res = aes_block(op, b);
			if (res)
				break;
			TEE_MemMove(r, b + KW_SEMIBLOCK, KW_SEMIBLOCK);
		}
	}
	TEE_MemMove(buf, b, KW_SEMIBLOCK);
	TEE_MemFill(b, 0, sizeof(b));

	return res;
}

static void put_be32(uint8_t *p, uint32_t v)
{
	p[0] = v >> 24;
	p[1] = v >> 16;
	p[2] = v >> 8;
	p[3] = v;
}

static uint32_t get_be32(const uint8_t *p)
{
	return (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 |
	       (uint32_t)p[2] << 8 | p[3];
}

/*
 * Size of the data once padded to semiblocks, or 0 if the mechanism
 * cannot wrap @size bytes. With @zero_pad, KW pads with zeros as
 * C_WrapKey() does (PKCS#11 v3.2 section 6.16.3), else KW takes whole
 * semiblocks only. KW wraps at least two semiblocks, KWP at least one
 * byte.
 */
static size_t padded_size(enum pkcs11_mechanism_id mech, size_t size,
			  bool zero_pad)
{
	size_t padded = 0;

	/* Keep the wrapped size within 32 bits */
	if (size > UINT32_MAX - 2 * KW_SEMIBLOCK)
		return 0;

	switch (mech) {
	case PKCS11_CKM_AES_KEY_WRAP:
		if (!zero_pad && size % KW_SEMIBLOCK)
			return 0;
		padded = ROUNDUP(size, KW_SEMIBLOCK);
		break;
	case PKCS11_CKM_AES_KEY_WRAP_KWP:
		if (!size)
			return 0;
		return ROUNDUP(size, KW_SEMIBLOCK);
	case PKCS11_CKM_AES_KEY_WRAP_PKCS7:
		/* 1 to 8 bytes of padding */
		padded = ROUNDDOWN(size, KW_SEMIBLOCK) + KW_SEMIBLOCK;
		break;
	default:
		TEE_Panic(mech);
	}

	if (padded < 2 * KW_SEMIBLOCK)
		return 0;

	return padded;
}

/*
 * Wrap @in_size bytes of @in into @out. Returns PKCS11_CKR_DATA_LEN_RANGE
 * if the mechanism cannot wrap that size; see padded_size() for
 * @zero_pad.
 */
static enum pkcs11_rc aes_kw_seal(struct active_processing *proc,
				  const void *in, size_t in_size,
				  bool zero_pad, void *out, size_t *out_size)
{
	struct aes_kw_ctx *ctx = proc->extra_ctx;
	enum pkcs11_mechanism_id mech = proc->mecha_type;
	size_t padded = padded_size(mech, in_size, zero_pad);
	enum pkcs11_rc rc = PKCS11_CKR_OK;
	TEE_Result res = TEE_ERROR_GENERIC;
	uint8_t *buf = NULL;
	size_t n = 0;

	if (!padded)
		return PKCS11_CKR_DATA_LEN_RANGE;

	if (*out_size < padded + KW_SEMIBLOCK) {
		*out_size = padded + KW_SEMIBLOCK;
		return PKCS11_CKR_BUFFER_TOO_SMALL;
	}

	buf = TEE_Malloc(padded + KW_SEMIBLOCK, TEE_MALLOC_FILL_ZERO);
	if (!buf)
		return PKCS11_CKR_DEVICE_MEMORY;

	if (mech == PKCS11_CKM_AES_KEY_WRAP_KWP) {
		TEE_MemMove(buf, ctx->icv, KWP_ICV_SIZE);
		put_be32(buf + KWP_ICV_SIZE, in_size);
	} else {
		TEE_MemMove(buf, ctx->icv, KW_SEMIBLOCK);
	}

	TEE_MemMove(buf + KW_SEMIBLOCK, in, in_size);
	if (mech == PKCS11_CKM_AES_KEY_WRAP_PKCS7)
		TEE_MemFill(buf + KW_SEMIBLOCK + in_size, padded - in_size,
			    padded - in_size);

	n = padded / KW_SEMIBLOCK;
	if (n == 1)
		/* KWP of up to 8 bytes: a single block (SP 800-38F 6.3) */
		res = aes_block(proc->tee_op_handle, buf);
	else
		res = kw_wrap(proc->tee_op_handle, buf, n);

	if (res) {
		rc = tee2pkcs_error(res);
	} else {
		TEE_MemMove(out, buf, padded + KW_SEMIBLOCK);
		*out_size = padded + KW_SEMIBLOCK;
	}

	TEE_MemFill(buf, 0, padded + KW_SEMIBLOCK);
	TEE_Free(buf);

	return rc;
}

/*
 * Unwrap @in_size bytes of @in into a new buffer of TA memory, the
 * caller to wipe and free it. Returns PKCS11_CKR_ENCRYPTED_DATA_LEN_RANGE
 * for a size the mechanism cannot have produced and
 * PKCS11_CKR_ENCRYPTED_DATA_INVALID if the integrity check fails.
 */
static enum pkcs11_rc aes_kw_open(struct active_processing *proc,
				  const void *in, size_t in_size,
				  uint8_t **out, size_t *out_size)
{
	struct aes_kw_ctx *ctx = proc->extra_ctx;
	enum pkcs11_mechanism_id mech = proc->mecha_type;
	size_t min_size = 3 * KW_SEMIBLOCK;
	TEE_Result res = TEE_ERROR_GENERIC;
	unsigned int bad = 0;
	uint8_t *buf = NULL;
	size_t plain = 0;
	uint32_t mli = 0;
	uint8_t pad = 0;
	size_t n = 0;
	size_t i = 0;

	if (mech == PKCS11_CKM_AES_KEY_WRAP_KWP)
		min_size = 2 * KW_SEMIBLOCK;
	if (in_size < min_size || in_size % KW_SEMIBLOCK)
		return PKCS11_CKR_ENCRYPTED_DATA_LEN_RANGE;

	buf = TEE_Malloc(in_size, TEE_USER_MEM_HINT_NO_FILL_ZERO);
	if (!buf)
		return PKCS11_CKR_DEVICE_MEMORY;

	TEE_MemMove(buf, in, in_size);
	n = in_size / KW_SEMIBLOCK - 1;
	plain = n * KW_SEMIBLOCK;

	if (n == 1)
		res = aes_block(proc->tee_op_handle, buf);
	else
		res = kw_unwrap(proc->tee_op_handle, buf, n);
	if (res) {
		TEE_MemFill(buf, 0, in_size);
		TEE_Free(buf);
		return tee2pkcs_error(res);
	}

	switch (mech) {
	case PKCS11_CKM_AES_KEY_WRAP:
		bad = consttime_memcmp(buf, ctx->icv, KW_SEMIBLOCK);
		break;
	case PKCS11_CKM_AES_KEY_WRAP_KWP:
		/* SP 800-38F 6.3: 8 * (n - 1) < MLI <= 8 * n, zero padding */
		bad = consttime_memcmp(buf, ctx->icv, KWP_ICV_SIZE);
		mli = get_be32(buf + KWP_ICV_SIZE);
		if (mli <= plain - KW_SEMIBLOCK || mli > plain) {
			bad = 1;
		} else {
			for (i = mli; i < plain; i++)
				bad |= buf[KW_SEMIBLOCK + i];
			plain = mli;
		}
		break;
	case PKCS11_CKM_AES_KEY_WRAP_PKCS7:
		bad = consttime_memcmp(buf, ctx->icv, KW_SEMIBLOCK);
		pad = buf[in_size - 1];
		if (!pad || pad > KW_SEMIBLOCK) {
			bad = 1;
		} else {
			for (i = plain - pad; i < plain; i++)
				bad |= buf[KW_SEMIBLOCK + i] ^ pad;
			plain -= pad;
		}
		break;
	default:
		TEE_Panic(mech);
	}

	if (bad) {
		TEE_MemFill(buf, 0, in_size);
		TEE_Free(buf);
		return PKCS11_CKR_ENCRYPTED_DATA_INVALID;
	}

	TEE_MemMove(buf, buf + KW_SEMIBLOCK, plain);
	TEE_MemFill(buf + plain, 0, in_size - plain);
	*out = buf;
	*out_size = plain;

	return PKCS11_CKR_OK;
}

enum pkcs11_rc step_aes_kw_operation(struct active_processing *proc,
				     enum processing_func function,
				     const void *in, size_t in_size,
				     void *out, size_t *out_size)
{
	enum pkcs11_rc rc = PKCS11_CKR_OK;
	uint8_t *buf = NULL;
	size_t size = 0;

	if (in_size && !in)
		return PKCS11_CKR_ARGUMENTS_BAD;

	switch (function) {
	case PKCS11_FUNCTION_ENCRYPT:
		return aes_kw_seal(proc, in, in_size, false, out, out_size);
	case PKCS11_FUNCTION_DECRYPT:
		rc = aes_kw_open(proc, in, in_size, &buf, &size);
		if (rc)
			return rc;

		if (*out_size < size)
			rc = PKCS11_CKR_BUFFER_TOO_SMALL;
		else
			TEE_MemMove(out, buf, size);
		*out_size = size;

		TEE_MemFill(buf, 0, size);
		TEE_Free(buf);
		return rc;
	default:
		TEE_Panic(function);
	}

	return PKCS11_CKR_GENERAL_ERROR;
}

enum pkcs11_rc wrap_data_by_aes_kw(struct active_processing *proc,
				   const void *data, uint32_t data_sz,
				   void *out_buf, uint32_t *out_sz)
{
	enum pkcs11_rc rc = PKCS11_CKR_OK;
	size_t size = *out_sz;

	rc = aes_kw_seal(proc, data, data_sz, true, out_buf, &size);
	if (rc == PKCS11_CKR_DATA_LEN_RANGE)
		return PKCS11_CKR_KEY_SIZE_RANGE;
	if (!rc || rc == PKCS11_CKR_BUFFER_TOO_SMALL)
		*out_sz = size;

	return rc;
}

enum pkcs11_rc unwrap_key_by_aes_kw(struct active_processing *proc,
				    const void *data, uint32_t data_sz,
				    void **out_buf, uint32_t *out_sz)
{
	enum pkcs11_rc rc = PKCS11_CKR_OK;
	uint8_t *buf = NULL;
	size_t size = 0;

	rc = aes_kw_open(proc, data, data_sz, &buf, &size);
	if (rc == PKCS11_CKR_ENCRYPTED_DATA_LEN_RANGE)
		return PKCS11_CKR_WRAPPED_KEY_LEN_RANGE;
	if (rc == PKCS11_CKR_ENCRYPTED_DATA_INVALID)
		return PKCS11_CKR_WRAPPED_KEY_INVALID;
	if (rc)
		return rc;

	*out_buf = buf;
	*out_sz = size;

	return PKCS11_CKR_OK;
}

/*
 * Length of the outer DER SEQUENCE at @data, or 0 if there is none in
 * @size bytes
 */
static size_t der_sequence_size(const uint8_t *data, size_t size)
{
	size_t hdr = 2;
	size_t len = 0;
	size_t n = 0;

	if (size < hdr || data[0] != 0x30)
		return 0;

	if (data[1] < 0x80) {
		len = data[1];
	} else {
		n = data[1] & 0x7f;
		if (!n || n > sizeof(uint32_t) || size < hdr + n)
			return 0;
		for (len = 0; n; n--, hdr++)
			len = len << 8 | data[hdr];
	}

	if (len > size - hdr)
		return 0;

	return hdr + len;
}

/*
 * CKM_AES_KEY_WRAP pads a key with zeros up to a semiblock. PKCS#11
 * v3.2 section 6.16.3: a secret key is truncated to the CKA_VALUE_LEN
 * of the template, which must not cut more than 7 bytes, else kept
 * whole; a private key is the length of its encoding. The bytes cut off
 * must be zeros.
 */
enum pkcs11_rc aes_kw_unwrapped_key_size(struct obj_attrs *head,
					 const void *data, uint32_t *size)
{
	const uint8_t *p = data;
	unsigned int bad = 0;
	uint32_t len = 0;
	enum pkcs11_rc rc = PKCS11_CKR_OK;
	uint32_t i = 0;

	switch (get_class(head)) {
	case PKCS11_CKO_SECRET_KEY:
		rc = get_u32_attribute(head, PKCS11_CKA_VALUE_LEN, &len);
		if (rc == PKCS11_RV_NOT_FOUND || (!rc && !len))
			return PKCS11_CKR_OK;
		if (rc)
			return rc;
		if (len > *size || *size - len >= KW_SEMIBLOCK)
			return PKCS11_CKR_TEMPLATE_INCONSISTENT;
		break;
	case PKCS11_CKO_PRIVATE_KEY:
		len = der_sequence_size(p, *size);
		if (!len || *size - len >= KW_SEMIBLOCK)
			return PKCS11_CKR_WRAPPED_KEY_INVALID;
		break;
	default:
		return PKCS11_CKR_OK;
	}

	for (i = len; i < *size; i++)
		bad |= p[i];
	if (bad)
		return PKCS11_CKR_WRAPPED_KEY_INVALID;

	*size = len;

	return PKCS11_CKR_OK;
}
