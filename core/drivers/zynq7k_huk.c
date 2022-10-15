// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2022, Vaisala Oyj
 */

#include <assert.h>
#include <drivers/zynq7k_huk.h>
#include <io.h>
#include <kernel/tee_common_otp.h>
#include <mm/core_memprot.h>
#include <string_ext.h>
#include <tee/tee_cryp_utl.h>
#include <trace.h>
#include <utee_defines.h>

/*
 * HUK generation for Xilinx Zynq-7000 works with following logic.
 *
 * Following sources are used as HUK source:
 * - PL Device DNA (56 bits)
 * - PL FUSE_USER (32 bits)
 *
 * And HMAC operation is performed with:
 * - Secret HMAC key (256 bits)
 *
 * Combination of both PL Device DNA and PL FUSE USER provides device
 * uniqueness for the HUK generation.
 *
 * Secret HMAC key provides secret element for the operation.
 *
 * Due to limitations of the SoC its AES engine cannot be used for HUK
 * generation but Secret HMAC key (or part of it) can be embedded in encrypted
 * FPGA bitstream image to provide similar means. This Secret HMAC key can then
 * be queried from custom vendor specific IP core that is only TrustZone
 * accessible. It is recommended to hide the register value once it has been
 * consumed to protect its privacy against firmware bugs.
 *
 * HMAC operation is used to provide additional unknown secret element in
 * addition to PL FUSE USER's value. Due to this reason it is highly
 * recommended to program unique value for the FUSE_USER during device
 * manufacturing.
 *
 * All accessor's are left as __weak and must be implemented in order to
 * generate HUK.
 *
 * Advice for vendors implementing the support:
 * - Study Xilinx material on SoC's eFuses.
 * - You are free to change logic on how to generate value of HMAC key with
 *   additional sources of entropy (within tee_zynq7k_get_huk_hmac_key()).
 * - Make sure to hide sources used for HUK generation to protect against
 *   reverse engineering.
 * - Make sure HUK value stays the same for life time of the device.
 *
 */

static struct {
	uint8_t key[HW_UNIQUE_KEY_LENGTH];
	bool ready;
} huk;

__weak TEE_Result tee_zynq7k_get_device_dna(uint8_t *device_dna __unused,
					    size_t size __unused)
{
	if (size != sizeof(uint64_t))
		return TEE_ERROR_BAD_PARAMETERS;

	return TEE_ERROR_NOT_IMPLEMENTED;
}

__weak TEE_Result tee_zynq7k_get_fuse_user(uint32_t *fuse_user __unused)
{
	return TEE_ERROR_NOT_IMPLEMENTED;
}

__weak TEE_Result tee_zynq7k_get_huk_hmac_key(uint8_t *hmac_key __unused,
					      size_t size __unused)
{
	return TEE_ERROR_NOT_IMPLEMENTED;
}

TEE_Result tee_otp_get_hw_unique_key(struct tee_hw_unique_key *hwkey)
{
	uint8_t device_dna[sizeof(uint64_t)] = { 0 };
	uint32_t fuse_user = 0;
	uint8_t hmac_key[32] = { 0 };
	void *ctx = NULL;
	TEE_Result ret = TEE_ERROR_GENERIC;

	if (huk.ready)
		goto out;

	ret = tee_zynq7k_get_device_dna(device_dna, sizeof(device_dna));
	if (ret) {
		EMSG("Can't read the Device DNA");
		goto cleanup;
	}

	ret = tee_zynq7k_get_fuse_user(&fuse_user);
	if (ret) {
		EMSG("Can't read the FUSE_USER");
		goto cleanup;
	}

	ret = tee_zynq7k_get_huk_hmac_key(hmac_key, sizeof(hmac_key));
	if (ret) {
		EMSG("Can't read the HMAC key");
		goto cleanup;
	}

	ret = crypto_mac_alloc_ctx(&ctx, TEE_ALG_HMAC_SHA256);
	if (ret) {
		EMSG("Can't allocated MAC context");
		goto cleanup;
	}

	ret = crypto_mac_init(ctx, hmac_key, sizeof(hmac_key));
	if (ret) {
		EMSG("Can't initialize MAC context");
		goto cleanup;
	}

	ret = crypto_mac_update(ctx, device_dna, sizeof(device_dna));
	if (ret) {
		EMSG("Can't update MAC");
		goto cleanup;
	}

	ret = crypto_mac_update(ctx, (uint8_t *)&fuse_user, sizeof(fuse_user));
	if (ret) {
		EMSG("Can't update MAC");
		goto cleanup;
	}

	ret = crypto_mac_final(ctx, huk.key, sizeof(huk.key));
	if (ret) {
		EMSG("Can't calculate MAC");
		goto cleanup;
	}
	huk.ready = true;

	IMSG("HUK ready");

out:
	memcpy(hwkey->data, huk.key, HW_UNIQUE_KEY_LENGTH);
	ret = TEE_SUCCESS;

cleanup:
	/* Cleanup stack memory so that there are no left overs */
	memzero_explicit(hmac_key, sizeof(hmac_key));
	memzero_explicit(&fuse_user, sizeof(fuse_user));
	memzero_explicit(device_dna, sizeof(device_dna));

	crypto_mac_free_ctx(ctx);

	return ret;
}
