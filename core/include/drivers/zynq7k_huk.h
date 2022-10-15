/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Copyright (C) 2022, Vaisala Oyj
 */

#ifndef __DRIVERS_ZYNQ7K_HUK_H__
#define __DRIVERS_ZYNQ7K_HUK_H__

#include <tee_api_types.h>

/*
 * Query Device DNA from the device
 *
 * Note: configured as weak so that it can be replaced with implementation to
 * get read only PL Device DNA from FPGA array. This would need custom IP core
 * for access.
 *
 * Xilinx Zynq-7000 has PL Device DNA containing 57 bits.
 *
 * "Device DNA is composed of bits 63 to 7 of the 64-bit FUSE_DNA value."
 *
 * Please check Xilinx documentation about Device DNA when taking the feature
 * in use.
 *
 * Note: it is recommended to use also FUSE_USER for additional uniqueness.
 *
 * Note: Extra Device DNA bits should be filled with zero.
 *
 * @device_dna: Memory buffer to receive value of Device DNA
 * @size: length of device_dna buffer (requires buffer of 8 bytes)
 * Return a TEE_Result compliant status
 */
TEE_Result tee_zynq7k_get_device_dna(uint8_t *device_dna, size_t size);

/*
 * Query FUSE_USER value from the device
 *
 * Note: configured as weak so that it can be replaced with implementation to
 * get read only FUSE_USER from FPGA array. This would need custom IP core
 * for access.
 *
 * Xilinx Zynq-7000 has PL FUSE_USER containing 32 bits.
 *
 * @fuse_user: Variable to receive FUSE_USER value.
 * Return a TEE_Result compliant status
 */
TEE_Result tee_zynq7k_get_fuse_user(uint32_t *fuse_user);

/*
 * Query HUK HMAC key value from the device
 *
 * Note: configured as weak so that it can be replaced with implementation to
 * resolve HUK HMAC key. If using (encrypted) FPGA this would need custom IP
 * core for access.
 *
 * @hmac_key: Memory buffer to receive value of HUK HMAC key
 * @size: length of hmac_key buffer (requires buffer of 32 bytes)
 * Return a TEE_Result compliant status
 */
TEE_Result tee_zynq7k_get_huk_hmac_key(uint8_t *hmac_key, size_t size);

#endif /* __DRIVERS_ZYNQ7K_HUK_H__ */
