/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * API of the vendored mlkem-native library as built for OP-TEE: declares
 * mlkem512_*(), mlkem768_*() and mlkem1024_*() plus the MLKEM*_BYTES size
 * constants. See mlkem/mlkem_native.h for the function documentation.
 */
#ifndef __MLKEM_OPTEE_H
#define __MLKEM_OPTEE_H

#define MLK_CONFIG_FILE "mlkem_optee_config.h"

#define MLK_CONFIG_PARAMETER_SET 512
#include <mlkem_native.h>
#undef MLK_CONFIG_PARAMETER_SET
#undef MLK_H

#define MLK_CONFIG_PARAMETER_SET 768
#include <mlkem_native.h>
#undef MLK_CONFIG_PARAMETER_SET
#undef MLK_H

#define MLK_CONFIG_PARAMETER_SET 1024
#include <mlkem_native.h>
#undef MLK_CONFIG_PARAMETER_SET

#endif /* __MLKEM_OPTEE_H */
