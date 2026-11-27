/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * API of the vendored mldsa-native library as built for OP-TEE: declares
 * mldsa44_*(), mldsa65_*() and mldsa87_*() plus the MLDSA*_BYTES size
 * constants. See mldsa/mldsa_native.h for the function documentation.
 */
#ifndef __MLDSA_OPTEE_H
#define __MLDSA_OPTEE_H

#define MLD_CONFIG_FILE "mldsa_optee_config.h"

#define MLD_CONFIG_PARAMETER_SET 44
#include <mldsa_native.h>
#undef MLD_CONFIG_PARAMETER_SET
#undef MLD_H

#define MLD_CONFIG_PARAMETER_SET 65
#include <mldsa_native.h>
#undef MLD_CONFIG_PARAMETER_SET
#undef MLD_H

#define MLD_CONFIG_PARAMETER_SET 87
#include <mldsa_native.h>
#undef MLD_CONFIG_PARAMETER_SET

#endif /* __MLDSA_OPTEE_H */
