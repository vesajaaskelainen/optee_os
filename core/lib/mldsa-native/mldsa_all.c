// SPDX-License-Identifier: BSD-2-Clause
/*
 * Single translation unit building ML-DSA-44, ML-DSA-65 and ML-DSA-87 from
 * the vendored mldsa-native sources, following upstream's "monolithic
 * multilevel" build recipe. Level-independent code (FIPS 202, shared
 * helpers) is compiled once, with the first level.
 */

#define MLD_CONFIG_FILE "mldsa_optee_config.h"

/* Check our declarations against the implementation */
#include <mldsa_optee.h>
#define MLD_CHECK_APIS

#define MLD_CONFIG_MULTILEVEL_WITH_SHARED
#define MLD_CONFIG_MONOBUILD_KEEP_SHARED_HEADERS
#define MLD_CONFIG_PARAMETER_SET 44
#include "mldsa/mldsa_native.c"
#undef MLD_CONFIG_PARAMETER_SET
#undef MLD_CONFIG_MULTILEVEL_WITH_SHARED

#define MLD_CONFIG_MULTILEVEL_NO_SHARED
#define MLD_CONFIG_PARAMETER_SET 65
#include "mldsa/mldsa_native.c"
#undef MLD_CONFIG_PARAMETER_SET
#undef MLD_CONFIG_MONOBUILD_KEEP_SHARED_HEADERS

#define MLD_CONFIG_PARAMETER_SET 87
#include "mldsa/mldsa_native.c"
#undef MLD_CONFIG_PARAMETER_SET
