// SPDX-License-Identifier: BSD-2-Clause
/*
 * Single translation unit building ML-KEM-512, ML-KEM-768 and ML-KEM-1024
 * from the vendored mlkem-native sources, following upstream's
 * "monolithic multilevel" build recipe. Level-independent code (FIPS 202,
 * shared helpers) is compiled once, with the first level.
 */

#define MLK_CONFIG_FILE "mlkem_optee_config.h"

/* Check our declarations against the implementation */
#include <mlkem_optee.h>
#define MLK_CHECK_APIS

#define MLK_CONFIG_MULTILEVEL_WITH_SHARED
#define MLK_CONFIG_MONOBUILD_KEEP_SHARED_HEADERS
#define MLK_CONFIG_PARAMETER_SET 512
#include "mlkem/mlkem_native.c"
#undef MLK_CONFIG_PARAMETER_SET
#undef MLK_CONFIG_MULTILEVEL_WITH_SHARED

#define MLK_CONFIG_MULTILEVEL_NO_SHARED
#define MLK_CONFIG_PARAMETER_SET 768
#include "mlkem/mlkem_native.c"
#undef MLK_CONFIG_PARAMETER_SET
#undef MLK_CONFIG_MONOBUILD_KEEP_SHARED_HEADERS

#define MLK_CONFIG_PARAMETER_SET 1024
#include "mlkem/mlkem_native.c"
#undef MLK_CONFIG_PARAMETER_SET
