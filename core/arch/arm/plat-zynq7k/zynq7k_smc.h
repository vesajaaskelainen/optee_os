/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Copyright (c) 2022, Vaisala Oyj
 */

#ifndef CORE_ARCH_ARM_PLAT_ZYNQ7K_ZYNQ7K_SMC_H_
#define CORE_ARCH_ARM_PLAT_ZYNQ7K_ZYNQ7K_SMC_H_

#include <sm/optee_smc.h>

/*
 * Read PSS IDCODE (Revision, Family, Subfamily codes)
 *
 * Call register usage:
 * a0	SMC Function ID, ZYNQ7K_SMC_READ_PSS_IDCODE
 * a1-7	Not used
 *
 * Normal return register usage:
 * a0	OPTEE_SMC_RETURN_OK
 * a1	PSS_IDCODE
 * a2-3	Not used
 * a4-7	Preserved
 *
 * OPTEE_SMC_RETURN_EBADCMD on Invalid input offset:
 * a0	OPTEE_SMC_RETURN_EBADCMD
 * a1	Undefined value
 * a2-3	Not used
 * a4-7	Preserved
 */
#define ZYNQ7K_SMC_FUNCID_READ_PSS_IDCODE	0x102
#define ZYNQ7K_SMC_READ_PSS_IDCODE \
	OPTEE_SMC_CALL_VAL(OPTEE_SMC_32, OPTEE_SMC_FAST_CALL, \
			   OPTEE_SMC_OWNER_OEM, \
			   ZYNQ7K_SMC_FUNCID_READ_PSS_IDCODE)

/*
 * Read PS Version (Version ID for silicon)
 *
 * Call register usage:
 * a0	SMC Function ID, ZYNQ7K_SMC_READ_PS_REVISION
 * a1-7	Not used
 *
 * Normal return register usage:
 * a0	OPTEE_SMC_RETURN_OK
 * a1	PS_VERSION
 * a2-3	Not used
 * a4-7	Preserved
 *
 * OPTEE_SMC_RETURN_EBADCMD on Invalid input offset:
 * a0	OPTEE_SMC_RETURN_EBADCMD
 * a1	Undefined value
 * a2-3	Not used
 * a4-7	Preserved
 */
#define ZYNQ7K_SMC_FUNCID_READ_PS_REVISION	0x103
#define ZYNQ7K_SMC_READ_PS_REVISION \
	OPTEE_SMC_CALL_VAL(OPTEE_SMC_32, OPTEE_SMC_FAST_CALL, \
			   OPTEE_SMC_OWNER_OEM, \
			   ZYNQ7K_SMC_FUNCID_READ_PS_REVISION)

/*
 * Read Boot Mode (Boot mode pins)
 *
 * Call register usage:
 * a0	SMC Function ID, ZYNQ7K_SMC_READ_BOOT_MODE
 * a1-7	Not used
 *
 * Normal return register usage:
 * a0	OPTEE_SMC_RETURN_OK
 * a1	BOOT_MODE
 * a2-3	Not used
 * a4-7	Preserved
 *
 * OPTEE_SMC_RETURN_EBADCMD on Invalid input offset:
 * a0	OPTEE_SMC_RETURN_EBADCMD
 * a1	Undefined value
 * a2-3	Not used
 * a4-7	Preserved
 */
#define ZYNQ7K_SMC_FUNCID_READ_BOOT_MODE	0x104
#define ZYNQ7K_SMC_READ_BOOT_MODE \
	OPTEE_SMC_CALL_VAL(OPTEE_SMC_32, OPTEE_SMC_FAST_CALL, \
			   OPTEE_SMC_OWNER_OEM, \
			   ZYNQ7K_SMC_FUNCID_READ_BOOT_MODE)

/*
 * Read Secure Boot State (PS was booted securely)
 *
 * Call register usage:
 * a0	SMC Function ID, ZYNQ7K_SMC_READ_SECURE_STATE
 * a1-7	Not used
 *
 * Normal return register usage:
 * a0	OPTEE_SMC_RETURN_OK
 * a1	SEC_EN
 * a2-3	Not used
 * a4-7	Preserved
 *
 * OPTEE_SMC_RETURN_EBADCMD on Invalid input offset:
 * a0	OPTEE_SMC_RETURN_EBADCMD
 * a1	Undefined value
 * a2-3	Not used
 * a4-7	Preserved
 */
#define ZYNQ7K_SMC_FUNCID_READ_SECURE_STATE	0x105
#define ZYNQ7K_SMC_READ_SECURE_STATE \
	OPTEE_SMC_CALL_VAL(OPTEE_SMC_32, OPTEE_SMC_FAST_CALL, \
			   OPTEE_SMC_OWNER_OEM, \
			   ZYNQ7K_SMC_FUNCID_READ_SECURE_STATE)

/*
 * Read CPU clock frequency
 *
 * Call register usage:
 * a0	SMC Function ID, ZYNQ7K_SMC_READ_SECURE_STATE
 * a1-7	Not used
 *
 * Normal return register usage:
 * a0	OPTEE_SMC_RETURN_OK
 * a1	CPU clock frequency
 * a2-3	Not used
 * a4-7	Preserved
 *
 * OPTEE_SMC_RETURN_EBADCMD on Invalid input offset:
 * a0	OPTEE_SMC_RETURN_EBADCMD
 * a1	Undefined value
 * a2-3	Not used
 * a4-7	Preserved
 */
#define ZYNQ7K_SMC_FUNCID_READ_CPU_CLOCK_FREQUENCY	0x106
#define ZYNQ7K_SMC_READ_CPU_CLOCK_FREQUENCY \
	OPTEE_SMC_CALL_VAL(OPTEE_SMC_32, OPTEE_SMC_FAST_CALL, \
			   OPTEE_SMC_OWNER_OEM, \
			   ZYNQ7K_SMC_FUNCID_READ_CPU_CLOCK_FREQUENCY)

/* XADC SMC service */
#define ZYNQ7K_SMC_XADC_BASE	0x1000

/*
 * Read XADC registers
 *
 * Call register usage:
 * a0	SMC Function ID, ZYNQ7K_SMC_XADC_READ
 * a1	Register offset
 * a2-7	Not used
 *
 * Normal return register usage:
 * a0	OPTEE_SMC_RETURN_OK
 * a1	Value read back
 * a2-3	Not used
 * a4-7	Preserved
 *
 * OPTEE_SMC_RETURN_EBADCMD on Invalid input offset:
 * a0	OPTEE_SMC_RETURN_EBADCMD
 * a1	Undefined value
 * a2-3	Not used
 * a4-7	Preserved
 */
#define ZYNQ7K_SMC_FUNCID_XADC_READ  (ZYNQ7K_SMC_XADC_BASE + 0x0)
#define ZYNQ7K_SMC_XADC_READ \
	OPTEE_SMC_CALL_VAL(OPTEE_SMC_32, OPTEE_SMC_FAST_CALL, \
			   OPTEE_SMC_OWNER_OEM, ZYNQ7K_SMC_FUNCID_XADC_READ)

/*
 * Write XADC registers
 *
 * Call register usage:
 * a0	SMC Function ID, ZYNQ7K_SMC_XADC_WRITE
 * a1	Register offset
 * a2	Value to write
 * a3-7	Not used
 *
 * Normal return register usage:
 * a0	OPTEE_SMC_RETURN_OK
 * a1-3	Not used
 * a4-7	Preserved
 *
 * OPTEE_SMC_RETURN_EBADCMD on Invalid input offset:
 * a0	OPTEE_SMC_RETURN_EBADCMD
 * a1-3	Not used
 * a4-7	Preserved
 */
#define ZYNQ7K_SMC_FUNCID_XADC_WRITE  (ZYNQ7K_SMC_XADC_BASE + 0x1)
#define ZYNQ7K_SMC_XADC_WRITE \
	OPTEE_SMC_CALL_VAL(OPTEE_SMC_32, OPTEE_SMC_FAST_CALL, \
			   OPTEE_SMC_OWNER_OEM, ZYNQ7K_SMC_FUNCID_XADC_WRITE)

/* Pin control service */
#define ZYNQ7K_SMC_PINCTRL_BASE	0x2000

/*
 * Read pin control registers
 *
 * Call register usage:
 * a0	SMC Function ID, ZYNQ7K_SMC_PINCTRL_READ
 * a1	Register offset
 * a2-7	Not used
 *
 * Normal return register usage:
 * a0	OPTEE_SMC_RETURN_OK
 * a1	Value read back
 * a2-3	Not used
 * a4-7	Preserved
 *
 * OPTEE_SMC_RETURN_EBADCMD on Invalid input offset:
 * a0	OPTEE_SMC_RETURN_EBADCMD
 * a1	Undefined value
 * a2-3	Not used
 * a4-7	Preserved
 */
#define ZYNQ7K_SMC_FUNCID_PINCTRL_READ  (ZYNQ7K_SMC_PINCTRL_BASE + 0x0)
#define ZYNQ7K_SMC_PINCTRL_READ \
	OPTEE_SMC_CALL_VAL(OPTEE_SMC_32, OPTEE_SMC_FAST_CALL, \
			   OPTEE_SMC_OWNER_OEM, ZYNQ7K_SMC_FUNCID_PINCTRL_READ)

/*
 * Write pin control registers
 *
 * Call register usage:
 * a0	SMC Function ID, ZYNQ7K_SMC_PINCTRL_WRITE
 * a1	Register offset
 * a2	Value to write
 * a3-7	Not used
 *
 * Normal return register usage:
 * a0	OPTEE_SMC_RETURN_OK
 * a1-3	Not used
 * a4-7	Preserved
 *
 * OPTEE_SMC_RETURN_EBADCMD on Invalid input offset:
 * a0	OPTEE_SMC_RETURN_EBADCMD
 * a1-3	Not used
 * a4-7	Preserved
 */
#define ZYNQ7K_SMC_FUNCID_PINCTRL_WRITE  (ZYNQ7K_SMC_PINCTRL_BASE + 0x1)
#define ZYNQ7K_SMC_PINCTRL_WRITE \
	OPTEE_SMC_CALL_VAL(OPTEE_SMC_32, OPTEE_SMC_FAST_CALL, \
			   OPTEE_SMC_OWNER_OEM, ZYNQ7K_SMC_FUNCID_PINCTRL_WRITE)

#endif /* CORE_ARCH_ARM_PLAT_ZYNQ7K_ZYNQ7K_SMC_H_ */
