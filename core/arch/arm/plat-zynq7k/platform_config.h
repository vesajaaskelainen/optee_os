/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Copyright (c) 2016, Wind River Systems.
 * All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions are met:
 *
 * 1. Redistributions of source code must retain the above copyright notice,
 * this list of conditions and the following disclaimer.
 *
 * 2. Redistributions in binary form must reproduce the above copyright notice,
 * this list of conditions and the following disclaimer in the documentation
 * and/or other materials provided with the distribution.
 *
 * THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS"
 * AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
 * IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
 * ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE
 * LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR
 * CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF
 * SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
 * INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN
 * CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE)
 * ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
 * POSSIBILITY OF SUCH DAMAGE.
 */

#ifndef PLATFORM_CONFIG_H
#define PLATFORM_CONFIG_H

#include <mm/generic_ram_layout.h>

#define STACK_ALIGNMENT			64

/* For Zynq7000 board */

#define SCU_BASE			0xF8F00000
#define PL310_BASE			0xF8F02000
#define GIC_BASE			0xF8F00000
#define GICC_OFFSET			0x100
#define GICD_OFFSET			0x1000
#define GIC_CPU_BASE			(GIC_BASE + GICC_OFFSET)
#define GIC_DIST_BASE			(GIC_BASE + GICD_OFFSET)

#define SLCR_BASE			0xF8000000
#define SLCR_LOCK			0xF8000004
#define SLCR_UNLOCK			0xF8000008
#define SLCR_TZ_DDR_RAM			0xF8000430
#define SLCR_TZ_DMA_NS			0xF8000440
#define SLCR_TZ_DMA_IRQ_NS		0xF8000444
#define SLCR_TZ_DMA_PERIPH_NS		0xF8000448
#define SLCR_TZ_GEM			0xF8000450
#define SLCR_TZ_SDIO			0xF8000454
#define SLCR_TZ_USB			0xF8000458
#define SLCR_DDR_URGENT			0xF8000600
#define SLCR_DDR_URGENT_SEL		0xF800061C
#define SLCR_OCM_CFG			0xF8000910
#define SLCR_L2C_RAM			0xF8000A1C

#define DMAC_RST_CTRL_OFFSET		0x20C
#define DMAC_RST_CTRL_REG		(SLCR_BASE + DMAC_RST_CTRL_OFFSET)
#define DMAC_RST_CTRL_DMAC_RST		BIT(0)

#define BOOT_MODE_OFFSET		0x25C
#define BOOT_MODE_REG			(SLCR_BASE + BOOT_MODE_OFFSET)
#define BOOT_MODE_BOOT_MODE_SHIFT	0
#define BOOT_MODE_BOOT_MODE_MASK	GENMASK_32(3, 0)

#define PSS_IDCODE_OFFSET		0x530
#define PSS_IDCODE_REG			(SLCR_BASE + PSS_IDCODE_OFFSET)

#define SLCR_LOCK_MAGIC			0x0000767B
#define SLCR_UNLOCK_MAGIC		0x0000DF0D

#define SLCR_SIZE			0x1000

#define DEVCFG_BASE			0xF8007000

#define DEVCFG_CTRL_OFFSET		0x0
#define DEVCFG_CTRL_REG			(DEVCFG_BASE + DEVCFG_CTRL_OFFSET)
#define DEVCFG_CTRL_SEC_EN		BIT(7)

#define DEVCFG_MCTRL_OFFSET		0x80
#define DEVCFG_MCTRL_REG		(DEVCFG_BASE + DEVCFG_MCTRL_OFFSET)
#define DEVCFG_MCTRL_PS_VERSION_SHIFT	28
#define DEVCFG_MCTRL_PS_VERSION_MASK	GENMASK_32(31, 28)

#define DEVCFG_UNLOCK			0xF8007034

#define DEVCFG_UNLOCK_MAGIC		0x757BDF0D

#define DEVCFG_SIZE			0x1000

#define GPV_TRUSTZONE_BASE		0xF8900000
#define SECURITY_GP0_AXI_OFFSET		0x1C
#define SECURITY_GP0_AXI_REG		(GPV_TRUSTZONE_BASE + \
					 SECURITY_GP0_AXI_OFFSET)
#define SECURITY_GP1_AXI_OFFSET		0x20
#define SECURITY_GP1_AXI_REG		(GPV_TRUSTZONE_BASE + \
					 SECURITY_GP1_AXI_OFFSET)
#define SECURITY_GPX_AXI_NS_ENABLE	BIT(0)

#define SECURITY_APB_OFFSET		0x28
#define SECURITY_APB_REG		(GPV_TRUSTZONE_BASE + \
					 SECURITY_APB_OFFSET)
#define SECURITY_APB_DDRC_NS		BIT(5)
#define SECURITY_APB_TTC1_NS		BIT(4)
#define SECURITY_APB_AFI3_NS		BIT(3)
#define SECURITY_APB_AFI2_NS		BIT(2)
#define SECURITY_APB_AFI1_NS		BIT(1)
#define SECURITY_APB_AFI0_NS		BIT(0)

#define SECURITY2_SDIO0			0xE0200008
#define SECURITY3_SDIO1			0xE020000C
#define SECURITY4_QSPI			0xE0200010
#define SECURITY6_APB_SLAVES		0xE0200018

#define UART0_BASE			0xE0000000
#define UART1_BASE			0xE0001000

#define CONSOLE_UART_BASE		UART1_BASE

/*
 * PL310 TAG RAM Control Register
 *
 * bit[10:8]:1 - 2 cycle of write accesses latency
 * bit[6:4]:1 - 2 cycle of read accesses latency
 * bit[2:0]:1 - 2 cycle of setup latency
 */
#ifndef PL310_TAG_RAM_CTRL_INIT
#define PL310_TAG_RAM_CTRL_INIT		0x00000111
#endif

/*
 * PL310 DATA RAM Control Register
 *
 * bit[10:8]:2 - 3 cycle of write accesses latency
 * bit[6:4]:2 - 3 cycle of read accesses latency
 * bit[2:0]:2 - 3 cycle of setup latency
 */
#ifndef PL310_DATA_RAM_CTRL_INIT
#define PL310_DATA_RAM_CTRL_INIT	0x00000222
#endif

/*
 * PL310 Auxiliary Control Register
 *
 * I/Dcache prefetch enabled (bit29:28=2b11)
 * NS can access interrupts (bit27=1)
 * NS can lockown cache lines (bit26=1)
 * Pseudo-random replacement policy (bit25=0)
 * Force write allocated (default)
 * Shared attribute internally ignored (bit22=1, bit13=0)
 * Parity disabled (bit21=0)
 * Event monitor disabled (bit20=0)
 * Platform fmavor specific way config:
 * - 64kb way size (bit19:17=3b011)
 * - 8-way associciativity (bit16=0)
 * Store buffer device limitation enabled (bit11=1)
 * Cacheable accesses have high prio (bit10=0)
 * Full Line Zero (FLZ) disabled (bit0=0)
 */
#ifndef PL310_AUX_CTRL_INIT
#define PL310_AUX_CTRL_INIT		0x3C460800
#endif

/*
 * PL310 Prefetch Control Register
 *
 * Double linefill disabled (bit30=0)
 * I/D prefetch enabled (bit29:28=2b11)
 * Prefetch drop enabled (bit24=1)
 * Incr double linefill disable (bit23=0)
 * Prefetch offset = 7 (bit4:0)
 */
#define PL310_PREFETCH_CTRL_INIT	0x31000007

/*
 * PL310 Power Register
 *
 * Dynamic clock gating enabled
 * Standby mode enabled
 */
#define PL310_POWER_CTRL_INIT		0x00000003

/*
 * SCU Invalidate Register
 *
 * Invalidate all registers
 */
#define SCU_INV_CTRL_INIT		0xFFFFFFFF

/*
 * SCU Access Register
 * - both secure CPU access SCU
 */
#define SCU_SAC_CTRL_INIT		0x0000000F

/*
 * SCU NonSecure Access Register
 * - both nonsec cpu access SCU, private and global timer
 */
#define SCU_NSAC_CTRL_INIT		0x00000FFF

/* all bit enabled in access control register */
#define ACCESS_BITS_ALL			0xFFFFFFFF

/* recommended value for setting the L2C_RAM register */
#define SLCR_L2C_RAM_VALUE		0x00020202

/* place in OCRAM to write secondary entry to */
#define SECONDARY_ENTRY_DROP		0xFFFFFFF0

#endif /*PLATFORM_CONFIG_H*/
