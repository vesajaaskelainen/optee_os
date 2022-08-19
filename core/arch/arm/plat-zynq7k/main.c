// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (C) 2015 Freescale Semiconductor, Inc.
 * All rights reserved.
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

#include <arm32.h>
#include <console.h>
#include <drivers/cdns_uart.h>
#include <drivers/gic.h>
#include <io.h>
#include <kernel/boot.h>
#include <kernel/misc.h>
#include <kernel/panic.h>
#include <kernel/tz_ssvce_pl310.h>
#include <mm/core_mmu.h>
#include <mm/core_memprot.h>
#include <platform_config.h>
#include <platform_smc.h>
#include <sm/sm.h>
#include <stdint.h>
#if defined(CFG_ZYNQ7K_LEGACY_PLATFORM_SMC)
#include <tee/entry_fast.h>
#endif
#include <zynq7k_smc.h>

static struct cdns_uart_data console_data;

register_phys_mem_pgdir(MEM_AREA_IO_NSEC, CONSOLE_UART_BASE,
			CORE_MMU_PGDIR_SIZE);
register_phys_mem_pgdir(MEM_AREA_IO_SEC, GIC_BASE, CORE_MMU_PGDIR_SIZE);
register_phys_mem_pgdir(MEM_AREA_IO_SEC, PL310_BASE, CORE_MMU_PGDIR_SIZE);
register_phys_mem_pgdir(MEM_AREA_IO_SEC, SLCR_BASE, CORE_MMU_PGDIR_SIZE);
register_phys_mem_pgdir(MEM_AREA_IO_SEC, DEVCFG_BASE, CORE_MMU_PGDIR_SIZE);
register_phys_mem_pgdir(MEM_AREA_IO_SEC, GPV_TRUSTZONE_BASE,
			CORE_MMU_PGDIR_SIZE);

static void remap_address_space(void)
{
	/* Re-map OCM memory to high and use low for DDR */
	/* Ref: 29.4.1 Changing Address Mapping */

	/* 1. Complete all outstanding transactions */
	dsb();
	isb();

	/* Note: Code is executed in higher DDR memory so there should be no
	 * problems with caches
	 */

	/* 5. Unlock SLCR register access */
	io_write32(SLCR_UNLOCK, SLCR_UNLOCK_MAGIC);

	/* 6. Map ALL OCM memory to high addresses */
	io_setbits32(SLCR_OCM_CFG, 0xF);

	/* 7. Re-lock SLCR register access */
	io_write32(SLCR_LOCK, SLCR_LOCK_MAGIC);

	/* 8. Configure mpcore.Filtering_Start_Address_Register to show DDR at
	 * low addresses
	 */
	io_write32(SCU_BASE + SCU_FILT_SA, 0);

	/* 9. Configure mpcore.Filtering_End_Address_Register to default value
	 */
	io_write32(SCU_BASE + SCU_FILT_EA, 0xFFE00000);

	/* 10. Enable address filtering */
	io_setbits32(SCU_BASE + SCU_CTRL, SCU_CTRL_ADDRESS_FILTERING_ENABLE);

	/* 11. Ensure that the access has completed to the SLCR by issuing a
	 * data memory barrier
	 */
	dmb();
}

void plat_primary_init_early(void)
{
	/* primary core */
	remap_address_space();

#if defined(CFG_BOOT_SECONDARY_REQUEST)
	/* set secondary entry address and release core */
	io_write32(SECONDARY_ENTRY_DROP, TEE_LOAD_ADDR);
	dsb();
	sev();
#endif

	/* Unlock devcfg registers */
	/* Note: There is no lock as access is needed during normal usage */
	io_write32(DEVCFG_UNLOCK, DEVCFG_UNLOCK_MAGIC);

	/* SCU config */
	io_write32(SCU_BASE + SCU_INV_SEC, SCU_INV_CTRL_INIT);
	io_write32(SCU_BASE + SCU_SAC, SCU_SAC_CTRL_INIT);
	io_write32(SCU_BASE + SCU_NSAC, SCU_NSAC_CTRL_INIT);

	/* SCU enable */
	io_setbits32(SCU_BASE + SCU_CTRL, SCU_CTRL_SCU_ENABLE);

	/* NS Access control */
	io_write32(SECURITY2_SDIO0, ACCESS_BITS_ALL);
	io_write32(SECURITY3_SDIO1, ACCESS_BITS_ALL);
	io_write32(SECURITY4_QSPI, ACCESS_BITS_ALL);
	io_write32(SECURITY6_APB_SLAVES, ACCESS_BITS_ALL);

	/* Unlock SLCR register access */
	io_write32(SLCR_UNLOCK, SLCR_UNLOCK_MAGIC);

	/* Note: high 64 MiBs of DDR is firewalled only for OP-TEE */
	io_write32(SLCR_TZ_DDR_RAM, GENMASK_32(14, 0));

	/* Use last 4 KiB of OCM for non-secure access (SCMI buffer) */
	io_write32(SLCR_TZ_OCM_RAM0, 0);
	(void)io_read32(SLCR_TZ_OCM_RAM0);
	io_write32(SLCR_TZ_OCM_RAM1, BIT(31));
	(void)io_read32(SLCR_TZ_OCM_RAM1);

	/* Reset DMAC so that we can update its TrustZone configuration */
	io_write32(DMAC_RST_CTRL_REG, DMAC_RST_CTRL_DMAC_RST);

	/* Make sure that reset control is written in SLCR */
	dmb();

	io_write32(SLCR_TZ_DMA_NS, 0x1);
	io_write32(SLCR_TZ_DMA_IRQ_NS, 0xFFFF);
	io_write32(SLCR_TZ_DMA_PERIPH_NS, 0xF);

	/* Make sure that new configs are written in SLCR */
	dmb();

	/* Now de-assert DMAC's reset with new config */
	io_write32(DMAC_RST_CTRL_REG, 0);
	dmb();

	/* Configure all GEM, SDIO and USB peripherals as non-secure */
	io_write32(SLCR_TZ_GEM, 0x3);
	io_write32(SLCR_TZ_SDIO, 0x3);
	io_write32(SLCR_TZ_USB, 0x3);

	/* Configure PS interconnect's DDR port QoS */

	/* Set source as DDR_URGENT register */
	io_write32(SLCR_DDR_URGENT_SEL, 0x0);

	/* Enable write priority for ports S2 & S3 */
	io_write32(SLCR_DDR_URGENT, 0x0C);

	/*
	 * Configure access for peripherals synthesized in FPGA side through:
	 *
	 * - M_AXI_GP0
	 * - M_AXI_GP1
	 */
	io_write32(SECURITY_GP0_AXI_REG, SECURITY_GPX_AXI_NS_ENABLE);
	io_write32(SECURITY_GP1_AXI_REG, SECURITY_GPX_AXI_NS_ENABLE);

	/* Enable non-secure access for DDRC and TTC1 */
	io_write32(SECURITY_APB_REG, SECURITY_APB_DDRC_NS |
				     SECURITY_APB_TTC1_NS);

	/* Lock SLCR register access */
	io_write32(SLCR_LOCK, SLCR_LOCK_MAGIC);

	dmb();
}

void plat_console_init(void)
{
	cdns_uart_init(&console_data, CONSOLE_UART_BASE, 0, 0);
	register_serial_console(&console_data.chip);
}

vaddr_t pl310_base(void)
{
	static void *va;

	if (cpu_mmu_enabled()) {
		if (!va)
			va = phys_to_virt(PL310_BASE, MEM_AREA_IO_SEC, 1);
		return (vaddr_t)va;
	}
	return PL310_BASE;
}

void arm_cl2_config(vaddr_t pl310_base)
{
	/* Disable PL310 */
	io_write32(pl310_base + PL310_CTRL, 0);

	/*
	 * Xilinx AR#54190 recommends setting L2C RAM in SLCR
	 * to 0x00020202 for proper cache operations.
	 */
	io_write32(SLCR_L2C_RAM, SLCR_L2C_RAM_VALUE);

	io_write32(pl310_base + PL310_TAG_RAM_CTRL, PL310_TAG_RAM_CTRL_INIT);
	io_write32(pl310_base + PL310_DATA_RAM_CTRL, PL310_DATA_RAM_CTRL_INIT);
	io_write32(pl310_base + PL310_AUX_CTRL, PL310_AUX_CTRL_INIT);
	io_write32(pl310_base + PL310_PREFETCH_CTRL, PL310_PREFETCH_CTRL_INIT);
	io_write32(pl310_base + PL310_POWER_CTRL, PL310_POWER_CTRL_INIT);

	/* invalidate all cache ways */
	arm_cl2_invbyway(pl310_base);
}

void arm_cl2_enable(vaddr_t pl310_base)
{
	uint32_t val;

	/* Enable PL310 ctrl -> only set lsb bit */
	io_write32(pl310_base + PL310_CTRL, 1);

	/* if L2 FLZW enable, enable in L1 */
	val = io_read32(pl310_base + PL310_AUX_CTRL);
	if (val & 1)
		write_actlr(read_actlr() | (1 << 3));
}

void boot_primary_init_intc(void)
{
	gic_init(GIC_BASE + GICC_OFFSET, GIC_BASE + GICD_OFFSET);
}

void boot_secondary_init_intc(void)
{
	gic_init_per_cpu();
}

static vaddr_t slcr_get_base(void)
{
	static vaddr_t slcr_base;

	if (!slcr_base)
		slcr_base = (vaddr_t)phys_to_virt(SLCR_BASE, MEM_AREA_IO_SEC,
						  SLCR_SIZE);

	return slcr_base;
}

static vaddr_t devcfg_get_base(void)
{
	static vaddr_t devcfg_base;

	if (!devcfg_base)
		devcfg_base = (vaddr_t)phys_to_virt(DEVCFG_BASE,
						    MEM_AREA_IO_SEC,
						    DEVCFG_SIZE);

	return devcfg_base;
}

#if defined(CFG_ZYNQ7K_LEGACY_PLATFORM_SMC)
static vaddr_t slcr_access_range[] = {
	0x004, 0x008,	/* lock, unlock */
	0x100, 0x1FF,	/* PLL */
	0x200, 0x2FF,	/* Reset */
	0xA00, 0xAFF	/* L2C */
};

static uint32_t write_slcr(uint32_t addr, uint32_t val)
{
	uint32_t i;

	for (i = 0; i < ARRAY_SIZE(slcr_access_range); i += 2) {
		if (addr >= slcr_access_range[i] &&
		    addr <= slcr_access_range[i+1]) {
			static vaddr_t va;

			if (!va)
				va = (vaddr_t)phys_to_virt(SLCR_BASE,
							   MEM_AREA_IO_SEC,
							   addr +
							   sizeof(uint32_t));
			io_write32(va + addr, val);
			return OPTEE_SMC_RETURN_OK;
		}
	}
	return OPTEE_SMC_RETURN_EBADADDR;
}

static uint32_t read_slcr(uint32_t addr, uint32_t *val)
{
	uint32_t i;

	for (i = 0; i < ARRAY_SIZE(slcr_access_range); i += 2) {
		if (addr >= slcr_access_range[i] &&
		    addr <= slcr_access_range[i+1]) {
			static vaddr_t va;

			if (!va)
				va = (vaddr_t)phys_to_virt(SLCR_BASE,
							   MEM_AREA_IO_SEC,
							   addr +
							   sizeof(uint32_t));
			*val = io_read32(va + addr);
			return OPTEE_SMC_RETURN_OK;
		}
	}
	return OPTEE_SMC_RETURN_EBADADDR;
}

/* Overriding the default __weak tee_entry_fast() */
void tee_entry_fast(struct thread_smc_args *args)
{
	switch (args->a0) {
	case ZYNQ7K_SMC_SLCR_WRITE:
		args->a0 = write_slcr(args->a1, args->a2);
		break;
	case ZYNQ7K_SMC_SLCR_READ:
		args->a0 = read_slcr(args->a1, &args->a2);
		break;
	default:
		__tee_entry_fast(args);
		break;
	}
}
#else
static uint32_t read_pss_idcode(uint32_t *val)
{
	vaddr_t slcr_base = slcr_get_base();

	*val = io_read32(slcr_base + PSS_IDCODE_OFFSET);

	return OPTEE_SMC_RETURN_OK;
}

static uint32_t read_ps_revision(uint32_t *val)
{
	vaddr_t devcfg_base = devcfg_get_base();
	uint32_t mctrl = 0;

	mctrl = io_read32(devcfg_base + DEVCFG_MCTRL_OFFSET);

	*val = (mctrl & DEVCFG_MCTRL_PS_VERSION_MASK) >>
	       DEVCFG_MCTRL_PS_VERSION_SHIFT;

	return OPTEE_SMC_RETURN_OK;
}

static uint32_t read_boot_mode(uint32_t *val)
{
	vaddr_t slcr_base = slcr_get_base();
	uint32_t boot_mode = 0;

	boot_mode = io_read32(slcr_base + BOOT_MODE_OFFSET);
	*val = (boot_mode & BOOT_MODE_BOOT_MODE_MASK) >>
	       BOOT_MODE_BOOT_MODE_SHIFT;

	return OPTEE_SMC_RETURN_OK;
}

static uint32_t read_secure_state(uint32_t *val)
{
	vaddr_t devcfg_base = devcfg_get_base();
	uint32_t ctrl = 0;

	ctrl = io_read32(devcfg_base + DEVCFG_CTRL_OFFSET);

	*val = !!(ctrl & DEVCFG_CTRL_SEC_EN);

	return OPTEE_SMC_RETURN_OK;
}

static uint32_t read_cpu_clock_frequency(uint32_t *val)
{
	*val = plat_get_freq();

	return OPTEE_SMC_RETURN_OK;
}

static bool is_valid_xadc_register(uint32_t addr)
{
	switch (addr) {
	case XADCIF_CFG_OFFSET:
	case XADCIF_INT_STS_OFFSET:
	case XADCIF_INT_MASK_OFFSET:
	case XADCIF_MSTS_OFFSET:
	case XADCIF_CMDFIFO_OFFSET:
	case XADCIF_RDFIFO_OFFSET:
	case XADCIF_MCTL_OFFSET:
		return true;

	default:
		return false;
	}
}

static uint32_t read_xadc(uint32_t addr, uint32_t *val)
{
	vaddr_t devcfg_base = devcfg_get_base();

	if (!is_valid_xadc_register(addr))
		return OPTEE_SMC_RETURN_EBADADDR;

	*val = io_read32(devcfg_base + XADCIF_BASE_OFFSET + addr);

	return OPTEE_SMC_RETURN_OK;
}

static uint32_t write_xadc(uint32_t addr, uint32_t val)
{
	vaddr_t devcfg_base = devcfg_get_base();

	if (!is_valid_xadc_register(addr))
		return OPTEE_SMC_RETURN_EBADADDR;

	io_write32(devcfg_base + XADCIF_BASE_OFFSET + addr, val);

	return OPTEE_SMC_RETURN_OK;
}

static bool is_valid_pinctrl_register(uint32_t addr)
{
	switch (addr) {
	case PINCTRL_MIO_PIN_OFFSET(0) ...
	     PINCTRL_MIO_PIN_OFFSET(PINCTRL_MIO_PIN_COUNT - 1):
		return (addr & (sizeof(uint32_t) - 1)) == 0;
	case PINCTRL_MIO_LOOPBACK_OFFSET:
	case PINCTRL_MIO_MST_TRI0_OFFSET:
	case PINCTRL_MIO_MST_TRI1_OFFSET:
	case PINCTRL_SD0_WP_CD_SEL_OFFSET:
	case PINCTRL_SD1_WP_CD_SEL_OFFSET:
		return true;

	default:
		return false;
	}
}

static uint32_t read_pinctrl(uint32_t addr, uint32_t *val)
{
	vaddr_t slcr_base = slcr_get_base();

	if (!is_valid_pinctrl_register(addr))
		return OPTEE_SMC_RETURN_EBADADDR;

	*val = io_read32(slcr_base + PINCTRL_BASE_OFFSET + addr);

	return OPTEE_SMC_RETURN_OK;
}

static uint32_t write_pinctrl(uint32_t addr, uint32_t val)
{
	vaddr_t slcr_base = slcr_get_base();

	if (!is_valid_pinctrl_register(addr))
		return OPTEE_SMC_RETURN_EBADADDR;

	/* Unlock SLCR register access */
	io_write32(slcr_base + SLCR_UNLOCK_OFFSET, SLCR_UNLOCK_MAGIC);

	io_write32(slcr_base + PINCTRL_BASE_OFFSET + addr, val);

	/* Lock SLCR register access */
	io_write32(slcr_base + SLCR_LOCK_OFFSET, SLCR_LOCK_MAGIC);

	return OPTEE_SMC_RETURN_OK;
}

static enum sm_handler_ret oem_service(struct sm_ctx *ctx __unused,
				       struct thread_smc_args *args)
{
	switch (OPTEE_SMC_FUNC_NUM(args->a0)) {
	case ZYNQ7K_SMC_FUNCID_READ_PSS_IDCODE:
		args->a0 = read_pss_idcode(&args->a1);
		break;
	case ZYNQ7K_SMC_FUNCID_READ_PS_REVISION:
		args->a0 = read_ps_revision(&args->a1);
		break;
	case ZYNQ7K_SMC_FUNCID_READ_BOOT_MODE:
		args->a0 = read_boot_mode(&args->a1);
		break;
	case ZYNQ7K_SMC_FUNCID_READ_SECURE_STATE:
		args->a0 = read_secure_state(&args->a1);
		break;
	case ZYNQ7K_SMC_FUNCID_READ_CPU_CLOCK_FREQUENCY:
		args->a0 = read_cpu_clock_frequency(&args->a1);
		break;
	case ZYNQ7K_SMC_FUNCID_XADC_READ:
		args->a0 = read_xadc(args->a1, &args->a1);
		break;
	case ZYNQ7K_SMC_FUNCID_XADC_WRITE:
		args->a0 = write_xadc(args->a1, args->a2);
		break;
	case ZYNQ7K_SMC_FUNCID_PINCTRL_READ:
		args->a0 = read_pinctrl(args->a1, &args->a1);
		break;
	case ZYNQ7K_SMC_FUNCID_PINCTRL_WRITE:
		args->a0 = write_pinctrl(args->a1, args->a2);
		break;
	default:
		return SM_HANDLER_PENDING_SMC;
	}

	return SM_HANDLER_SMC_HANDLED;
}

enum sm_handler_ret sm_platform_handler(struct sm_ctx *ctx)
{
	struct thread_smc_args *args = (void *)&ctx->nsec.r0;

	if (!OPTEE_SMC_IS_FAST_CALL(args->a0))
		return SM_HANDLER_PENDING_SMC;

	switch (OPTEE_SMC_OWNER_NUM(args->a0)) {
	case OPTEE_SMC_OWNER_OEM:
		return oem_service(ctx, args);
	default:
		return SM_HANDLER_PENDING_SMC;
	}
}
#endif
