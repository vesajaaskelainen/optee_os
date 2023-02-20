// SPDX-License-Identifier: (BSD-3-Clause OR GPL-2.0+)
/*
 * Copyright (C) 2022, Vaisala Oyj
 *
 * Based on clk-stm32mp15.c:
 * Copyright (C) 2018-2019, STMicroelectronics
 */

#include <assert.h>
#include <config.h>
#include <drivers/clk.h>
#include <drivers/clk_dt.h>
#include <drivers/zynq7k-clk.h>
#include <initcall.h>
#include <io.h>
#include <keep.h>
#include <kernel/dt.h>
#include <kernel/boot.h>
#include <kernel/panic.h>
#include <kernel/spinlock.h>
#include <libfdt.h>
#include <mm/core_mmu.h>
#include <mm/core_memprot.h>
#include <platform_config.h>
#include <stdio.h>
#include <trace.h>
#include <util.h>

struct zynq7k_clk_spec {
	enum zynq7k_clk_id clock_id;
	const char *name;
	enum zynq7k_clk_id parent_clock_id;
};

#define CLOCK_SPEC(_id, _name, _parent_id) \
	[_id] = { \
		.clock_id = _id, \
		.name = _name, \
		.parent_clock_id = _parent_id, \
	}

static struct zynq7k_clk_spec zynq7k_clk_names[] = {
	CLOCK_SPEC(armpll_clk, "armpll", clk_max),
	CLOCK_SPEC(ddrpll_clk, "ddrpll", clk_max),
	CLOCK_SPEC(iopll_clk, "iopll", clk_max),
	CLOCK_SPEC(cpu_6or4x_clk, "cpu_6or4x", armpll_clk),
	CLOCK_SPEC(cpu_3or2x_clk, "cpu_3or2x", armpll_clk),
	CLOCK_SPEC(cpu_2x_clk, "cpu_2x", armpll_clk),
	CLOCK_SPEC(cpu_1x_clk, "cpu_1x", armpll_clk),
	CLOCK_SPEC(ddr2x_clk, "ddr2x", ddrpll_clk),
	CLOCK_SPEC(ddr3x_clk, "ddr3x", ddrpll_clk),
	CLOCK_SPEC(dci_clk, "dci", ddrpll_clk),
	CLOCK_SPEC(lqspi_clk, "lqspi", iopll_clk),
	CLOCK_SPEC(smc_clk, "smc", iopll_clk),
	CLOCK_SPEC(pcap_clk, "pcap", iopll_clk),
	CLOCK_SPEC(gem0_clk, "gem0", iopll_clk),
	CLOCK_SPEC(gem1_clk, "gem1", iopll_clk),
	CLOCK_SPEC(fclk0_clk, "fclk0", iopll_clk),
	CLOCK_SPEC(fclk1_clk, "fclk1", iopll_clk),
	CLOCK_SPEC(fclk2_clk, "fclk2", iopll_clk),
	CLOCK_SPEC(fclk3_clk, "fclk3", iopll_clk),
	CLOCK_SPEC(can0_clk, "can0", iopll_clk),
	CLOCK_SPEC(can1_clk, "can1", iopll_clk),
	CLOCK_SPEC(sdio0_clk, "sdio0", iopll_clk),
	CLOCK_SPEC(sdio1_clk, "sdio1", iopll_clk),
	CLOCK_SPEC(uart0_clk, "uart0", iopll_clk),
	CLOCK_SPEC(uart1_clk, "uart1", iopll_clk),
	CLOCK_SPEC(spi0_clk, "spi0", iopll_clk),
	CLOCK_SPEC(spi1_clk, "spi1", iopll_clk),
	CLOCK_SPEC(dma_clk, "dma", cpu_2x_clk),
	CLOCK_SPEC(usb0_aper_clk, "usb0_aper", cpu_1x_clk),
	CLOCK_SPEC(usb1_aper_clk, "usb1_aper", cpu_1x_clk),
	CLOCK_SPEC(gem0_aper_clk, "gem0_aper", cpu_1x_clk),
	CLOCK_SPEC(gem1_aper_clk, "gem1_aper", cpu_1x_clk),
	CLOCK_SPEC(sdio0_aper_clk, "sdio0_aper", cpu_1x_clk),
	CLOCK_SPEC(sdio1_aper_clk, "sdio1_aper", cpu_1x_clk),
	CLOCK_SPEC(spi0_aper_clk, "spi0_aper", cpu_1x_clk),
	CLOCK_SPEC(spi1_aper_clk, "spi1_aper", cpu_1x_clk),
	CLOCK_SPEC(can0_aper_clk, "can0_aper", cpu_1x_clk),
	CLOCK_SPEC(can1_aper_clk, "can1_aper", cpu_1x_clk),
	CLOCK_SPEC(i2c0_aper_clk, "i2c0_aper", cpu_1x_clk),
	CLOCK_SPEC(i2c1_aper_clk, "i2c1_aper", cpu_1x_clk),
	CLOCK_SPEC(uart0_aper_clk, "uart0_aper", cpu_1x_clk),
	CLOCK_SPEC(uart1_aper_clk, "uart1_aper", cpu_1x_clk),
	CLOCK_SPEC(gpio_aper_clk, "gpio_aper", cpu_1x_clk),
	CLOCK_SPEC(lqspi_aper_clk, "lqspi_aper", cpu_1x_clk),
	CLOCK_SPEC(smc_aper_clk, "smc_aper", cpu_1x_clk),
	CLOCK_SPEC(swdt_clk, "swdt", cpu_1x_clk),
	CLOCK_SPEC(dbg_trc_clk, "dbg_trc", iopll_clk),
	CLOCK_SPEC(dbg_apb_clk, "dbg_apb", iopll_clk),
};

/*
 * Conversion between clk references and clock gates and clock on internals
 *
 * stm32mp1_clk first cells follow stm32mp1_clk_gate[] ordering.
 * stm32mp1_clk last cells follow stm32mp1_clk_on[] ordering.
 */
static struct clk zynq7k_clk[ARRAY_SIZE(zynq7k_clk_names)];
static unsigned long zynq7k_ps_clk_freq;
static unsigned long zynq7k_fclk_enable;
static vaddr_t slcr_base;

static unsigned long clk_to_clock_id(struct clk *clk)
{
	int clk_index = clk - zynq7k_clk;

	assert(clk_index >= 0 && clk_index < (int)ARRAY_SIZE(zynq7k_clk));

	return clk_index;
}

static struct clk *clock_id_to_clk(unsigned long clock_id)
{
	if (clock_id >= ARRAY_SIZE(zynq7k_clk))
		return NULL;

	return &zynq7k_clk[clock_id];
}

struct clk *zynq7k_clock_id_to_clk(unsigned long clock_id)
{
	return clock_id_to_clk(clock_id);
}

static const char *clk_op_get_name(struct clk *clk)
{
	unsigned long clock_id = clk_to_clock_id(clk);
	size_t n = 0;

	for (n = 0; n < ARRAY_SIZE(zynq7k_clk_names); n++)
		if (zynq7k_clk_names[n].clock_id == clock_id)
			return zynq7k_clk_names[n].name;

	return NULL;
}

static bool zynq7k_is_hw_cpu_clk_enabled(unsigned long clock_id)
{
	uint32_t clk_ctrl = 0;

	clk_ctrl = io_read32(slcr_base + ARM_CLK_CTRL_OFFSET);

	switch (clock_id) {
	case cpu_6or4x_clk:
		return !!(clk_ctrl & ARM_CLK_CTRL_CPU_6OR4XCLKACT);
	case cpu_3or2x_clk:
		return !!(clk_ctrl & ARM_CLK_CTRL_CPU_3OR2XCLKACT);
	case cpu_2x_clk:
		return !!(clk_ctrl & ARM_CLK_CTRL_CPU_2XCLKACT);
	case cpu_1x_clk:
		return !!(clk_ctrl & ARM_CLK_CTRL_CPU_1XCLKACT);
	default:
		/* invalid case -> just return false */
		return false;
	}
}

static bool zynq7k_is_hw_ddr_clk_enabled(unsigned long clock_id)
{
	uint32_t clk_ctrl = 0;

	clk_ctrl = io_read32(slcr_base + DDR_CLK_CTRL_OFFSET);

	switch (clock_id) {
	case ddr2x_clk:
		return !!(clk_ctrl & DDR_CLK_CTRL_DDR_2XCLKACT);
	case ddr3x_clk:
		return !!(clk_ctrl & DDR_CLK_CTRL_DDR_3XCLKACT);
	default:
		/* invalid case -> just return false */
		return false;
	}
}

static bool zynq7k_is_hw_dci_clk_enabled(void)
{
	uint32_t clk_ctrl = 0;

	clk_ctrl = io_read32(slcr_base + DCI_CLK_CTRL_OFFSET);

	return !!(clk_ctrl & PERIPH_CLK_CTRL_CLKACT0);
}

static bool zynq7k_is_hw_per_clk_enabled(unsigned long clock_id)
{
	int instance = 0;
	vaddr_t clk_ctrl_addr = 0;
	uint32_t clk_ctrl = 0;
	bool enable = false;

	switch (clock_id) {
	case smc_clk:
		clk_ctrl_addr = slcr_base + SMC_CLK_CTRL_OFFSET;
		break;
	case lqspi_clk:
		clk_ctrl_addr = slcr_base + LQSPI_CLK_CTRL_OFFSET;
		break;
	case sdio0_clk:
		clk_ctrl_addr = slcr_base + SDIO_CLK_CTRL_OFFSET;
		break;
	case sdio1_clk:
		clk_ctrl_addr = slcr_base + SDIO_CLK_CTRL_OFFSET;
		instance = 1;
		break;
	case uart0_clk:
		clk_ctrl_addr = slcr_base + UART_CLK_CTRL_OFFSET;
		break;
	case uart1_clk:
		clk_ctrl_addr = slcr_base + UART_CLK_CTRL_OFFSET;
		instance = 1;
		break;
	case spi0_clk:
		clk_ctrl_addr = slcr_base + SPI_CLK_CTRL_OFFSET;
		break;
	case spi1_clk:
		clk_ctrl_addr = slcr_base + SPI_CLK_CTRL_OFFSET;
		instance = 1;
		break;
	case can0_clk:
		clk_ctrl_addr = slcr_base + CAN_CLK_CTRL_OFFSET;
		break;
	case can1_clk:
		clk_ctrl_addr = slcr_base + CAN_CLK_CTRL_OFFSET;
		instance = 1;
		break;
	case gem0_clk:
		clk_ctrl_addr = slcr_base + GEM0_CLK_CTRL_OFFSET;
		break;
	case gem1_clk:
		clk_ctrl_addr = slcr_base + GEM1_CLK_CTRL_OFFSET;
		break;
	case pcap_clk:
		clk_ctrl_addr = slcr_base + PCAP_CLK_CTRL_OFFSET;
		break;
	default:
		/* just return false until implemented */
		return false;
	}

	clk_ctrl = io_read32(clk_ctrl_addr);

	if (instance == 0)
		enable = clk_ctrl & PERIPH_CLK_CTRL_CLKACT0;
	else
		enable = clk_ctrl & PERIPH_CLK_CTRL_CLKACT1;

	return enable;
}

static bool zynq7k_is_hw_aper_clk_enabled(unsigned long clock_id)
{
	uint32_t clk_ctrl = 0;
	uint32_t enable_mask = 0;

	clk_ctrl = io_read32(slcr_base + APER_CLK_CTRL_OFFSET);

	switch (clock_id) {
	case dma_clk:
		enable_mask = APER_CLK_DMA_CPU_2XCLKACT;
		break;
	case usb0_aper_clk:
		enable_mask = APER_CLK_USB0_CPU_1XCLKACT;
		break;
	case usb1_aper_clk:
		enable_mask = APER_CLK_USB1_CPU_1XCLKACT;
		break;
	case gem0_aper_clk:
		enable_mask = APER_CLK_GEM0_CPU_1XCLKACT;
		break;
	case gem1_aper_clk:
		enable_mask = APER_CLK_GEM1_CPU_1XCLKACT;
		break;
	case sdio0_aper_clk:
		enable_mask = APER_CLK_SDI0_CPU_1XCLKACT;
		break;
	case sdio1_aper_clk:
		enable_mask = APER_CLK_SDI1_CPU_1XCLKACT;
		break;
	case spi0_aper_clk:
		enable_mask = APER_CLK_SPI0_CPU_1XCLKACT;
		break;
	case spi1_aper_clk:
		enable_mask = APER_CLK_SPI1_CPU_1XCLKACT;
		break;
	case can0_aper_clk:
		enable_mask = APER_CLK_CAN0_CPU_1XCLKACT;
		break;
	case can1_aper_clk:
		enable_mask = APER_CLK_CAN1_CPU_1XCLKACT;
		break;
	case i2c0_aper_clk:
		enable_mask = APER_CLK_I2C0_CPU_1XCLKACT;
		break;
	case i2c1_aper_clk:
		enable_mask = APER_CLK_I2C1_CPU_1XCLKACT;
		break;
	case uart0_aper_clk:
		enable_mask = APER_CLK_UART0_CPU_1XCLKACT;
		break;
	case uart1_aper_clk:
		enable_mask = APER_CLK_UART1_CPU_1XCLKACT;
		break;
	case gpio_aper_clk:
		enable_mask = APER_CLK_GPIO_CPU_1XCLKACT;
		break;
	case lqspi_aper_clk:
		enable_mask = APER_CLK_LQSPI_CPU_1XCLKACT;
		break;
	case smc_aper_clk:
		enable_mask = APER_CLK_SMC_CPU_1XCLKACT;
		break;
	default:
		/* invalid case */
		panic(0);
		return 0;
	}

	return !!(clk_ctrl & enable_mask);
}

static bool zynq7k_is_hw_fclk_enabled(unsigned long clock_id)
{
	vaddr_t thr_cnt_addr = 0;
	uint32_t thr_cnt = 0;
	uint32_t last_cnt = 0;

	switch (clock_id) {
	case fclk0_clk:
		thr_cnt_addr = slcr_base + FPGA0_THR_CNT_OFFSET;
		break;
	case fclk1_clk:
		thr_cnt_addr = slcr_base + FPGA1_THR_CNT_OFFSET;
		break;
	case fclk2_clk:
		thr_cnt_addr = slcr_base + FPGA2_THR_CNT_OFFSET;
		break;
	case fclk3_clk:
		thr_cnt_addr = slcr_base + FPGA3_THR_CNT_OFFSET;
		break;
	default:
		/* invalid case */
		panic(0);
		return 0;
	}

	thr_cnt = io_read32(thr_cnt_addr);

	/* LAST_CNT = 0 indicates that clock is running */
	last_cnt = thr_cnt & FPGA_THR_CNT_LAST_CNT_MASK;
	if (last_cnt)
		return false;

	return true;
}

static bool zynq7k_is_hw_dbg_clk_enabled(unsigned long clock_id)
{
	uint32_t clk_ctrl = 0;

	clk_ctrl = io_read32(slcr_base + DBG_CLK_CTRL_OFFSET);

	switch (clock_id) {
	case dbg_trc_clk:
		return !!(clk_ctrl & DBG_CLK_CTRL_CLKACT_TRC);
	case dbg_apb_clk:
		return !!(clk_ctrl & DBG_CLK_CTRL_CPU_1XCLKACT);
	default:
		/* invalid case */
		return false;
	}
}

static bool zynq7k_is_hw_clk_enabled(struct clk *clk)
{
	unsigned long clock_id = clk_to_clock_id(clk);

	switch (clock_id) {
	case armpll_clk:
		/* Assume ARM PLL is active */
		return true;
	case ddrpll_clk:
		/* Assume DDR PLL is active */
		return true;
	case iopll_clk:
		/* Assume IO PLL is active */
		return true;
	case cpu_6or4x_clk:
	case cpu_3or2x_clk:
	case cpu_2x_clk:
	case cpu_1x_clk:
		return zynq7k_is_hw_cpu_clk_enabled(clock_id);
	case ddr2x_clk:
	case ddr3x_clk:
		return zynq7k_is_hw_ddr_clk_enabled(clock_id);
	case dci_clk:
		return zynq7k_is_hw_dci_clk_enabled();
	case fclk0_clk:
	case fclk1_clk:
	case fclk2_clk:
	case fclk3_clk:
		return zynq7k_is_hw_fclk_enabled(clock_id);
	case smc_clk:
	case lqspi_clk:
	case sdio0_clk:
	case sdio1_clk:
	case uart0_clk:
	case uart1_clk:
	case spi0_clk:
	case spi1_clk:
	case can0_clk:
	case can1_clk:
	case gem0_clk:
	case gem1_clk:
	case pcap_clk:
		return zynq7k_is_hw_per_clk_enabled(clock_id);
	case dma_clk:
	case usb0_aper_clk:
	case usb1_aper_clk:
	case gem0_aper_clk:
	case gem1_aper_clk:
	case sdio0_aper_clk:
	case sdio1_aper_clk:
	case spi0_aper_clk:
	case spi1_aper_clk:
	case can0_aper_clk:
	case can1_aper_clk:
	case i2c0_aper_clk:
	case i2c1_aper_clk:
	case uart0_aper_clk:
	case uart1_aper_clk:
	case gpio_aper_clk:
	case lqspi_aper_clk:
	case smc_aper_clk:
		return zynq7k_is_hw_aper_clk_enabled(clock_id);
	case swdt_clk:
		return zynq7k_is_hw_cpu_clk_enabled(cpu_1x_clk);
	case dbg_trc_clk:
	case dbg_apb_clk:
		return zynq7k_is_hw_dbg_clk_enabled(clock_id);
	default:
		/* just return false until implemented */
		break;
	}

	return false;
}

static unsigned long zynq7k_get_armpll_clk(void)
{
	uint32_t arm_pll_ctrl = 0;
	uint32_t pll_fdiv = 0;

	arm_pll_ctrl = io_read32(slcr_base + ARM_PLL_CTRL_OFFSET);
	pll_fdiv = (arm_pll_ctrl & ARM_PLL_CTRL_PLL_FDIV_MASK) >>
		   ARM_PLL_CTRL_PLL_FDIV_SHIFT;

	return zynq7k_ps_clk_freq * pll_fdiv;
}

static unsigned long zynq7k_get_ddrpll_clk(void)
{
	uint32_t ddr_pll_ctrl = 0;
	uint32_t pll_fdiv = 0;

	ddr_pll_ctrl = io_read32(slcr_base + DDR_PLL_CTRL_OFFSET);
	pll_fdiv = (ddr_pll_ctrl & DDR_PLL_CTRL_PLL_FDIV_MASK) >>
		   DDR_PLL_CTRL_PLL_FDIV_SHIFT;

	return zynq7k_ps_clk_freq * pll_fdiv;
}

static unsigned long zynq7k_get_iopll_clk(void)
{
	uint32_t io_pll_ctrl = 0;
	uint32_t pll_fdiv = 0;

	io_pll_ctrl = io_read32(slcr_base + IO_PLL_CTRL_OFFSET);
	pll_fdiv = (io_pll_ctrl & IO_PLL_CTRL_PLL_FDIV_MASK) >>
		   IO_PLL_CTRL_PLL_FDIV_SHIFT;

	return zynq7k_ps_clk_freq * pll_fdiv;
}

static unsigned long zynq7k_get_cpu_clk(unsigned long clock_id)
{
	uint32_t arm_clk_ctrl = 0;
	uint32_t clk_621_true = 0;
	unsigned long base_freq = 0;
	uint32_t srcsel = 0;
	uint32_t divisor = 0;

	arm_clk_ctrl = io_read32(slcr_base + ARM_CLK_CTRL_OFFSET);

	srcsel = (arm_clk_ctrl & ARM_CLK_CTRL_SRCSEL_MASK) >>
		 ARM_CLK_CTRL_SRCSEL_SHIFT;

	switch (srcsel) {
	case ARM_CLK_CTRL_SRCSEL_IO_PLL:
		base_freq = zynq7k_get_iopll_clk();
		break;
	case ARM_CLK_CTRL_SRCSEL_DDR_PLL:
		base_freq = zynq7k_get_ddrpll_clk();
		break;
	default:
		base_freq = zynq7k_get_armpll_clk();
		break;
	}

	clk_621_true = io_read32(slcr_base + CLK_621_TRUE_OFFSET) &
		       CLK_621_TRUE_CLK_621_TRUE;
	divisor = (arm_clk_ctrl & ARM_CLK_CTRL_DIVISOR_MASK) >>
		  ARM_CLK_CTRL_DIVISOR_SHIFT;

	switch (clock_id) {
	case cpu_6or4x_clk:
		return UDIV_ROUND_NEAREST(base_freq, divisor);
	case cpu_3or2x_clk:
		return UDIV_ROUND_NEAREST(base_freq, divisor * 2);
	case cpu_2x_clk:
		if (clk_621_true)
			return UDIV_ROUND_NEAREST(base_freq * 2, divisor * 6);
		else
			return UDIV_ROUND_NEAREST(base_freq * 2, divisor * 4);
	case cpu_1x_clk:
		if (clk_621_true)
			return UDIV_ROUND_NEAREST(base_freq, divisor * 6);
		else
			return UDIV_ROUND_NEAREST(base_freq, divisor * 4);
	default:
		panic(0);
		return 0;
	}
}

static unsigned long zynq7k_get_ddr_clk(unsigned long clock_id)
{
	uint32_t clk_ctrl = 0;
	unsigned long base_freq = 0;
	uint32_t divisor = 0;

	clk_ctrl = io_read32(slcr_base + DDR_CLK_CTRL_OFFSET);

	switch (clock_id) {
	case ddr2x_clk:
		if (!(clk_ctrl & DDR_CLK_CTRL_DDR_2XCLKACT))
			return 0;
		divisor = (clk_ctrl & DDR_CLK_CTRL_DDR_2XCLK_DIVISOR_MASK) >>
			  DDR_CLK_CTRL_DDR_2XCLK_DIVISOR_SHIFT;
		break;
	case ddr3x_clk:
		if (!(clk_ctrl & DDR_CLK_CTRL_DDR_3XCLKACT))
			return 0;
		divisor = (clk_ctrl & DDR_CLK_CTRL_DDR_3XCLK_DIVISOR_MASK) >>
			  DDR_CLK_CTRL_DDR_3XCLK_DIVISOR_SHIFT;
		break;
	default:
		/* invalid case */
		panic(0);
		return 0;
	}

	base_freq = zynq7k_get_ddrpll_clk();

	return UDIV_ROUND_NEAREST(base_freq, divisor);
}

static unsigned long zynq7k_get_dci_clk(void)
{
	uint32_t clk_ctrl = 0;
	unsigned long base_freq = 0;
	uint32_t divisor = 0;

	clk_ctrl = io_read32(slcr_base + DCI_CLK_CTRL_OFFSET);

	if (!(clk_ctrl & PERIPH_CLK_CTRL_CLKACT0))
		return 0;

	base_freq = zynq7k_get_ddrpll_clk();

	divisor = (clk_ctrl & PERIPH_CLK_CTRL_DIVISOR0_MASK) >>
		  PERIPH_CLK_CTRL_DIVISOR0_SHIFT;

	base_freq = UDIV_ROUND_NEAREST(base_freq, divisor);

	divisor = (clk_ctrl & PERIPH_CLK_CTRL_DIVISOR1_MASK) >>
		  PERIPH_CLK_CTRL_DIVISOR1_SHIFT;

	return UDIV_ROUND_NEAREST(base_freq, divisor);
}

static unsigned long zynq7k_get_fpga_clk(unsigned long clock_id)
{
	vaddr_t clk_ctrl_addr = 0;
	uint32_t clk_ctrl = 0;
	unsigned long base_freq = 0;
	uint32_t srcsel = 0;
	uint32_t divisor = 0;

	if (!zynq7k_is_hw_fclk_enabled(clock_id))
		return 0;

	switch (clock_id) {
	case fclk0_clk:
		clk_ctrl_addr = slcr_base + FPGA0_CLK_CTRL_OFFSET;
		break;
	case fclk1_clk:
		clk_ctrl_addr = slcr_base + FPGA1_CLK_CTRL_OFFSET;
		break;
	case fclk2_clk:
		clk_ctrl_addr = slcr_base + FPGA2_CLK_CTRL_OFFSET;
		break;
	case fclk3_clk:
		clk_ctrl_addr = slcr_base + FPGA3_CLK_CTRL_OFFSET;
		break;
	default:
		/* invalid case */
		panic(0);
		return 0;
	}

	clk_ctrl = io_read32(clk_ctrl_addr);

	srcsel = (clk_ctrl & PERIPH_CLK_CTRL_SRCSEL_MASK) >>
		 PERIPH_CLK_CTRL_SRCSEL_SHIFT;

	switch (srcsel) {
	case PERIPH_CLK_CTRL_SRCSEL_DDR_PLL:
		base_freq = zynq7k_get_ddrpll_clk();
		break;
	case PERIPH_CLK_CTRL_SRCSEL_ARM_PLL:
		base_freq = zynq7k_get_armpll_clk();
		break;
	default:
		base_freq = zynq7k_get_iopll_clk();
		break;
	}

	divisor = (clk_ctrl & PERIPH_CLK_CTRL_DIVISOR0_MASK) >>
		  PERIPH_CLK_CTRL_DIVISOR0_SHIFT;

	base_freq = UDIV_ROUND_NEAREST(base_freq, divisor);

	divisor = (clk_ctrl & PERIPH_CLK_CTRL_DIVISOR1_MASK) >>
		  PERIPH_CLK_CTRL_DIVISOR1_SHIFT;

	return UDIV_ROUND_NEAREST(base_freq, divisor);
}

static unsigned long zynq7k_get_per_clk(unsigned long clock_id)
{
	int instance = 0;
	bool two_divisors = false;
	vaddr_t clk_ctrl_addr = 0;
	uint32_t clk_ctrl = 0;
	bool enable = false;
	unsigned long base_freq = 0;
	uint32_t srcsel = 0;
	uint32_t divisor = 0;

	switch (clock_id) {
	case smc_clk:
		clk_ctrl_addr = slcr_base + SMC_CLK_CTRL_OFFSET;
		break;
	case lqspi_clk:
		clk_ctrl_addr = slcr_base + LQSPI_CLK_CTRL_OFFSET;
		break;
	case sdio0_clk:
		clk_ctrl_addr = slcr_base + SDIO_CLK_CTRL_OFFSET;
		break;
	case sdio1_clk:
		clk_ctrl_addr = slcr_base + SDIO_CLK_CTRL_OFFSET;
		instance = 1;
		break;
	case uart0_clk:
		clk_ctrl_addr = slcr_base + UART_CLK_CTRL_OFFSET;
		break;
	case uart1_clk:
		clk_ctrl_addr = slcr_base + UART_CLK_CTRL_OFFSET;
		instance = 1;
		break;
	case spi0_clk:
		clk_ctrl_addr = slcr_base + SPI_CLK_CTRL_OFFSET;
		break;
	case spi1_clk:
		clk_ctrl_addr = slcr_base + SPI_CLK_CTRL_OFFSET;
		instance = 1;
		break;
	case can0_clk:
		clk_ctrl_addr = slcr_base + CAN_CLK_CTRL_OFFSET;
		two_divisors = true;
		break;
	case can1_clk:
		clk_ctrl_addr = slcr_base + CAN_CLK_CTRL_OFFSET;
		instance = 1;
		two_divisors = true;
		break;
	case gem0_clk:
		clk_ctrl_addr = slcr_base + GEM0_CLK_CTRL_OFFSET;
		two_divisors = true;
		break;
	case gem1_clk:
		clk_ctrl_addr = slcr_base + GEM1_CLK_CTRL_OFFSET;
		two_divisors = true;
		break;
	case pcap_clk:
		clk_ctrl_addr = slcr_base + PCAP_CLK_CTRL_OFFSET;
		break;
	default:
		/* just return zero until implemented */
		return 0;
	}

	clk_ctrl = io_read32(clk_ctrl_addr);

	if (instance == 0)
		enable = clk_ctrl & PERIPH_CLK_CTRL_CLKACT0;
	else
		enable = clk_ctrl & PERIPH_CLK_CTRL_CLKACT1;

	if (!enable)
		return 0;

	srcsel = (clk_ctrl & PERIPH_CLK_CTRL_SRCSEL_MASK) >>
		 PERIPH_CLK_CTRL_SRCSEL_SHIFT;

	switch (srcsel) {
	case PERIPH_CLK_CTRL_SRCSEL_DDR_PLL:
		base_freq = zynq7k_get_ddrpll_clk();
		break;
	case PERIPH_CLK_CTRL_SRCSEL_ARM_PLL:
		base_freq = zynq7k_get_armpll_clk();
		break;
	default:
		base_freq = zynq7k_get_iopll_clk();
		break;
	}

	divisor = (clk_ctrl & PERIPH_CLK_CTRL_DIVISOR0_MASK) >>
		  PERIPH_CLK_CTRL_DIVISOR0_SHIFT;

	if (two_divisors) {
		base_freq = UDIV_ROUND_NEAREST(base_freq, divisor);
		divisor = (clk_ctrl & PERIPH_CLK_CTRL_DIVISOR1_MASK) >>
			  PERIPH_CLK_CTRL_DIVISOR1_SHIFT;
	}

	return UDIV_ROUND_NEAREST(base_freq, divisor);
}

static unsigned long zynq7k_get_aper_clk(unsigned long clock_id)
{
	uint32_t clk_ctrl = 0;
	uint32_t enable_mask = 0;

	clk_ctrl = io_read32(slcr_base + APER_CLK_CTRL_OFFSET);

	switch (clock_id) {
	case dma_clk:
		enable_mask = APER_CLK_DMA_CPU_2XCLKACT;
		break;
	case usb0_aper_clk:
		enable_mask = APER_CLK_USB0_CPU_1XCLKACT;
		break;
	case usb1_aper_clk:
		enable_mask = APER_CLK_USB1_CPU_1XCLKACT;
		break;
	case gem0_aper_clk:
		enable_mask = APER_CLK_GEM0_CPU_1XCLKACT;
		break;
	case gem1_aper_clk:
		enable_mask = APER_CLK_GEM1_CPU_1XCLKACT;
		break;
	case sdio0_aper_clk:
		enable_mask = APER_CLK_SDI0_CPU_1XCLKACT;
		break;
	case sdio1_aper_clk:
		enable_mask = APER_CLK_SDI1_CPU_1XCLKACT;
		break;
	case spi0_aper_clk:
		enable_mask = APER_CLK_SPI0_CPU_1XCLKACT;
		break;
	case spi1_aper_clk:
		enable_mask = APER_CLK_SPI1_CPU_1XCLKACT;
		break;
	case can0_aper_clk:
		enable_mask = APER_CLK_CAN0_CPU_1XCLKACT;
		break;
	case can1_aper_clk:
		enable_mask = APER_CLK_CAN1_CPU_1XCLKACT;
		break;
	case i2c0_aper_clk:
		enable_mask = APER_CLK_I2C0_CPU_1XCLKACT;
		break;
	case i2c1_aper_clk:
		enable_mask = APER_CLK_I2C1_CPU_1XCLKACT;
		break;
	case uart0_aper_clk:
		enable_mask = APER_CLK_UART0_CPU_1XCLKACT;
		break;
	case uart1_aper_clk:
		enable_mask = APER_CLK_UART1_CPU_1XCLKACT;
		break;
	case gpio_aper_clk:
		enable_mask = APER_CLK_GPIO_CPU_1XCLKACT;
		break;
	case lqspi_aper_clk:
		enable_mask = APER_CLK_LQSPI_CPU_1XCLKACT;
		break;
	case smc_aper_clk:
		enable_mask = APER_CLK_SMC_CPU_1XCLKACT;
		break;
	default:
		/* invalid case */
		panic(0);
		return 0;
	}

	if (!(clk_ctrl & enable_mask))
		return 0;

	if (clock_id == dma_clk)
		return zynq7k_get_cpu_clk(cpu_2x_clk);
	else
		return zynq7k_get_cpu_clk(cpu_1x_clk);
}

static unsigned long zynq7k_get_dbg_clk(unsigned long clock_id)
{
	uint32_t clk_ctrl = 0;
	unsigned long base_freq = 0;
	uint32_t srcsel = 0;
	uint32_t divisor = 0;

	clk_ctrl = io_read32(slcr_base + DBG_CLK_CTRL_OFFSET);

	switch (clock_id) {
	case dbg_trc_clk:
		if (!(clk_ctrl & DBG_CLK_CTRL_CLKACT_TRC))
			return 0;
		divisor = (clk_ctrl & DBG_CLK_CTRL_DIVISOR_MASK) >>
			  DBG_CLK_CTRL_DIVISOR_SHIFT;
		break;
	case dbg_apb_clk:
		if (!(clk_ctrl & DBG_CLK_CTRL_CPU_1XCLKACT))
			return 0;
		return zynq7k_get_cpu_clk(cpu_1x_clk);
	default:
		/* invalid case */
		panic(0);
		return 0;
	}

	srcsel = (clk_ctrl & DBG_CLK_CTRL_SRCSEL_MASK) >>
		 DBG_CLK_CTRL_SRCSEL_SHIFT;

	switch (srcsel) {
	case DBG_CLK_CTRL_SRCSEL_DDR_PLL:
		base_freq = zynq7k_get_ddrpll_clk();
		break;
	case DBG_CLK_CTRL_SRCSEL_ARM_PLL:
		base_freq = zynq7k_get_armpll_clk();
		break;
	case DBG_CLK_CTRL_SRCSEL_IO_PLL:
	case DBG_CLK_CTRL_SRCSEL_IO_PLL_1:
		base_freq = zynq7k_get_iopll_clk();
		break;
	default:
		/* EMIO trace clock -- don't know it */
		base_freq = 0;
		break;
	}

	return UDIV_ROUND_NEAREST(base_freq, divisor);
}

static unsigned long clk_op_get_rate(struct clk *clk,
				     unsigned long parent_rate __unused)
{
	unsigned long clock_id = clk_to_clock_id(clk);
	unsigned long rate = 0;

	switch (clock_id) {
	case armpll_clk:
		rate = zynq7k_get_armpll_clk();
		break;
	case ddrpll_clk:
		rate = zynq7k_get_ddrpll_clk();
		break;
	case iopll_clk:
		rate = zynq7k_get_iopll_clk();
		break;
	case cpu_6or4x_clk:
	case cpu_3or2x_clk:
	case cpu_2x_clk:
	case cpu_1x_clk:
		rate = zynq7k_get_cpu_clk(clock_id);
		break;
	case ddr2x_clk:
	case ddr3x_clk:
		rate = zynq7k_get_ddr_clk(clock_id);
		break;
	case dci_clk:
		rate = zynq7k_get_dci_clk();
		break;
	case fclk0_clk:
	case fclk1_clk:
	case fclk2_clk:
	case fclk3_clk:
		rate = zynq7k_get_fpga_clk(clock_id);
		break;
	case smc_clk:
	case lqspi_clk:
	case sdio0_clk:
	case sdio1_clk:
	case uart0_clk:
	case uart1_clk:
	case spi0_clk:
	case spi1_clk:
	case can0_clk:
	case can1_clk:
	case gem0_clk:
	case gem1_clk:
	case pcap_clk:
		rate = zynq7k_get_per_clk(clock_id);
		break;
	case dma_clk:
	case usb0_aper_clk:
	case usb1_aper_clk:
	case gem0_aper_clk:
	case gem1_aper_clk:
	case sdio0_aper_clk:
	case sdio1_aper_clk:
	case spi0_aper_clk:
	case spi1_aper_clk:
	case can0_aper_clk:
	case can1_aper_clk:
	case i2c0_aper_clk:
	case i2c1_aper_clk:
	case uart0_aper_clk:
	case uart1_aper_clk:
	case gpio_aper_clk:
	case lqspi_aper_clk:
	case smc_aper_clk:
		rate = zynq7k_get_aper_clk(clock_id);
		break;
	case swdt_clk:
		return zynq7k_get_cpu_clk(cpu_1x_clk);
	case dbg_trc_clk:
	case dbg_apb_clk:
		rate = zynq7k_get_dbg_clk(clock_id);
		break;
	default:
		/* just return zero until implemented */
		break;
	}

	return rate;
}

static TEE_Result clk_op_set_rate(struct clk *clk __unused,
				  unsigned long rate __unused,
				  unsigned long parent_rate __unused)
{
	return TEE_SUCCESS;
}

static TEE_Result zynq7k_set_hw_per_clk_enable(unsigned long clock_id,
					       bool enable)
{
	int instance = 0;
	vaddr_t clk_ctrl_addr = 0;
	uint32_t clk_ctrl = 0;

	switch (clock_id) {
	case smc_clk:
		clk_ctrl_addr = slcr_base + SMC_CLK_CTRL_OFFSET;
		break;
	case lqspi_clk:
		clk_ctrl_addr = slcr_base + LQSPI_CLK_CTRL_OFFSET;
		break;
	case sdio0_clk:
		clk_ctrl_addr = slcr_base + SDIO_CLK_CTRL_OFFSET;
		break;
	case sdio1_clk:
		clk_ctrl_addr = slcr_base + SDIO_CLK_CTRL_OFFSET;
		instance = 1;
		break;
	case uart0_clk:
		clk_ctrl_addr = slcr_base + UART_CLK_CTRL_OFFSET;
		break;
	case uart1_clk:
		clk_ctrl_addr = slcr_base + UART_CLK_CTRL_OFFSET;
		instance = 1;
		break;
	case spi0_clk:
		clk_ctrl_addr = slcr_base + SPI_CLK_CTRL_OFFSET;
		break;
	case spi1_clk:
		clk_ctrl_addr = slcr_base + SPI_CLK_CTRL_OFFSET;
		instance = 1;
		break;
	case can0_clk:
		clk_ctrl_addr = slcr_base + CAN_CLK_CTRL_OFFSET;
		break;
	case can1_clk:
		clk_ctrl_addr = slcr_base + CAN_CLK_CTRL_OFFSET;
		instance = 1;
		break;
	case gem0_clk:
		clk_ctrl_addr = slcr_base + GEM0_CLK_CTRL_OFFSET;
		break;
	case gem1_clk:
		clk_ctrl_addr = slcr_base + GEM1_CLK_CTRL_OFFSET;
		break;
	case pcap_clk:
		clk_ctrl_addr = slcr_base + PCAP_CLK_CTRL_OFFSET;
		break;
	default:
		return TEE_ERROR_NOT_IMPLEMENTED;
	}

	/* Unlock SLCR register access */
	io_write32(slcr_base + SLCR_UNLOCK_OFFSET, SLCR_UNLOCK_MAGIC);

	clk_ctrl = io_read32(clk_ctrl_addr);

	if (enable) {
		if (instance == 0)
			clk_ctrl |= PERIPH_CLK_CTRL_CLKACT0;
		else
			clk_ctrl |= PERIPH_CLK_CTRL_CLKACT1;
	} else {
		if (instance == 0)
			clk_ctrl &= ~PERIPH_CLK_CTRL_CLKACT0;
		else
			clk_ctrl &= ~PERIPH_CLK_CTRL_CLKACT1;
	}

	io_write32(clk_ctrl_addr, clk_ctrl);

	/* Lock SLCR register access */
	io_write32(slcr_base + SLCR_LOCK_OFFSET, SLCR_LOCK_MAGIC);

	return TEE_SUCCESS;
}

static TEE_Result zynq7k_set_hw_aper_clk_enable(unsigned long clock_id,
						bool enable)
{
	uint32_t clk_ctrl = 0;
	uint32_t enable_mask = 0;

	switch (clock_id) {
	case dma_clk:
		enable_mask = APER_CLK_DMA_CPU_2XCLKACT;
		break;
	case usb0_aper_clk:
		enable_mask = APER_CLK_USB0_CPU_1XCLKACT;
		break;
	case usb1_aper_clk:
		enable_mask = APER_CLK_USB1_CPU_1XCLKACT;
		break;
	case gem0_aper_clk:
		enable_mask = APER_CLK_GEM0_CPU_1XCLKACT;
		break;
	case gem1_aper_clk:
		enable_mask = APER_CLK_GEM1_CPU_1XCLKACT;
		break;
	case sdio0_aper_clk:
		enable_mask = APER_CLK_SDI0_CPU_1XCLKACT;
		break;
	case sdio1_aper_clk:
		enable_mask = APER_CLK_SDI1_CPU_1XCLKACT;
		break;
	case spi0_aper_clk:
		enable_mask = APER_CLK_SPI0_CPU_1XCLKACT;
		break;
	case spi1_aper_clk:
		enable_mask = APER_CLK_SPI1_CPU_1XCLKACT;
		break;
	case can0_aper_clk:
		enable_mask = APER_CLK_CAN0_CPU_1XCLKACT;
		break;
	case can1_aper_clk:
		enable_mask = APER_CLK_CAN1_CPU_1XCLKACT;
		break;
	case i2c0_aper_clk:
		enable_mask = APER_CLK_I2C0_CPU_1XCLKACT;
		break;
	case i2c1_aper_clk:
		enable_mask = APER_CLK_I2C1_CPU_1XCLKACT;
		break;
	case uart0_aper_clk:
		enable_mask = APER_CLK_UART0_CPU_1XCLKACT;
		break;
	case uart1_aper_clk:
		enable_mask = APER_CLK_UART1_CPU_1XCLKACT;
		break;
	case gpio_aper_clk:
		enable_mask = APER_CLK_GPIO_CPU_1XCLKACT;
		break;
	case lqspi_aper_clk:
		enable_mask = APER_CLK_LQSPI_CPU_1XCLKACT;
		break;
	case smc_aper_clk:
		enable_mask = APER_CLK_SMC_CPU_1XCLKACT;
		break;
	default:
		return TEE_ERROR_NOT_IMPLEMENTED;
	}

	/* Unlock SLCR register access */
	io_write32(slcr_base + SLCR_UNLOCK_OFFSET, SLCR_UNLOCK_MAGIC);

	clk_ctrl = io_read32(slcr_base + APER_CLK_CTRL_OFFSET);

	if (enable)
		clk_ctrl |= enable_mask;
	else
		clk_ctrl &= ~enable_mask;

	io_write32(slcr_base + APER_CLK_CTRL_OFFSET, clk_ctrl);

	/* Lock SLCR register access */
	io_write32(slcr_base + SLCR_LOCK_OFFSET, SLCR_LOCK_MAGIC);

	return TEE_SUCCESS;
}

static TEE_Result zynq7k_set_hw_fclk_enable(unsigned long clock_id,
					    bool enable)
{
	vaddr_t thr_cnt_addr = 0;
	uint32_t thr_cnt = 0;

	switch (clock_id) {
	case fclk0_clk:
		thr_cnt_addr = slcr_base + FPGA0_THR_CNT_OFFSET;
		break;
	case fclk1_clk:
		thr_cnt_addr = slcr_base + FPGA1_THR_CNT_OFFSET;
		break;
	case fclk2_clk:
		thr_cnt_addr = slcr_base + FPGA2_THR_CNT_OFFSET;
		break;
	case fclk3_clk:
		thr_cnt_addr = slcr_base + FPGA3_THR_CNT_OFFSET;
		break;
	default:
		return TEE_ERROR_NOT_IMPLEMENTED;
	}

	/* Unlock SLCR register access */
	io_write32(slcr_base + SLCR_UNLOCK_OFFSET, SLCR_UNLOCK_MAGIC);

	if (!enable)
		thr_cnt |= 0x0001 << FPGA_THR_CNT_LAST_CNT_SHIFT;

	io_write32(thr_cnt_addr, thr_cnt);

	/* Lock SLCR register access */
	io_write32(slcr_base + SLCR_LOCK_OFFSET, SLCR_LOCK_MAGIC);

	return TEE_SUCCESS;
}

static TEE_Result zynq7k_set_hw_clk_enable(struct clk *clk, bool enable)
{
	unsigned long clock_id = clk_to_clock_id(clk);

	switch (clock_id) {
	case armpll_clk:
	case ddrpll_clk:
	case iopll_clk:
	case cpu_6or4x_clk:
	case cpu_3or2x_clk:
	case cpu_2x_clk:
	case cpu_1x_clk:
	case ddr2x_clk:
	case ddr3x_clk:
	case dci_clk:
		/* Not implemented yet */
		break;
	case fclk0_clk:
	case fclk1_clk:
	case fclk2_clk:
	case fclk3_clk:
		return zynq7k_set_hw_fclk_enable(clock_id, enable);
	case smc_clk:
	case lqspi_clk:
	case sdio0_clk:
	case sdio1_clk:
	case uart0_clk:
	case uart1_clk:
	case spi0_clk:
	case spi1_clk:
	case can0_clk:
	case can1_clk:
	case gem0_clk:
	case gem1_clk:
	case pcap_clk:
		return zynq7k_set_hw_per_clk_enable(clock_id, enable);
	case dma_clk:
	case usb0_aper_clk:
	case usb1_aper_clk:
	case gem0_aper_clk:
	case gem1_aper_clk:
	case sdio0_aper_clk:
	case sdio1_aper_clk:
	case spi0_aper_clk:
	case spi1_aper_clk:
	case can0_aper_clk:
	case can1_aper_clk:
	case i2c0_aper_clk:
	case i2c1_aper_clk:
	case uart0_aper_clk:
	case uart1_aper_clk:
	case gpio_aper_clk:
	case lqspi_aper_clk:
	case smc_aper_clk:
		return zynq7k_set_hw_aper_clk_enable(clock_id, enable);
	case swdt_clk:
	case dbg_trc_clk:
	case dbg_apb_clk:
		break;
	default:
		/* just return failure until implemented */
		break;
	}

	return TEE_ERROR_NOT_IMPLEMENTED;
}

static TEE_Result clk_op_enable(struct clk *clk)
{
	TEE_Result res = TEE_ERROR_GENERIC;

	res = zynq7k_set_hw_clk_enable(clk, true);

	if (res != TEE_SUCCESS)
		EMSG("Failed to enable clock (%s): res=%d", clk->name, res);

	return res;
}

static void clk_op_disable(struct clk *clk)
{
	TEE_Result res = TEE_ERROR_GENERIC;

	res = zynq7k_set_hw_clk_enable(clk, false);

	if (res != TEE_SUCCESS)
		EMSG("Failed to disable clock (%s): res=%d", clk->name, res);
}

const struct clk_ops zynq7k_clk_ops = {
	.enable = clk_op_enable,
	.disable = clk_op_disable,
	.set_rate = clk_op_set_rate,
	.get_rate = clk_op_get_rate,
};

static TEE_Result update_fclk_enable_from_dt(void)
{
	TEE_Result res = TEE_ERROR_GENERIC;
	struct clk *clk = NULL;
	size_t i = 0;

	for (i = 0; i < 4; i++) {
		clk = zynq7k_clk + fclk0_clk + i;

		res = zynq7k_set_hw_clk_enable(clk,
					       zynq7k_fclk_enable & BIT(i));
		if (res)
			return res;

		refcount_set(&clk->enabled_count, zynq7k_fclk_enable & BIT(i));
	}

	return TEE_SUCCESS;
}

static TEE_Result register_zynq7k_clocks(void)
{
	TEE_Result res = TEE_ERROR_GENERIC;
	size_t n = 0;

	for (n = 0; n < ARRAY_SIZE(zynq7k_clk); n++) {
		zynq7k_clk[n].ops = &zynq7k_clk_ops;
		zynq7k_clk[n].name = clk_op_get_name(zynq7k_clk + n);

		if (zynq7k_is_hw_clk_enabled(zynq7k_clk + n))
			refcount_set(&zynq7k_clk[n].enabled_count, 1);
		else
			refcount_set(&zynq7k_clk[n].enabled_count, 0);

		res = clk_register(zynq7k_clk + n);
		if (res)
			return res;
	}

	return update_fclk_enable_from_dt();
}

unsigned long plat_get_freq(void)
{
	assert(zynq7k_ps_clk_freq);

	return zynq7k_get_cpu_clk(cpu_6or4x_clk);
}

static TEE_Result zynq7k_clk_early_parse_fdt(void)
{
	int scmi_node = 0;
	int clk_protocol_node = 0;
	const struct fdt_property *prop = NULL;
	int len = 0;
	const void *fdt = get_external_dt();
	fdt32_t tmpval = 0;

	if (!fdt)
		return TEE_ERROR_ITEM_NOT_FOUND;

	scmi_node = fdt_node_offset_by_compatible(fdt, -1, "linaro,scmi-optee");
	if (!scmi_node)
		return TEE_ERROR_ITEM_NOT_FOUND;

	clk_protocol_node = fdt_subnode_offset(fdt, scmi_node, "protocol@14");
	if (!clk_protocol_node)
		return TEE_ERROR_ITEM_NOT_FOUND;

	prop = fdt_get_property(fdt, clk_protocol_node, "ps-clk-frequency",
				&len);
	if (!prop)
		return TEE_ERROR_ITEM_NOT_FOUND;

	if (len != sizeof(tmpval))
		return TEE_ERROR_BAD_FORMAT;

	memcpy(&tmpval, prop->data, sizeof(tmpval));

	zynq7k_ps_clk_freq = fdt32_to_cpu(tmpval);

	/* Check for optional fclk-enable property */
	prop = fdt_get_property(fdt, clk_protocol_node, "fclk-enable", &len);
	if (prop) {
		if (len != sizeof(tmpval))
			return TEE_ERROR_BAD_FORMAT;

		memcpy(&tmpval, prop->data, sizeof(tmpval));

		zynq7k_fclk_enable = fdt32_to_cpu(tmpval);
	}

	return TEE_SUCCESS;
}

static TEE_Result zynq7k_clk_early_init(void)
{
	TEE_Result res = TEE_ERROR_GENERIC;

	slcr_base = core_mmu_get_va(SLCR_BASE, MEM_AREA_IO_SEC, SLCR_SIZE);

	res = zynq7k_clk_early_parse_fdt();
	if (res) {
		EMSG("Failed to resolve ps-clk-frequency: %#"PRIx32, res);
		panic();
	}

	res = register_zynq7k_clocks();
	if (res) {
		EMSG("Failed to register clocks: %#"PRIx32, res);
		panic();
	}

	return TEE_SUCCESS;
}

early_init(zynq7k_clk_early_init);
