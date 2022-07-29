// SPDX-License-Identifier: BSD-3-Clause
/*
 * Copyright (c) 2022, Vaisala Oyj
 */

#include <assert.h>
#include <drivers/clk.h>
#include <drivers/clk_dt.h>
#include <drivers/wdt.h>
#include <io.h>
#include <libfdt.h>
#include <mm/core_memprot.h>

#define COUNTER_VALUE_DIVISOR 0x1000
#define COUNTER_MAX 0xFFF

/* Base input clock frequency */
#define CLK_32KHZ	32768

/* Registers */
#define ZMR_OFFSET			0x0
#define ZMR_ZKEY_SHIFT			12
#define ZMR_ZKEY_MASK			GENMASK_32(23, 12)
#define ZMR_ZKEY_UNLOCK_MAGIC		0xABC
#define ZMR_ZKEY_VAL		((ZMR_ZKEY_UNLOCK_MAGIC) << (ZMR_ZKEY_SHIFT))
#define ZMR_IRQLN_SHIFT			7
#define ZMR_IRQLN_MASK			GENMASK_32(8, 7)
#define ZMR_IRQEN			BIT(2)
#define ZMR_RSTEN			BIT(1)
#define ZMR_WDEN			BIT(0)
#define ZMR_RSTLEN_32			3

#define CCR_OFFSET			0x4
#define CCR_CKEY_SHIFT			14
#define CCR_CKEY_MASK			GENMASK_32(25, 14)
#define CCR_CKEY_UNLOCK_MAGIC		0x248
#define CCR_CRV_SHIFT			2
#define CCR_CRV_MASK			GENMASK_32(13, 2)
#define CCR_CLKSEL_SHIFT		0
#define CCR_CLKSEL_MASK			GENMASK_32(1, 0)
#define CCR_CLKSEL_8			0
#define CCR_CLKSEL_64			1
#define CCR_CLKSEL_512			2
#define CCR_CLKSEL_4096			3
#define PRESCALE_8			8
#define PRESCALE_64			64
#define PRESCALE_512			512
#define PRESCALE_4096			4096

#define RESTART_OFFSET			0x8
#define RESTART_KEY_SHIFT		0
#define RESTART_KEY_MASK		GENMASK_32(15, 0)
#define RESTART_KEY_UNLOCK_MAGIC	0x1999

#define SR_OFFSET			0xC
#define SR_WDZ				BIT(0)

/*
 * Cadence watchdog instance data
 *
 * @base - Watchdog interface base address
 * @clk - Watchdog input clock
 * @wdt_chip - Watchdog chip instance
 * @prescaler - Calculated prescaler value
 * @ctrl_clksel - Register value matching prescaler selection
 * @timeout - Reset timeout in seconds
 * @min_timeout - Calculated min timeout
 * @max_timeout - Calculated max timeout
 * @rot - Reset on timeout selection
 */
struct cdns_wdt_device {
	vaddr_t base;
	struct clk *clk;
	struct wdt_chip wdt_chip;
	uint32_t prescaler;
	uint32_t ctrl_clksel;
	unsigned long timeout;
	unsigned long min_timeout;
	unsigned long max_timeout;
	bool rot;
};

static struct cdns_wdt_device *wdt_chip_to_wdt_device(struct wdt_chip *chip)
{
	return container_of(chip, struct cdns_wdt_device, wdt_chip);
}

static TEE_Result cdns_wdt_timeout_cnt(struct cdns_wdt_device *wdt,
				       unsigned long to_sec, uint32_t *count)
{
	unsigned long clock_f = clk_get_rate(wdt->clk);

	if (to_sec == 0)
		return TEE_ERROR_GENERIC;

	/*
	 * The counter is restarted with the value 0xNNNFFF,
	 * where NNN is the value of this field.
	 */
	*count = (to_sec * (clock_f / wdt->prescaler)) /
		 COUNTER_VALUE_DIVISOR;

	if (*count > COUNTER_MAX)
		return TEE_ERROR_BAD_PARAMETERS;

	return TEE_SUCCESS;
}

static TEE_Result cdns_wdt_configure_timeout(struct cdns_wdt_device *wdt)
{
	TEE_Result res = TEE_ERROR_GENERIC;
	uint32_t count = 0;
	unsigned int data = 0;

	res = cdns_wdt_timeout_cnt(wdt, wdt->timeout, &count);
	if (res)
		return res;

	count = (count << 2) & CCR_CRV_MASK;

	data = count | (CCR_CKEY_UNLOCK_MAGIC << CCR_CKEY_SHIFT) |
	       wdt->ctrl_clksel;
	io_write32(wdt->base + CCR_OFFSET, data);

	return TEE_SUCCESS;
}

static TEE_Result cdns_wdt_init(struct wdt_chip *chip,
				unsigned long *min_timeout,
				unsigned long *max_timeout)
{
	struct cdns_wdt_device *wdt = wdt_chip_to_wdt_device(chip);

	*min_timeout = wdt->min_timeout;
	*max_timeout = wdt->max_timeout;

	return TEE_SUCCESS;
}

static void cdns_wdt_start(struct wdt_chip *chip)
{
	struct cdns_wdt_device *wdt = wdt_chip_to_wdt_device(chip);
	unsigned int data = 0;

	if (cdns_wdt_configure_timeout(wdt))
		panic();

	data = ZMR_WDEN | (ZMR_RSTLEN_32  << ZMR_IRQLN_SHIFT) |
	       ZMR_ZKEY_VAL;

	if (wdt->rot)
		data |= ZMR_RSTEN;
	else
		data &= ~ZMR_RSTEN;

	io_write32(wdt->base + ZMR_OFFSET, data);
	io_write32(wdt->base + RESTART_OFFSET, RESTART_KEY_UNLOCK_MAGIC);
}

static void cdns_wdt_stop(struct wdt_chip *chip)
{
	struct cdns_wdt_device *wdt = wdt_chip_to_wdt_device(chip);

	io_write32(wdt->base + ZMR_OFFSET,
		   ZMR_ZKEY_VAL & (~ZMR_ZKEY_VAL));
}

static void cdns_wdt_ping(struct wdt_chip *chip)
{
	struct cdns_wdt_device *wdt = wdt_chip_to_wdt_device(chip);

	io_write32(wdt->base + RESTART_OFFSET, RESTART_KEY_UNLOCK_MAGIC);
}

static TEE_Result cdns_wdt_set_timeout(struct wdt_chip *chip,
				       unsigned long timeout)
{
	struct cdns_wdt_device *wdt = wdt_chip_to_wdt_device(chip);
	uint32_t regval = 0;

	wdt->timeout = timeout;
	regval = io_read32(wdt->base + ZMR_OFFSET);
	if (regval & ZMR_WDEN)
		cdns_wdt_start(chip);

	return TEE_SUCCESS;
}

static const struct wdt_ops cdns_wdt_ops = {
	.init = cdns_wdt_init,
	.start = cdns_wdt_start,
	.stop = cdns_wdt_stop,
	.ping = cdns_wdt_ping,
	.set_timeout = cdns_wdt_set_timeout,
};

static TEE_Result cdns_wdt_parse_fdt(struct cdns_wdt_device *wdt,
				     const void *fdt, int node)
{
	TEE_Result res = TEE_ERROR_GENERIC;
	struct dt_node_info dt_info = { };
	const fdt32_t *cuint = NULL;
	size_t size = 0;

	fdt_fill_device_info(fdt, &dt_info, node);

	if (dt_info.reg == DT_INFO_INVALID_REG ||
	    dt_info.reg_size == DT_INFO_INVALID_REG_SIZE)
		panic();

	res = clk_dt_get_by_name(fdt, node, "wdclk", &wdt->clk);
	if (res)
		return res;

	if (dt_map_dev(fdt, node, &wdt->base, &size, DT_MAP_AUTO))
		return TEE_ERROR_GENERIC;

	cuint = fdt_getprop(fdt, node, "timeout-sec", NULL);
	if (!cuint)
		return TEE_ERROR_BAD_PARAMETERS;

	wdt->timeout = fdt32_to_cpu(*cuint);
	if (!wdt->timeout)
		return TEE_ERROR_BAD_PARAMETERS;

	if (fdt_getprop(fdt, node, "reset-on-timeout", NULL))
		wdt->rot = true;
	else
		EMSG("reset-on-timeout not defined, will not reset device\n");

	return TEE_SUCCESS;
}

static TEE_Result cdns_wdt_setup(struct cdns_wdt_device *wdt,
				 const void *fdt, int node)
{
	TEE_Result res = TEE_SUCCESS;
	unsigned long clock_f = 0;
	unsigned long timeout = 0;

	res = cdns_wdt_parse_fdt(wdt, fdt, node);
	if (res)
		return res;

	clk_enable(wdt->clk);

	clock_f = clk_get_rate(wdt->clk);
	if (clock_f <= CLK_32KHZ) {
		wdt->prescaler = PRESCALE_8;
		wdt->ctrl_clksel = CCR_CLKSEL_8;
	} else if (clock_f <= CLK_32KHZ * PRESCALE_8) {
		wdt->prescaler = PRESCALE_64;
		wdt->ctrl_clksel = CCR_CLKSEL_64;
	} else if (clock_f <= CLK_32KHZ * PRESCALE_64) {
		wdt->prescaler = PRESCALE_512;
		wdt->ctrl_clksel = CCR_CLKSEL_512;
	} else {
		wdt->prescaler = PRESCALE_4096;
		wdt->ctrl_clksel = CCR_CLKSEL_4096;
	}

	timeout = (COUNTER_MAX * (clock_f / wdt->prescaler)) /
		 COUNTER_VALUE_DIVISOR;

	wdt->min_timeout = COUNTER_VALUE_DIVISOR / (clock_f / wdt->prescaler);
	wdt->max_timeout = timeout;

	return TEE_SUCCESS;
}

static TEE_Result cdns_wdt_register(struct cdns_wdt_device *wdt)
{
	TEE_Result res = TEE_ERROR_GENERIC;

	wdt->wdt_chip.ops = &cdns_wdt_ops;

	res = watchdog_register(&wdt->wdt_chip);
	if (res)
		return res;

	return TEE_SUCCESS;
}

static TEE_Result cdns_wdt_probe(const void *fdt, int node,
				 const void *compat_data __unused)
{
	int dt_status = fdt_get_status(fdt, node);
	struct cdns_wdt_device *wdt = NULL;
	TEE_Result res = TEE_ERROR_GENERIC;

	if (dt_status != DT_STATUS_OK_SEC)
		return TEE_ERROR_NODE_DISABLED;

	wdt = calloc(1, sizeof(*wdt));
	if (!wdt)
		return TEE_ERROR_OUT_OF_MEMORY;

	res = cdns_wdt_setup(wdt, fdt, node);
	if (res)
		goto err;

	res = cdns_wdt_register(wdt);
	if (res)
		goto err;

	return TEE_SUCCESS;

err:
	free(wdt);
	return res;
}

static const struct dt_device_match cdns_wdt_match_table[] = {
	{ .compatible = "cdns,wdt-r1p2" },
	{ }
};

DEFINE_DT_DRIVER(cdns_wdt_dt_driver) = {
	.name = "cdns-wdt",
	.match_table = cdns_wdt_match_table,
	.probe = cdns_wdt_probe,
};
