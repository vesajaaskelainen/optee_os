// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2022, Vaisala
 *
 * Based on stm32mp1/scmi_server.c:
 * Copyright (c) 2019, STMicroelectronics
 */
#include <assert.h>
#include <compiler.h>
#include <confine_array_index.h>
#include <drivers/clk.h>
#include <drivers/clk_dt.h>
#include <drivers/zynq7k-clk.h>
#include <drivers/scmi-msg.h>
#include <drivers/scmi.h>
#include <initcall.h>
#include <mm/core_memprot.h>
#include <mm/core_mmu.h>
#include <platform_config.h>
#include <stdint.h>
#include <speculation_barrier.h>
#include <string.h>
#include <tee_api_defines.h>
#include <util.h>

#define TIMEOUT_US_1MS		1000

#define SCMI_CLOCK_NAME_SIZE	16

/*
 * struct zynq7k_scmi_clk - Data for the exposed clock
 * @clock_id: Clock identifier in RCC clock driver
 * @name: Clock string ID exposed to channel
 * @enabled: State of the SCMI clock
 */
struct zynq7k_scmi_clk {
	unsigned long clock_id;
	struct clk *clk;
	const char *name;
	bool enabled;
};

/* Locate all non-secure SMT message buffers in allocated area */
#define SMT_BUFFER_BASE		CFG_SCMI_SHM_BASE
#define SMT_BUFFER0_BASE	SMT_BUFFER_BASE
#define SMT_BUFFER1_BASE	(SMT_BUFFER_BASE + 0x200)

#if (SMT_BUFFER1_BASE + SMT_BUF_SLOT_SIZE > \
	CFG_SCMI_SHM_BASE + CFG_SCMI_SHM_SIZE)
#error "SCMI shared memory mismatch"
#endif

register_phys_mem(MEM_AREA_IO_NSEC, CFG_SCMI_SHM_BASE, CFG_SCMI_SHM_SIZE);

static struct zynq7k_scmi_clk zynq7k_scmi_clock[clk_max];

struct channel_resources {
	struct scmi_msg_channel *channel;
	struct zynq7k_scmi_clk *clock;
	size_t clock_count;
};

static const struct channel_resources scmi_channel[] = {
	[0] = {
		.channel = &(struct scmi_msg_channel){
			.shm_addr = { .pa = SMT_BUFFER0_BASE },
			.shm_size = SMT_BUF_SLOT_SIZE,
		},
		.clock = zynq7k_scmi_clock,
		.clock_count = ARRAY_SIZE(zynq7k_scmi_clock),
	},
};

static const struct channel_resources *find_resource(unsigned int channel_id)
{
	assert(channel_id < ARRAY_SIZE(scmi_channel));

	return scmi_channel + channel_id;
}

struct scmi_msg_channel *plat_scmi_get_channel(unsigned int channel_id)
{
	const size_t max_id = ARRAY_SIZE(scmi_channel);
	unsigned int confined_id = confine_array_index(channel_id, max_id);

	if (channel_id >= max_id)
		return NULL;

	return find_resource(confined_id)->channel;
}

static size_t __maybe_unused plat_scmi_protocol_count_paranoid(void)
{
	unsigned int n = 0;
	unsigned int count = 0;
	const size_t channel_count = ARRAY_SIZE(scmi_channel);

	for (n = 0; n < channel_count; n++)
		if (scmi_channel[n].clock_count)
			break;
	if (n < channel_count)
		count++;

	return count;
}

static const char vendor[] = "Xilinx";
static const char sub_vendor[] = "";

const char *plat_scmi_vendor_name(void)
{
	return vendor;
}

const char *plat_scmi_sub_vendor_name(void)
{
	return sub_vendor;
}

/* Currently supporting Clocks and Reset Domains */
static const uint8_t plat_protocol_list[] = {
	SCMI_PROTOCOL_ID_CLOCK,
	0 /* Null termination */
};

size_t plat_scmi_protocol_count(void)
{
	const size_t count = ARRAY_SIZE(plat_protocol_list) - 1;

	assert(count == plat_scmi_protocol_count_paranoid());

	return count;
}

const uint8_t *plat_scmi_protocol_list(unsigned int channel_id __unused)
{
	assert(plat_scmi_protocol_count_paranoid() ==
	       (ARRAY_SIZE(plat_protocol_list) - 1));

	return plat_protocol_list;
}

/*
 * Platform SCMI clocks
 */
static bool zynq7k_nsec_can_access_clock(struct zynq7k_scmi_clk *clock)
{
	/* Protect all debug related clocks */
	switch (clock->clock_id) {
	case dbg_trc_clk:
	case dbg_apb_clk:
		return false;

	default:
		/* All other clocks are fine */
		return true;
	}
}

static bool zynq7k_nsec_can_control_clock(struct zynq7k_scmi_clk *clock)
{
	/* All clocks affecting security subsystems are denied */

	/* If clock is completely protected -> deny it */
	if (!zynq7k_nsec_can_access_clock(clock))
		return false;

	switch (clock->clock_id) {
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
	case pcap_clk:
	case swdt_clk:
	case dbg_trc_clk:
	case dbg_apb_clk:
		return false;

	default:
		/* All other clocks are fine */
		return true;
	}
}

static struct zynq7k_scmi_clk *find_clock(unsigned int channel_id,
					  unsigned int scmi_id)
{
	const struct channel_resources *resource = find_resource(channel_id);
	size_t n = 0;

	if (resource) {
		for (n = 0; n < resource->clock_count; n++)
			if (n == scmi_id)
				return &resource->clock[n];
	}

	return NULL;
}

size_t plat_scmi_clock_count(unsigned int channel_id)
{
	const struct channel_resources *resource = find_resource(channel_id);

	if (!resource)
		return 0;

	return resource->clock_count;
}

const char *plat_scmi_clock_get_name(unsigned int channel_id,
				     unsigned int scmi_id)
{
	struct zynq7k_scmi_clk *clock = find_clock(channel_id, scmi_id);

	if (!clock || !zynq7k_nsec_can_access_clock(clock))
		return NULL;

	return clock->name;
}

int32_t plat_scmi_clock_rates_array(unsigned int channel_id,
				    unsigned int scmi_id, size_t start_index,
				    unsigned long *array, size_t *nb_elts)
{
	struct zynq7k_scmi_clk *clock = find_clock(channel_id, scmi_id);

	if (!clock)
		return SCMI_NOT_FOUND;

	if (!zynq7k_nsec_can_access_clock(clock))
		return SCMI_DENIED;

	DMSG("Channel %u scmi ID %u: clock(%s)->rates_array()",
	     channel_id, scmi_id, clock->name);

	/* Exposed clocks are currently fixed rate clocks */
	if (start_index)
		return SCMI_INVALID_PARAMETERS;

	if (!array)
		*nb_elts = 1;
	else if (*nb_elts == 1)
		*array = clk_get_rate(clock->clk);
	else
		return SCMI_GENERIC_ERROR;

	return SCMI_SUCCESS;
}

unsigned long plat_scmi_clock_get_rate(unsigned int channel_id,
				       unsigned int scmi_id)
{
	struct zynq7k_scmi_clk *clock = find_clock(channel_id, scmi_id);
	unsigned long rate = 0;

	if (!clock || !zynq7k_nsec_can_access_clock(clock))
		return 0;

	rate = clk_get_rate(clock->clk);

	DMSG("Channel %u scmi ID %u: clock(%s)->get_rate() = %ld",
	     channel_id, scmi_id, clock->name, rate);

	return rate;
}

int32_t plat_scmi_clock_set_rate(unsigned int channel_id __unused,
				 unsigned int scmi_id __unused,
				 unsigned long rate __unused)
{
	struct zynq7k_scmi_clk *clock = find_clock(channel_id, scmi_id);
	TEE_Result ret = TEE_ERROR_GENERIC;

	if (!clock || !zynq7k_nsec_can_access_clock(clock))
		return SCMI_DENIED;

	DMSG("Channel %u scmi ID %u: clock(%s)->set_rate() = %ld",
	     channel_id, scmi_id, clock->name, rate);

	ret = clk_set_rate(clock->clk, rate);
	if (ret)
		return SCMI_HARDWARE_ERROR;

	return SCMI_SUCCESS;
}

int32_t plat_scmi_clock_get_state(unsigned int channel_id, unsigned int scmi_id)
{
	struct zynq7k_scmi_clk *clock = find_clock(channel_id, scmi_id);
	int32_t state = 0;

	if (!clock || !zynq7k_nsec_can_access_clock(clock))
		return 0;

	state = clk_is_enabled(clock->clk);

	DMSG("Channel %u scmi ID %u: clock(%s)->get_state() = %d",
	     channel_id, scmi_id, clock->name, state);

	return state;
}

int32_t plat_scmi_clock_set_state(unsigned int channel_id, unsigned int scmi_id,
				  bool enable_not_disable)
{
	struct zynq7k_scmi_clk *clock = find_clock(channel_id, scmi_id);

	if (!clock)
		return SCMI_NOT_FOUND;

	if (!zynq7k_nsec_can_control_clock(clock)) {
		DMSG("DENIED: SCMI clock %s (%u) set state", clock->name,
		     scmi_id);
		return SCMI_DENIED;
	}

	if (enable_not_disable) {
		if (!clk_is_enabled(clock->clk)) {
			DMSG("SCMI clock %s (%u) enable", clock->name,
			     scmi_id);
			clk_enable(clock->clk);
		}
	} else {
		if (clk_is_enabled(clock->clk)) {
			DMSG("SCMI clock %s (%u) disable", clock->name,
			     scmi_id);
			clk_disable(clock->clk);
		}
	}

	return SCMI_SUCCESS;
}

/*
 * Initialize platform SCMI resources
 */
static TEE_Result zynq7k_init_scmi_server(void)
{
	size_t i = 0;
	size_t j = 0;

	for (i = 0; i < ARRAY_SIZE(scmi_channel); i++) {
		const struct channel_resources *res = scmi_channel + i;
		struct scmi_msg_channel *chan = res->channel;

		/* Enforce non-secure shm mapped as device memory */
		chan->shm_addr.va = (vaddr_t)phys_to_virt(chan->shm_addr.pa,
							  MEM_AREA_IO_NSEC, 1);
		assert(chan->shm_addr.va);

		scmi_smt_init_agent_channel(chan);

		for (j = 0; j < res->clock_count; j++) {
			struct zynq7k_scmi_clk *clk = &res->clock[j];

			clk->clock_id = j;
			clk->clk = zynq7k_clock_id_to_clk(clk->clock_id);
			assert(clk->clk);

			clk->name = clk->clk->name;

			if (!clk->name ||
			    strlen(clk->name) >= SCMI_CLOCK_NAME_SIZE)
				panic("SCMI clock name invalid");
		}
	}

	return TEE_SUCCESS;
}

driver_init_late(zynq7k_init_scmi_server);
