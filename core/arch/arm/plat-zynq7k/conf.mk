PLATFORM_FLAVOR ?= zc702

include core/arch/arm/cpu/cortex-a9.mk

$(call force,CFG_TEE_CORE_NB_CORE,2)
$(call force,CFG_ARM32_core,y)
$(call force,CFG_GIC,y)
$(call force,CFG_CDNS_UART,y)
$(call force,CFG_PL310,y)
$(call force,CFG_PL310_LOCKED,y)
$(call force,CFG_SECURE_TIME_SOURCE_REE,y)
$(call force,CFG_CORE_HAS_GENERIC_TIMER,n)

# Xilinx Zynq-7000's Cortex-A9 core has been configured with Non-maskable FIQ
# (NMFI) support. This means that FIQ interrupts cannot be used in system
# designs as atomic contexts cannot mask FIQ out.
$(call force,CFG_CORE_WORKAROUND_ARM_NMFI,y)

# Override this to enable legacy platform SMC interface
CFG_ZYNQ7K_LEGACY_PLATFORM_SMC ?= n

ifeq ($(CFG_ZYNQ7K_LEGACY_PLATFORM_SMC),y)
# Legacy platform SMC handler support
else
# Enable secure monitor's platform handler support
$(call force,CFG_SM_PLATFORM_HANDLER,y)
endif

CFG_BOOT_SYNC_CPU ?= y
CFG_BOOT_SECONDARY_REQUEST ?= y
CFG_CRYPTO_SIZE_OPTIMIZATION ?= n
CFG_ENABLE_SCTLR_RR ?= y

# TrustZone DDR firewall is in steps of 64 MiB
# Use last 64 MiB of DDR (1 GiB) for OP-TEE
# Setup SHMEM's just below that area
CFG_TZDRAM_START  ?= 0x3C000000
CFG_TZDRAM_SIZE   ?= 0x04000000
CFG_SHMEM_START   ?= 0x3BF00000
CFG_SHMEM_SIZE    ?= 0x00100000
CFG_SCMI_SHM_BASE ?= 0xFFFFF000
CFG_SCMI_SHM_SIZE ?= 0x00001000

# Either clocks are pre-configured by ps7_init or if dynamic control is
# needed then they are controlled by OP-TEE
CFG_ZYNQ7K_CLK ?= y
ifeq ($(CFG_ZYNQ7K_CLK),y)
$(call force,CFG_DRIVERS_CLK,y)
endif

# Enable PSCI access for controlling CPU cores
CFG_PSCI_ARM32 ?= y
CFG_PSCI_ARM32_WAIT_CPU_ON ?= y

# Default enable SCMI PTA support
CFG_SCMI_PTA ?= y
ifeq ($(CFG_SCMI_PTA),y)
$(call force,CFG_SCMI_MSG_SMT,y)
$(call force,CFG_SCMI_MSG_SMT_THREAD_ENTRY,y,Mandated by CFG_SCMI_PTA)
$(call force,CFG_SCMI_MSG_DRIVERS,y,Mandated by CFG_SCMI_PTA)
ifeq ($(CFG_ZYNQ7K_CLK),y)
$(call force,CFG_SCMI_MSG_CLOCK,y)
endif
# $(call force,CFG_SCMI_MSG_RESET_DOMAIN,y)
endif

# By default disable HUK driver as it needs vendor implementation
CFG_ZYNQ7K_HUK ?= n

# Enable System Wathcdog Timer driver
CFG_CDNS_WDT ?= y

ifeq ($(CFG_CDNS_WDT),y)
$(call force,CFG_WDT,y)
$(call force,CFG_WDT_SM_HANDLER,y)
# Use default watchdog handler ID
$(call force,CFG_WDT_SM_HANDLER_ID,0x82003D06)
endif
