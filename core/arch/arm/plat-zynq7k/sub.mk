global-incdirs-y += .
srcs-y += main.c
srcs-y += plat_init.S
srcs-$(CFG_SCMI_MSG_DRIVERS) += scmi_server.c
srcs-$(CFG_PSCI_ARM32) += psci.c
