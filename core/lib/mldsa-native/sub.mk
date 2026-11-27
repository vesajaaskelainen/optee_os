global-incdirs-y += include
global-incdirs-y += mldsa

# The multi-level build includes the API header once per parameter set and
# upstream's MLD_CHECK_APIS re-declares it against the implementation.
cflags-mldsa_all.c-y += -Wno-redundant-decls

srcs-y += mldsa_all.c
