global-incdirs-y += include
global-incdirs-y += mlkem

# The multi-level build includes the API header once per parameter set and
# upstream's MLK_CHECK_APIS re-declares it against the implementation.
cflags-mlkem_all.c-y += -Wno-redundant-decls

srcs-y += mlkem_all.c
