# SLH-DSA (FIPS 205): the vendored slhdsa-c sources in slhdsa/, unmodified
# (scripts/import-pqcp.sh of the verification setup pins them)
global-incdirs-y += slhdsa

srcs-y += slhdsa/sha2_256.c
srcs-y += slhdsa/sha2_512.c
srcs-y += slhdsa/sha3_api.c
srcs-y += slhdsa/sha3_f1600.c
srcs-y += slhdsa/slh_dsa.c
srcs-y += slhdsa/slh_prehash.c
srcs-y += slhdsa/slh_sha2.c
srcs-y += slhdsa/slh_shake.c
