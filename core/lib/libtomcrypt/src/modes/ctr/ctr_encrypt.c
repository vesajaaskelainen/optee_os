/* LibTomCrypt, modular cryptographic library -- Tom St Denis */
/* SPDX-License-Identifier: Unlicense */
#include "tomcrypt_private.h"

/**
  @file ctr_encrypt.c
  CTR implementation, encrypt data, Tom St Denis
*/


#ifdef LTC_CTR_MODE

static void s_ctr_increment_counter(symmetric_CTR *ctr)
{
	int x;

	if (ctr->mode == CTR_COUNTER_LITTLE_ENDIAN) {
		for (x = 0; x < ctr->ctrlen; x++) {
			ctr->ctr[x] = (ctr->ctr[x] + 1) & 0xff;
			if (ctr->ctr[x])
				return;
		}
	} else {
		for (x = ctr->ecb.blocklen - 1; x >= ctr->ctrlen; x--) {
			ctr->ctr[x] = (ctr->ctr[x] + 1) & 0xff;
			if (ctr->ctr[x]) {
				return;
			}
		}
	}
}

/**
  CTR encrypt software implementation
  @param pt     Plaintext
  @param ct     [out] Ciphertext
  @param len    Length of plaintext (octets)
  @param ctr    CTR state
  @return CRYPT_OK if successful
*/
static int s_ctr_encrypt(const unsigned char *pt, unsigned char *ct, unsigned long len, symmetric_CTR *ctr)
{
   int err;
#ifdef LTC_FAST
   int x;
#endif

   while (len) {
      /* is the pad empty? */
      if (ctr->padlen == ctr->ecb.blocklen) {
         /* encrypt counter into pad */
         if ((err = ecb_encrypt_block(ctr->ctr, ctr->pad, &ctr->ecb)) != CRYPT_OK) {
            return err;
         }
         ctr->padlen = 0;
      }
#ifdef LTC_FAST
      if ((ctr->padlen == 0) && (len >= (unsigned long)ctr->ecb.blocklen)) {
         for (x = 0; x < ctr->ecb.blocklen; x += sizeof(LTC_FAST_TYPE)) {
            LTC_FAST_XOR3((unsigned char *)ct + x, (unsigned char *)pt + x, (unsigned char *)ctr->pad + x);
         }
       pt         += ctr->ecb.blocklen;
       ct         += ctr->ecb.blocklen;
       len        -= ctr->ecb.blocklen;
       ctr->padlen = ctr->ecb.blocklen;
       s_ctr_increment_counter(ctr);
       continue;
      }
#endif
      *ct++ = *pt++ ^ ctr->pad[ctr->padlen++];
      --len;

      /* done with one full block? if so, set counter for next block. */
      if (ctr->padlen == ctr->ecb.blocklen) {
         s_ctr_increment_counter(ctr);
      }
   }
   return CRYPT_OK;
}

/**
  CTR encrypt
  @param pt     Plaintext
  @param ct     [out] Ciphertext
  @param len    Length of plaintext (octets)
  @param ctr    CTR state
  @return CRYPT_OK if successful
*/
int ctr_encrypt(const unsigned char *pt, unsigned char *ct, unsigned long len, symmetric_CTR *ctr)
{
   unsigned long incr;
   int err;

   LTC_ARGCHK(pt != NULL || len == 0);
   LTC_ARGCHK(ct != NULL);
   LTC_ARGCHK(ctr != NULL);

   if ((err = cipher_is_valid(ctr->ecb.cipher)) != CRYPT_OK) {
       return err;
   }

   /* is blocklen/padlen valid? */
   if ((ctr->ecb.blocklen < 1) || (ctr->ecb.blocklen > (int)sizeof(ctr->ctr)) ||
       (ctr->padlen   < 0) || (ctr->padlen   > (int)sizeof(ctr->pad))) {
      return CRYPT_INVALID_ARG;
   }

#ifdef LTC_FAST
   if (ctr->ecb.blocklen % sizeof(LTC_FAST_TYPE)) {
      return CRYPT_INVALID_ARG;
   }
#endif

   if (cipher_descriptor[ctr->ecb.cipher]->accel_ctr_encrypt != NULL ) {
     /* handle acceleration only if not in the middle of a block, accelerator is present and length is >= a block size */
     if ((ctr->padlen == 0 || ctr->padlen == ctr->ecb.blocklen) && len >= (unsigned long)ctr->ecb.blocklen) {
       if ((err = cipher_descriptor[ctr->ecb.cipher]->accel_ctr_encrypt(pt, ct, len/ctr->ecb.blocklen, ctr->ctr, ctr->mode, &ctr->ecb.key)) != CRYPT_OK) {
         return err;
       }
       pt += (len / ctr->ecb.blocklen) * ctr->ecb.blocklen;
       ct += (len / ctr->ecb.blocklen) * ctr->ecb.blocklen;
       len %= ctr->ecb.blocklen;
       /* counter was changed by accelerator so mark pad empty (will need updating in s_ctr_encrypt()) */
       ctr->padlen = ctr->ecb.blocklen;
     }

     /* try to re-synchronize on a block boundary for maximum use of acceleration */
     incr = ctr->ecb.blocklen - ctr->padlen;
     if (len >= incr + (unsigned long)ctr->ecb.blocklen) {
       if ((err = s_ctr_encrypt(pt, ct, incr, ctr)) != CRYPT_OK) {
         return err;
       }
       pt += incr;
       ct += incr;
       len -= incr;
       return ctr_encrypt(pt, ct, len, ctr);
     }
   }

   return s_ctr_encrypt(pt, ct, len, ctr);
}

#endif
