/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Copyright (c) 2026, Vaisala Oyj
 */

#ifndef PKCS11_TA_SLAB_H
#define PKCS11_TA_SLAB_H

#include <stddef.h>

/*
 * The records the TA keeps for each object for as long as the object
 * exists (struct pkcs11_object and its search index) are allocated in
 * pages of the heap shared by records of a size class, rather than one
 * heap block each. Records allocated during a command otherwise end up
 * between the blocks the command allocates and frees, and a heap holding
 * many objects is left in small free blocks that a larger request of an
 * operation cannot use, whatever the memory free.
 */

/* Zero-initialized memory for a record of @size bytes, NULL if none */
void *slab_alloc(size_t size);

/* Wipe and release @ptr from slab_alloc(), NULL is ignored */
void slab_free(void *ptr);

/* Heap a record of @size bytes takes, its share of the page included */
size_t slab_cost(size_t size);

#endif /*PKCS11_TA_SLAB_H*/
