// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2026, Vaisala Oyj
 */

#include <assert.h>
#include <compiler.h>
#include <stdint.h>
#include <string.h>
#include <tee_internal_api.h>
#include <util.h>

#include "slab.h"

/*
 * Heap block of a page, and the heap the allocator counts per block. When
 * the heap has no free block of SLAB_PAGE_SIZE, a page of half the size is
 * tried, down to SLAB_PAGE_MIN: the blocks a command frees around the page
 * it allocates are then used for pages too.
 */
#define SLAB_PAGE_SIZE		2048
#define SLAB_PAGE_MIN		512
#define SLAB_ALLOC_OVERHEAD	16

/*
 * Size classes, multiples of 16. A record larger than the last class is
 * allocated in the heap directly.
 */
static const uint16_t slab_class_size[] = { 64, 96, 128, 192, 256, 384 };

#define SLAB_CLASS_COUNT	ARRAY_SIZE(slab_class_size)

/*
 * @next: next page of the same class
 * @used: bit n set when slot n is in use
 * @slots: number of slots in the page
 * @size: size of a slot
 * @data: the slots
 */
struct slab_page {
	struct slab_page *next;
	uint32_t used;
	uint16_t slots;
	uint16_t size;
	uint8_t data[] __aligned(16);
};

/* used has a bit per slot */
static_assert((SLAB_PAGE_SIZE - sizeof(struct slab_page)) / 64 <= 32);

static struct slab_page *slab_pages[SLAB_CLASS_COUNT];

static int slab_class(size_t size)
{
	size_t n = 0;

	for (n = 0; n < SLAB_CLASS_COUNT; n++)
		if (size <= slab_class_size[n])
			return n;

	return -1;
}

static size_t slab_slots(unsigned int class, size_t page_size)
{
	return (page_size - sizeof(struct slab_page)) / slab_class_size[class];
}

static_assert(SLAB_PAGE_MIN - sizeof(struct slab_page) >= 384);

void *slab_alloc(size_t size)
{
	struct slab_page *page = NULL;
	int class = slab_class(size);
	unsigned int n = 0;

	if (!size)
		return NULL;

	if (class < 0)
		return TEE_Malloc(size, TEE_MALLOC_FILL_ZERO);

	for (page = slab_pages[class]; page; page = page->next)
		if (page->used != (uint32_t)(BIT64(page->slots) - 1))
			break;

	if (!page) {
		size_t page_size = SLAB_PAGE_SIZE;

		while (true) {
			page = TEE_Malloc(page_size, TEE_MALLOC_FILL_ZERO);
			if (page || page_size == SLAB_PAGE_MIN)
				break;
			page_size /= 2;
		}
		if (!page)
			return NULL;
		page->slots = slab_slots(class, page_size);
		page->size = slab_class_size[class];
		page->next = slab_pages[class];
		slab_pages[class] = page;
	}

	for (n = 0; n < page->slots; n++) {
		if (!(page->used & BIT(n))) {
			page->used |= BIT(n);
			return page->data + n * page->size;
		}
	}

	/* A page with a free slot was found or allocated */
	TEE_Panic(0);
	return NULL;
}

void slab_free(void *ptr)
{
	struct slab_page **prev = NULL;
	struct slab_page *page = NULL;
	uint8_t *p = ptr;
	size_t offs = 0;
	unsigned int n = 0;

	if (!ptr)
		return;

	for (n = 0; n < SLAB_CLASS_COUNT; n++) {
		for (prev = slab_pages + n; *prev; prev = &(*prev)->next) {
			page = *prev;
			if (p < page->data ||
			    p >= page->data + page->slots * page->size)
				continue;

			offs = p - page->data;
			assert(!(offs % page->size));
			memset(p, 0, page->size);
			page->used &= ~BIT(offs / page->size);
			if (!page->used) {
				*prev = page->next;
				TEE_Free(page);
			}
			return;
		}
	}

	/* Larger than the classes: from the heap */
	TEE_Free(ptr);
}

size_t slab_cost(size_t size)
{
	int class = slab_class(size);
	size_t slots = 0;

	if (class < 0)
		return ROUNDUP(size, 16) + SLAB_ALLOC_OVERHEAD;

	slots = slab_slots(class, SLAB_PAGE_SIZE);

	/* The slot, and a share of the rest of the page */
	return slab_class_size[class] +
	       (SLAB_PAGE_SIZE + SLAB_ALLOC_OVERHEAD -
		slots * slab_class_size[class] + slots - 1) / slots;
}
