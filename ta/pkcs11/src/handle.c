// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2014-2020, Linaro Limited
 */

#include <stdlib.h>
#include <tee_internal_api.h>

#include "handle.h"

/*
 * The entries are kept in chunks of a fixed size rather than in one
 * array: a client with many objects needs no large heap block, which a
 * heap holding many small objects may not have even with much memory
 * free.
 */
#define HANDLE_DB_CHUNK_ENTRIES	16

struct handle_db_chunk {
	struct handle_db_chunk *next;
	uint32_t used;
	struct handle_db_entry entries[HANDLE_DB_CHUNK_ENTRIES];
};

void handle_db_init(struct handle_db *db)
{
	TEE_MemFill(db, 0, sizeof(*db));
	db->next_handle = 1;
}

void handle_db_destroy(struct handle_db *db)
{
	struct handle_db_chunk *chunk = NULL;

	if (db) {
		while (db->chunks) {
			chunk = db->chunks;
			db->chunks = chunk->next;
			TEE_Free(chunk);
		}
	}
}

/* Entry of @handle, and the chunk holding it if @chunk is not NULL */
static struct handle_db_entry *find_entry(struct handle_db *db,
					  uint32_t handle,
					  struct handle_db_chunk **chunk)
{
	struct handle_db_chunk *c = NULL;
	uint32_t n = 0;

	if (!db || !handle)
		return NULL;

	for (c = db->chunks; c; c = c->next) {
		for (n = 0; n < HANDLE_DB_CHUNK_ENTRIES; n++) {
			if (c->entries[n].ptr &&
			    c->entries[n].handle == handle) {
				if (chunk)
					*chunk = c;
				return c->entries + n;
			}
		}
	}

	return NULL;
}

/*
 * Handle numbers come from a counter, so that a released handle does not
 * come back for another reference. Once the counter wrapped, skip the
 * numbers still in use. 0 is never used: it is the invalid handle.
 */
static uint32_t next_free_handle(struct handle_db *db)
{
	uint32_t handle = db->next_handle ? db->next_handle : 1;

	while (db->wrapped && find_entry(db, handle, NULL))
		handle = handle == UINT32_MAX ? 1 : handle + 1;

	if (handle == UINT32_MAX) {
		db->next_handle = 1;
		db->wrapped = true;
	} else {
		db->next_handle = handle + 1;
	}

	return handle;
}

uint32_t handle_get(struct handle_db *db, void *ptr)
{
	struct handle_db_entry *entry = NULL;
	struct handle_db_chunk *chunk = NULL;
	uint32_t n = 0;

	if (!db || !ptr)
		return 0;

	/* Try to find an empty location */
	for (chunk = db->chunks; chunk; chunk = chunk->next) {
		if (chunk->used == HANDLE_DB_CHUNK_ENTRIES)
			continue;
		for (n = 0; n < HANDLE_DB_CHUNK_ENTRIES; n++) {
			if (!chunk->entries[n].ptr) {
				entry = chunk->entries + n;
				break;
			}
		}
		if (entry)
			break;
	}

	if (!entry) {
		/* No location available, add a chunk */
		chunk = TEE_Malloc(sizeof(*chunk), TEE_MALLOC_FILL_ZERO);
		if (!chunk)
			return 0;
		chunk->next = db->chunks;
		db->chunks = chunk;
		entry = chunk->entries;
	}

	entry->handle = next_free_handle(db);
	entry->ptr = ptr;
	chunk->used++;

	return entry->handle;
}

void *handle_put(struct handle_db *db, uint32_t handle)
{
	struct handle_db_chunk *chunk = NULL;
	struct handle_db_chunk **prev = NULL;
	struct handle_db_entry *entry = NULL;
	void *p = NULL;

	entry = find_entry(db, handle, &chunk);
	if (!entry)
		return NULL;

	p = entry->ptr;
	entry->ptr = NULL;
	entry->handle = 0;

	chunk->used--;
	if (!chunk->used) {
		for (prev = &db->chunks; *prev != chunk; prev = &(*prev)->next)
			;
		*prev = chunk->next;
		TEE_Free(chunk);
	}

	return p;
}

void *handle_lookup(struct handle_db *db, uint32_t handle)
{
	struct handle_db_entry *entry = find_entry(db, handle, NULL);

	if (!entry)
		return NULL;

	return entry->ptr;
}

uint32_t handle_lookup_handle(struct handle_db *db, void *ptr)
{
	struct handle_db_chunk *chunk = NULL;
	uint32_t n = 0;

	if (db && ptr) {
		for (chunk = db->chunks; chunk; chunk = chunk->next)
			for (n = 0; n < HANDLE_DB_CHUNK_ENTRIES; n++)
				if (chunk->entries[n].ptr == ptr)
					return chunk->entries[n].handle;
	}

	return 0;
}
