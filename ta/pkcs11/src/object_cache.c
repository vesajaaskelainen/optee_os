// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2026, Vaisala Oyj
 */

#include <assert.h>
#include <compiler.h>
#include <malloc.h>
#include <stdint.h>
#include <sys/queue.h>
#include <tee_internal_api.h>
#include <trace.h>
#include <types_ext.h>

#include "attributes.h"
#include "object.h"
#include "object_cache.h"
#include "pkcs11_token.h"

#define CACHE_SIZE	CFG_PKCS11_TA_OBJ_CACHE_SIZE

static_assert(CFG_PKCS11_TA_TEE_KEYS_MAX >= 0);

/*
 * The arena must hold the attributes of the objects of a command, the
 * largest of which are a few kB (an ML-DSA-87 private key, a certificate):
 * a smaller arena would drop and load objects all the time. Objects that do
 * not fit are still served, from the heap, for the current command.
 */
static_assert(CACHE_SIZE == 0 || CACHE_SIZE >= 16 * 1024);

/* Recency mark of the current command, the age of an object counts from */
static uint32_t command_mark;

static void free_tee_key(struct pkcs11_object *obj)
{
	if (obj->key_handle == TEE_HANDLE_NULL)
		return;

	TEE_FreeTransientObject(obj->key_handle);
	obj->key_handle = TEE_HANDLE_NULL;
}

#if CACHE_SIZE > 0
static uint8_t cache_arena[CACHE_SIZE] __aligned(16);
static struct malloc_ctx *cache_ctx;

bool object_cache_holds(const struct obj_attrs *attrs)
{
	vaddr_t va = (vaddr_t)attrs;
	vaddr_t arena = (vaddr_t)cache_arena;

	return va >= arena && va < arena + sizeof(cache_arena);
}

void object_cache_init(void)
{
	cache_ctx = TEE_Malloc(raw_malloc_get_ctx_size(),
			       TEE_MALLOC_FILL_ZERO);
	if (!cache_ctx) {
		EMSG("No memory for the object cache, running without it");
		return;
	}

	raw_malloc_init_ctx(cache_ctx);
	raw_malloc_add_pool(cache_ctx, cache_arena, sizeof(cache_arena));
}

void object_attrs_free(struct obj_attrs *attrs)
{
	if (!attrs)
		return;

	if (object_cache_holds(attrs)) {
		/* Private keys are in them: wipe */
		raw_free(attrs, cache_ctx, true);
		return;
	}

	TEE_Free(attrs);
}

/* Whether @obj holds attributes the cache can drop, to load them again */
static bool object_is_evictable(struct pkcs11_object *obj)
{
	return obj->token && obj->attributes &&
	       obj->attribs_hdl == TEE_HANDLE_NULL &&
	       get_bool(obj->attributes, PKCS11_CKA_TOKEN);
}

/*
 * The token object least recently used whose attributes the cache can
 * drop, other than @keep and, if @not_current, those of the current
 * command. NULL if none.
 */
static struct pkcs11_object *lru_object(struct pkcs11_object *keep,
					bool not_current, bool in_arena)
{
	struct pkcs11_object *victim = NULL;
	struct pkcs11_object *obj = NULL;
	uint32_t victim_age = 0;
	unsigned int n = 0;

	for (n = 0; n < CFG_PKCS11_TA_TOKEN_COUNT; n++) {
		struct ck_token *token = get_token(n);

		if (!token)
			continue;

		LIST_FOREACH(obj, &token->object_list, link) {
			/* Unsigned: correct across a wrap of the mark */
			uint32_t age = command_mark - obj->last_use;

			if (obj == keep || !object_is_evictable(obj) ||
			    object_cache_holds(obj->attributes) != in_arena)
				continue;
			if (not_current && !age)
				continue;
			if (!victim || age > victim_age) {
				victim = obj;
				victim_age = age;
			}
		}
	}

	return victim;
}

/*
 * The TEE key object is built from the attributes: drop it with them. An
 * operation in progress has its own copy of the key.
 */
static void drop_attributes(struct pkcs11_object *obj)
{
	free_tee_key(obj);
	object_attrs_free(obj->attributes);
	obj->attributes = NULL;
}

/* Allocate in the arena, dropping objects not to @keep, as LRU */
static struct obj_attrs *arena_alloc(size_t size, struct pkcs11_object *keep,
				     bool not_current)
{
	struct pkcs11_object *victim = NULL;
	struct obj_attrs *attrs = NULL;

	if (!cache_ctx || size > sizeof(cache_arena))
		return NULL;

	while (true) {
		attrs = raw_malloc(0, 0, size, cache_ctx);
		if (attrs)
			break;

		victim = lru_object(keep, not_current, true);
		if (!victim)
			return NULL;

		drop_attributes(victim);
	}

	/* The allocator keeps the attributes within the arena */
	assert(object_cache_holds(attrs) &&
	       (vaddr_t)attrs + size <= (vaddr_t)cache_arena +
					 sizeof(cache_arena));

	return attrs;
}

struct obj_attrs *object_cache_alloc(size_t size)
{
	return arena_alloc(size, NULL, true);
}

static void arena_command_end(void)
{
	struct pkcs11_object *obj = NULL;
	struct obj_attrs *attrs = NULL;
	size_t size = 0;

	if (!cache_ctx)
		return;

	/*
	 * Attributes of token objects in the heap: created, modified, or
	 * too large for the arena when loaded. Move them to the arena,
	 * making room as LRU among the other objects, which nothing uses
	 * between commands, or drop them: they load again from storage.
	 */
	while (true) {
		obj = lru_object(NULL, false, false);
		if (!obj)
			break;

		size = sizeof(*obj->attributes) + obj->attributes->attrs_size;
		attrs = arena_alloc(size, obj, false);
		if (attrs) {
			TEE_MemMove(attrs, obj->attributes, size);
			/* Private keys are in them: wipe the heap copy */
			TEE_MemFill(obj->attributes, 0, size);
			TEE_Free(obj->attributes);
			obj->attributes = attrs;
		} else {
			drop_attributes(obj);
		}
	}
}
#else
bool object_cache_holds(const struct obj_attrs *attrs __unused)
{
	return false;
}

void object_cache_init(void)
{
}

void object_attrs_free(struct obj_attrs *attrs)
{
	TEE_Free(attrs);
}

struct obj_attrs *object_cache_alloc(size_t size __unused)
{
	return NULL;
}

static void arena_command_end(void)
{
}
#endif

/*
 * The TEE key objects kept for later operations hold OP-TEE core heap,
 * which all TAs share: keep those of the CFG_PKCS11_TA_TEE_KEYS_MAX token
 * objects used last, free the others, least recently used first.
 */
static void trim_tee_keys(void)
{
	struct pkcs11_object *victim = NULL;
	struct pkcs11_object *obj = NULL;
	uint32_t victim_age = 0;
	size_t count = 0;
	unsigned int n = 0;

	while (true) {
		victim = NULL;
		victim_age = 0;
		count = 0;

		for (n = 0; n < CFG_PKCS11_TA_TOKEN_COUNT; n++) {
			struct ck_token *token = get_token(n);

			if (!token)
				continue;

			LIST_FOREACH(obj, &token->object_list, link) {
				uint32_t age = command_mark - obj->last_use;

				if (obj->key_handle == TEE_HANDLE_NULL)
					continue;
				count++;
				if (!victim || age > victim_age) {
					victim = obj;
					victim_age = age;
				}
			}
		}

		if (count <= CFG_PKCS11_TA_TEE_KEYS_MAX)
			break;

		free_tee_key(victim);
	}
}

void object_cache_command_end(void)
{
	arena_command_end();
	trim_tee_keys();
}

void object_cache_command_start(void)
{
	command_mark++;
}

void object_cache_touch(struct pkcs11_object *obj)
{
	obj->last_use = command_mark;
}

void object_cache_release(struct pkcs11_object *obj)
{
	/* Unsigned: one command older than the current one */
	obj->last_use = command_mark - 1;
}
