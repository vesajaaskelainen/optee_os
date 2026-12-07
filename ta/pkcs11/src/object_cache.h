/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Copyright (c) 2026, Vaisala Oyj
 */

#ifndef PKCS11_TA_OBJECT_CACHE_H
#define PKCS11_TA_OBJECT_CACHE_H

#include <stdbool.h>
#include <stddef.h>

struct obj_attrs;
struct pkcs11_object;

/*
 * Cache of the attributes of token objects: an arena of
 * CFG_PKCS11_TA_OBJ_CACHE_SIZE bytes, apart from the TA heap. Attributes
 * loaded from secure storage go to the arena; when it is full, the
 * attributes of the token objects least recently used, not in the current
 * command, are dropped (wiped) to make room, to be loaded again when
 * needed. Attributes that do not fit, and those of objects created or
 * modified, are in the heap for the current command, then moved to the
 * arena, or dropped, at its end. Session objects are not cached: they have
 * no storage to load them again from.
 *
 * With CFG_PKCS11_TA_OBJ_CACHE_SIZE = 0, there is no arena, and the
 * attributes of token objects stay in the heap as long as they are
 * loaded, as without cache.
 *
 * The TEE key object of a token object, kept for later operations, is
 * freed with its attributes, and at the end of each command beyond the
 * CFG_PKCS11_TA_TEE_KEYS_MAX token objects used last, with or without
 * arena.
 */

/* object_cache_init() - Set up the arena, at TA start */
void object_cache_init(void);

/* object_cache_command_start() - A command starts: a new recency mark */
void object_cache_command_start(void);

/*
 * object_cache_command_end() - A command ends: move the attributes of
 * token objects in the heap to the arena, or drop them, and free the TEE
 * key objects beyond CFG_PKCS11_TA_TEE_KEYS_MAX
 */
void object_cache_command_end(void);

/* object_cache_touch() - Mark @obj used by the current command */
void object_cache_touch(struct pkcs11_object *obj);

/*
 * object_cache_release() - Let the cache drop @obj in the current command
 *
 * For an object the command loaded only to look at it, such as one a
 * search matched: it stays loaded as the most recent of the objects the
 * cache may drop, which the next loads of the command can evict.
 */
void object_cache_release(struct pkcs11_object *obj);

/*
 * object_cache_alloc() - Allocate @size bytes of attributes in the arena
 *
 * Drops the attributes of token objects least recently used, not in the
 * current command, as needed. Return NULL if they do not fit, or without
 * arena.
 */
struct obj_attrs *object_cache_alloc(size_t size);

/* object_attrs_free() - Free attributes, from the arena or the heap */
void object_attrs_free(struct obj_attrs *attrs);

/* object_cache_holds() - Whether @attrs lies in the arena */
bool object_cache_holds(const struct obj_attrs *attrs);

#endif /*PKCS11_TA_OBJECT_CACHE_H*/
