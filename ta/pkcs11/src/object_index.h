/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Copyright (c) 2026, Vaisala Oyj
 */

#ifndef PKCS11_TA_OBJECT_INDEX_H
#define PKCS11_TA_OBJECT_INDEX_H

#include <stdbool.h>
#include <stddef.h>

struct obj_attrs;
struct object_index_query;
struct pkcs11_object;
struct pkcs11_session;

/*
 * Search index of a token object: the attributes searches use, kept in
 * memory while the object's attributes may not be, so that a search does
 * not have to load every object from secure storage to match its template.
 */
enum object_index_match {
	OBJECT_INDEX_NO_MATCH,	/* not found by the search */
	OBJECT_INDEX_MATCH,	/* found by the search */
	OBJECT_INDEX_UNKNOWN,	/* the attributes must be loaded to tell */
};

/*
 * object_index_update() - (Re)build the index of a token object
 *
 * From the object's attributes, which must be in memory. Called whenever
 * they are loaded or change. Without memory for it the object has no
 * index, and searches load it to match it.
 */
void object_index_update(struct pkcs11_object *obj);

/* object_index_free() - Free the index of an object */
void object_index_free(struct pkcs11_object *obj);

/* object_index_size() - Bytes allocated for the index of @obj, 0 if none */
size_t object_index_size(const struct pkcs11_object *obj);

/* object_index_min_size() - Bytes allocated for an index, at the least */
size_t object_index_min_size(void);

/*
 * object_index_is_private() - Whether @obj is private, from its index
 *
 * Return false if @obj has no index, otherwise true with @is_private set.
 */
bool object_index_is_private(const struct pkcs11_object *obj,
			     bool *is_private);

/*
 * object_index_query_alloc() - Prepare a search template for the index
 *
 * Hashes the values of @template once for all objects of the search. The
 * query refers to @template, which must outlive it. Return NULL without
 * memory, which object_index_match() takes as an index unable to tell.
 */
struct object_index_query *object_index_query_alloc(struct obj_attrs *template);

/* object_index_query_free() - Free a query */
void object_index_query_free(struct object_index_query *query);

/*
 * object_index_match() - What a search finds, from the index alone
 *
 * The decision of the access check against the session and of matching
 * the template of @query, as the search makes them from the attributes, or
 * OBJECT_INDEX_UNKNOWN if the index does not hold enough to tell, the
 * object has no index or @query is NULL.
 */
enum object_index_match object_index_match(struct pkcs11_object *obj,
					   struct pkcs11_session *session,
					   struct object_index_query *query);

#endif /*PKCS11_TA_OBJECT_INDEX_H*/
