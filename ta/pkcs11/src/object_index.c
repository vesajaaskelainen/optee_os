// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2026, Vaisala Oyj
 */

#include <assert.h>
#include <pkcs11_ta.h>
#include <string.h>
#include <tee_internal_api.h>
#include <util.h>

#include "attributes.h"
#include "object.h"
#include "object_index.h"
#include "pkcs11_attributes.h"
#include "pkcs11_token.h"

/*
 * CKA_ID and CKA_LABEL are kept in full up to this length, longer values
 * as a hash; PKCS#11 sets no length for either. CKA_UNIQUE_ID and the
 * values searches use for certificates are kept as a hash. The hash is
 * 64-bit FNV-1a: it only rules objects out, a hash that matches leaves
 * the decision to the attributes.
 */
#define INDEX_FULL_MAX		64

/* The values of the index, other than the class */
enum index_slot {
	SLOT_KEY_TYPE,
	SLOT_CERT_TYPE,
	SLOT_TOKEN,
	SLOT_PRIVATE,
	SLOT_ID,
	SLOT_LABEL,
	SLOT_UNIQUE_ID,
	SLOT_SUBJECT,
	SLOT_ISSUER,
	SLOT_SERIAL,
	SLOT_COUNT
};

/* Value slots kept as bytes in index->data when short enough */
#define SLOT_INLINE_COUNT	(SLOT_LABEL + 1)
/* Value slots kept as a hash when not inline, from SLOT_ID */
#define SLOT_HASH_COUNT		(SLOT_COUNT - SLOT_ID)
/* The 32-bit values kept inline: class, key and certificate type */
#define SMALL_MAX		4

/*
 * Index of a token object, one allocation. A value is present when its
 * bit is set in @present; inline in @data at @offs when its bit is set in
 * @inline_val. CKA_KEY_TYPE, CKA_CERTIFICATE_TYPE, CKA_TOKEN and
 * CKA_PRIVATE are kept inline up to 4 bytes, larger ones (not valid values)
 * leave the decision to the attributes; CKA_ID and CKA_LABEL up to
 * INDEX_FULL_MAX bytes. The other values, from CKA_ID, are kept as a hash
 * in @hash[slot - SLOT_ID].
 */
struct object_index {
	uint32_t class;
	uint16_t present;
	uint16_t inline_val;
	bool is_private;
	uint8_t offs[SLOT_INLINE_COUNT];
	uint32_t size[SLOT_COUNT];
	uint64_t hash[SLOT_HASH_COUNT];
	uint8_t data[];
};

/* offs[] holds offsets in data[] up to 255 */
static_assert(SLOT_ID * SMALL_MAX + 2 * INDEX_FULL_MAX <= UINT8_MAX + 1);

static const uint32_t slot_attr[SLOT_COUNT] = {
	[SLOT_KEY_TYPE] = PKCS11_CKA_KEY_TYPE,
	[SLOT_CERT_TYPE] = PKCS11_CKA_CERTIFICATE_TYPE,
	[SLOT_TOKEN] = PKCS11_CKA_TOKEN,
	[SLOT_PRIVATE] = PKCS11_CKA_PRIVATE,
	[SLOT_ID] = PKCS11_CKA_ID,
	[SLOT_LABEL] = PKCS11_CKA_LABEL,
	[SLOT_UNIQUE_ID] = PKCS11_CKA_UNIQUE_ID,
	[SLOT_SUBJECT] = PKCS11_CKA_SUBJECT,
	[SLOT_ISSUER] = PKCS11_CKA_ISSUER,
	[SLOT_SERIAL] = PKCS11_CKA_SERIAL_NUMBER,
};

/*
 * The template of a search, with the hash of each of its attribute values,
 * computed once for the objects of the search
 */
struct object_index_query {
	struct obj_attrs *template;
	uint64_t hash[];
};

/* FNV-1a, 64 bits */
static uint64_t index_hash(const uint8_t *p, size_t len)
{
	uint64_t h = 0xcbf29ce484222325ULL;
	size_t n = 0;

	for (n = 0; n < len; n++) {
		h ^= p[n];
		h *= 0x100000001b3ULL;
	}

	return h;
}

/* Bytes slot @slot keeps inline for a value of @size bytes */
static size_t slot_inline_size(unsigned int slot, uint32_t size)
{
	if (slot < SLOT_ID)
		return size <= SMALL_MAX ? size : 0;
	if (slot < SLOT_INLINE_COUNT)
		return size <= INDEX_FULL_MAX ? size : 0;
	return 0;
}

size_t object_index_size(const struct pkcs11_object *obj)
{
	const struct object_index *idx = obj->index;
	size_t size = 0;
	unsigned int n = 0;

	if (!idx)
		return 0;

	for (n = 0; n < SLOT_INLINE_COUNT; n++)
		if (idx->inline_val & BIT(n))
			size += idx->size[n];

	return sizeof(*idx) + size;
}

size_t object_index_min_size(void)
{
	return sizeof(struct object_index);
}

void object_index_free(struct pkcs11_object *obj)
{
	TEE_Free(obj->index);
	obj->index = NULL;
}

bool object_index_is_private(const struct pkcs11_object *obj,
			     bool *is_private)
{
	if (!obj->index)
		return false;

	*is_private = obj->index->is_private;
	return true;
}

void object_index_update(struct pkcs11_object *obj)
{
	struct obj_attrs *attrs = obj->attributes;
	struct object_index *idx = NULL;
	void *ptr[SLOT_COUNT] = { };
	uint32_t size[SLOT_COUNT] = { };
	uint16_t present = 0;
	size_t inline_size = 0;
	size_t offs = 0;
	unsigned int n = 0;

	object_index_free(obj);

	if (!attrs || !obj->token)
		return;

	for (n = 0; n < SLOT_COUNT; n++) {
		if (get_attribute_ptr(attrs, slot_attr[n], &ptr[n], &size[n]))
			continue;
		present |= BIT(n);
		inline_size += slot_inline_size(n, size[n]);
	}

	idx = TEE_Malloc(sizeof(*idx) + inline_size, TEE_MALLOC_FILL_ZERO);
	if (!idx)
		return;

	idx->class = get_class(attrs);
	idx->is_private = object_is_private(attrs);
	idx->present = present;

	for (n = 0; n < SLOT_COUNT; n++) {
		if (!(present & BIT(n)))
			continue;

		idx->size[n] = size[n];
		if (n < SLOT_INLINE_COUNT &&
		    slot_inline_size(n, size[n]) == size[n]) {
			idx->inline_val |= BIT(n);
			idx->offs[n] = offs;
			if (size[n])
				TEE_MemMove(idx->data + offs, ptr[n], size[n]);
			offs += size[n];
		} else if (n >= SLOT_ID) {
			idx->hash[n - SLOT_ID] = index_hash(ptr[n], size[n]);
		}
	}

	obj->index = idx;
}

static enum object_index_match match_slot(const struct object_index *idx,
					  unsigned int slot,
					  const void *ref, uint32_t size,
					  uint64_t ref_hash)
{
	/*
	 * As attributes_match_reference(), an attribute stored with an empty
	 * value matches nothing, not even an empty template value.
	 */
	if (!(idx->present & BIT(slot)) || !size || size != idx->size[slot])
		return OBJECT_INDEX_NO_MATCH;

	if (!(idx->inline_val & BIT(slot))) {
		if (slot >= SLOT_ID && ref_hash != idx->hash[slot - SLOT_ID])
			return OBJECT_INDEX_NO_MATCH;
		/* A hash match, or a value not kept: the attributes tell */
		return OBJECT_INDEX_UNKNOWN;
	}

	if (TEE_MemCompare(ref, idx->data + idx->offs[slot], size))
		return OBJECT_INDEX_NO_MATCH;

	return OBJECT_INDEX_MATCH;
}

/*
 * As check_access_attrs_against_token(): an object of a class the token
 * does not hold, or a private object for a public or SO session, is not
 * found.
 */
static bool index_access_ok(const struct object_index *idx,
			    struct pkcs11_session *session)
{
	switch (idx->class) {
	case PKCS11_CKO_SECRET_KEY:
	case PKCS11_CKO_PRIVATE_KEY:
	case PKCS11_CKO_PUBLIC_KEY:
	case PKCS11_CKO_DATA:
	case PKCS11_CKO_CERTIFICATE:
	case PKCS11_CKO_PROFILE:
		break;
	default:
		return false;
	}

	return !idx->is_private || (!pkcs11_session_is_public(session) &&
				    !pkcs11_session_is_so(session));
}

struct object_index_query *object_index_query_alloc(struct obj_attrs *template)
{
	struct object_index_query *query = NULL;
	uint8_t *cur = template->attrs;
	uint32_t n = 0;

	query = TEE_Malloc(sizeof(*query) +
			   template->attrs_count * sizeof(query->hash[0]),
			   TEE_MALLOC_FILL_ZERO);
	if (!query)
		return NULL;

	query->template = template;
	for (n = 0; n < template->attrs_count; n++) {
		struct pkcs11_attribute_head head = { };

		TEE_MemMove(&head, cur, sizeof(head));
		query->hash[n] = index_hash(cur + sizeof(head), head.size);
		cur += sizeof(head) + head.size;
	}

	return query;
}

void object_index_query_free(struct object_index_query *query)
{
	TEE_Free(query);
}

enum object_index_match object_index_match(struct pkcs11_object *obj,
					   struct pkcs11_session *session,
					   struct object_index_query *query)
{
	const struct object_index *idx = obj->index;
	struct obj_attrs *template = NULL;
	enum object_index_match result = OBJECT_INDEX_MATCH;
	enum object_index_match m = OBJECT_INDEX_MATCH;
	unsigned int slot = 0;
	uint8_t *cur = NULL;
	uint32_t n = 0;

	if (!idx || !query)
		return OBJECT_INDEX_UNKNOWN;

	if (!index_access_ok(idx, session))
		return OBJECT_INDEX_NO_MATCH;

	/*
	 * As object_matches_template(): each attribute of the template must
	 * be in the object with the same value; a hidden one never matches.
	 * Attributes the index does not hold leave the decision to the
	 * attributes, unless another one already rules the object out.
	 */
	template = query->template;
	cur = template->attrs;
	for (n = 0; n < template->attrs_count; n++) {
		struct pkcs11_attribute_head head = { };
		const void *ref = cur + sizeof(head);

		TEE_MemMove(&head, cur, sizeof(head));
		cur += sizeof(head) + head.size;

		if (attribute_is_hidden(&head))
			return OBJECT_INDEX_NO_MATCH;

		if (head.id == PKCS11_CKA_CLASS) {
			if (head.size != sizeof(idx->class) ||
			    TEE_MemCompare(ref, &idx->class,
					   sizeof(idx->class)))
				return OBJECT_INDEX_NO_MATCH;
			continue;
		}

		m = OBJECT_INDEX_UNKNOWN;
		for (slot = 0; slot < SLOT_COUNT; slot++) {
			if (slot_attr[slot] == head.id) {
				m = match_slot(idx, slot, ref, head.size,
					       query->hash[n]);
				break;
			}
		}

		if (m == OBJECT_INDEX_NO_MATCH)
			return OBJECT_INDEX_NO_MATCH;
		if (m == OBJECT_INDEX_UNKNOWN)
			result = OBJECT_INDEX_UNKNOWN;
	}

	return result;
}
