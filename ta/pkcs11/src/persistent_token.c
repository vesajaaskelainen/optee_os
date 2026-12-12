// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2018-2020, Linaro Limited
 */

#include <assert.h>
#include <pkcs11_ta.h>
#include <string.h>
#include <string_ext.h>
#include <tee_internal_api_extensions.h>
#include <util.h>

#include "attributes.h"
#include "object_cache.h"
#include "object_index.h"
#include "pkcs11_token.h"
#include "pkcs11_helpers.h"

#define PERSISTENT_OBJECT_ID_LEN	32

/*
 * Token persistent objects
 *
 * The persistent objects are each identified by a UUID.
 * The persistent object database stores the list of the UUIDs registered. For
 * each it is expected that a file of ID "UUID" is stored in the TA secure
 * storage.
 */
static TEE_Result get_db_file_name(struct ck_token *token,
				   char *name, size_t size)
{
	int n = snprintf(name, size, "token.db.%u", get_token_id(token));

	if (n < 0 || (size_t)n >= size)
		return TEE_ERROR_SECURITY;
	else
		return TEE_SUCCESS;
}

static TEE_Result open_db_file(struct ck_token *token,
			       TEE_ObjectHandle *out_hdl)
{
	char file[PERSISTENT_OBJECT_ID_LEN] = { };
	TEE_Result res = TEE_ERROR_GENERIC;

	res = get_db_file_name(token, file, sizeof(file));
	if (res)
		return res;

	return TEE_OpenPersistentObject(TEE_STORAGE_PRIVATE, file, sizeof(file),
					TEE_DATA_FLAG_ACCESS_READ |
					TEE_DATA_FLAG_ACCESS_WRITE,
					out_hdl);
}

enum pkcs11_rc update_persistent_db(struct ck_token *token)
{
	TEE_Result res = TEE_ERROR_GENERIC;
	TEE_ObjectHandle db_hdl = TEE_HANDLE_NULL;

	res = open_db_file(token, &db_hdl);
	if (res) {
		EMSG("Failed to open token persistent db: %#"PRIx32, res);
		return tee2pkcs_error(res);
	}
	res = TEE_WriteObjectData(db_hdl, token->db_main,
				  sizeof(*token->db_main));
	TEE_CloseObject(db_hdl);
	if (res) {
		EMSG("Failed to write to token persistent db: %#"PRIx32, res);
		return tee2pkcs_error(res);
	}

	return PKCS11_CKR_OK;
}

static enum pkcs11_rc do_hash(uint32_t user, const uint8_t *pin,
			      size_t pin_size, uint32_t salt,
			      uint8_t hash[TEE_MAX_HASH_SIZE])
{
	TEE_Result res = TEE_SUCCESS;
	TEE_OperationHandle oh = TEE_HANDLE_NULL;
	size_t sz = TEE_MAX_HASH_SIZE;

	res = TEE_AllocateOperation(&oh, TEE_ALG_SHA256, TEE_MODE_DIGEST, 0);
	if (res)
		return tee2pkcs_error(res);

	TEE_DigestUpdate(oh, &user, sizeof(user));
	TEE_DigestUpdate(oh, &salt, sizeof(salt));
	res = TEE_DigestDoFinal(oh, pin, pin_size, hash, &sz);
	TEE_FreeOperation(oh);

	if (res)
		return PKCS11_CKR_GENERAL_ERROR;

	memset(hash + sz, 0, TEE_MAX_HASH_SIZE - sz);
	return PKCS11_CKR_OK;
}

enum pkcs11_rc hash_pin(enum pkcs11_user_type user, const uint8_t *pin,
			size_t pin_size, uint32_t *salt,
			uint8_t hash[TEE_MAX_HASH_SIZE])
{
	enum pkcs11_rc rc = PKCS11_CKR_OK;
	uint32_t s = 0;

	TEE_GenerateRandom(&s, sizeof(s));
	if (!s)
		s++;

	rc = do_hash(user, pin, pin_size, s, hash);
	if (!rc)
		*salt = s;
	return rc;
}

enum pkcs11_rc verify_pin(enum pkcs11_user_type user, const uint8_t *pin,
			  size_t pin_size, uint32_t salt,
			  const uint8_t hash[TEE_MAX_HASH_SIZE])
{
	uint8_t tmp_hash[TEE_MAX_HASH_SIZE] = { 0 };
	enum pkcs11_rc rc = PKCS11_CKR_OK;

	rc = do_hash(user, pin, pin_size, salt, tmp_hash);
	if (rc)
		return rc;

	if (buf_compare_ct(tmp_hash, hash, TEE_MAX_HASH_SIZE))
		rc = PKCS11_CKR_PIN_INCORRECT;

	return rc;
}

#if defined(CFG_PKCS11_TA_AUTH_TEE_IDENTITY)
enum pkcs11_rc setup_so_identity_auth_from_client(struct ck_token *token)
{
	TEE_Identity identity = { };
	TEE_Result res = TEE_SUCCESS;

	res = TEE_GetPropertyAsIdentity(TEE_PROPSET_CURRENT_CLIENT,
					"gpd.client.identity", &identity);
	if (res != TEE_SUCCESS) {
		EMSG("TEE_GetPropertyAsIdentity: returned %#"PRIx32, res);
		return PKCS11_CKR_PIN_INVALID;
	}

	/* Do not implicitly enroll an unauthenticated client as SO. */
	if (identity.login == TEE_LOGIN_PUBLIC)
		return PKCS11_CKR_PIN_INCORRECT;

	TEE_MemMove(&token->db_main->so_identity, &identity, sizeof(identity));
	token->db_main->flags |= PKCS11_CKFT_PROTECTED_AUTHENTICATION_PATH;

	token->db_main->so_pin_salt = 0;

	return PKCS11_CKR_OK;
}

enum pkcs11_rc setup_identity_auth_from_pin(struct ck_token *token,
					    enum pkcs11_user_type user_type,
					    const uint8_t *pin,
					    size_t pin_size)
{
	TEE_Identity identity = { };
	TEE_Result res = TEE_SUCCESS;
	uint32_t flags_clear = 0;
	uint32_t flags_set = 0;
	char *acl_string = NULL;
	char *uuid_str = NULL;

	assert(token->db_main->flags &
	       PKCS11_CKFT_PROTECTED_AUTHENTICATION_PATH);

	if (!pin) {
		/* Use client identity */
		res = TEE_GetPropertyAsIdentity(TEE_PROPSET_CURRENT_CLIENT,
						"gpd.client.identity",
						&identity);
		if (res != TEE_SUCCESS) {
			EMSG("TEE_GetPropertyAsIdentity: returned %#"PRIx32,
			     res);
			return PKCS11_CKR_PIN_INVALID;
		}
	} else {
		/* Parse PIN ACL string: <login type>:<client id> */
		acl_string = TEE_Malloc(pin_size + 1, TEE_MALLOC_FILL_ZERO);
		if (!acl_string)
			return PKCS11_CKR_DEVICE_MEMORY;
		TEE_MemMove(acl_string, pin, pin_size);

		uuid_str = strstr(acl_string, ":");
		if (uuid_str)
			uuid_str++;
		if (strcmp(PKCS11_AUTH_TEE_IDENTITY_PUBLIC, acl_string) == 0) {
			identity.login = TEE_LOGIN_PUBLIC;
		} else if (strstr(acl_string, PKCS11_AUTH_TEE_IDENTITY_USER) ==
			   acl_string) {
			identity.login = TEE_LOGIN_USER;
		} else if (strstr(acl_string, PKCS11_AUTH_TEE_IDENTITY_GROUP) ==
			   acl_string) {
			identity.login = TEE_LOGIN_GROUP;
		} else {
			EMSG("Invalid PIN ACL string - login");
			TEE_Free(acl_string);
			return PKCS11_CKR_PIN_INVALID;
		}

		if (identity.login != TEE_LOGIN_PUBLIC) {
			if (!uuid_str) {
				EMSG("Invalid PIN ACL string - colon");
				TEE_Free(acl_string);
				return PKCS11_CKR_PIN_INVALID;
			}

			res = tee_uuid_from_str(&identity.uuid, uuid_str);
			if (res) {
				EMSG("Invalid PIN ACL string - client id");
				TEE_Free(acl_string);
				return PKCS11_CKR_PIN_INVALID;
			}
		}

		TEE_Free(acl_string);
	}

	switch (user_type) {
	case PKCS11_CKU_SO:
		token->db_main->so_pin_count = 0;
		token->db_main->so_pin_salt = 0;
		flags_clear = PKCS11_CKFT_SO_PIN_COUNT_LOW |
			      PKCS11_CKFT_SO_PIN_FINAL_TRY |
			      PKCS11_CKFT_SO_PIN_LOCKED |
			      PKCS11_CKFT_SO_PIN_TO_BE_CHANGED;

		TEE_MemMove(&token->db_main->so_identity, &identity,
			    sizeof(identity));
		break;
	case PKCS11_CKU_USER:
		token->db_main->user_pin_count = 0;
		token->db_main->user_pin_salt = 0;
		flags_clear = PKCS11_CKFT_USER_PIN_COUNT_LOW |
			      PKCS11_CKFT_USER_PIN_FINAL_TRY |
			      PKCS11_CKFT_USER_PIN_LOCKED |
			      PKCS11_CKFT_USER_PIN_TO_BE_CHANGED;
		flags_set = PKCS11_CKFT_USER_PIN_INITIALIZED;

		TEE_MemMove(&token->db_main->user_identity, &identity,
			    sizeof(identity));
		break;
	default:
		return PKCS11_CKR_FUNCTION_FAILED;
	}

	token->db_main->flags &= ~flags_clear;
	token->db_main->flags |= flags_set;

	return PKCS11_CKR_OK;
}

enum pkcs11_rc verify_identity_auth(struct ck_token *token,
				    enum pkcs11_user_type user_type)
{
	TEE_Identity identity = { };
	TEE_Result res = TEE_SUCCESS;

	assert(token->db_main->flags &
	       PKCS11_CKFT_PROTECTED_AUTHENTICATION_PATH);

	res = TEE_GetPropertyAsIdentity(TEE_PROPSET_CURRENT_CLIENT,
					"gpd.client.identity", &identity);
	if (res != TEE_SUCCESS) {
		EMSG("TEE_GetPropertyAsIdentity: returned %#"PRIx32, res);
		return PKCS11_CKR_PIN_INVALID;
	}

	if (user_type == PKCS11_CKU_SO) {
		if (TEE_MemCompare(&token->db_main->so_identity, &identity,
				   sizeof(identity)))
			return PKCS11_CKR_PIN_INCORRECT;
	} else if (user_type == PKCS11_CKU_USER) {
		if (TEE_MemCompare(&token->db_main->user_identity, &identity,
				   sizeof(identity)))
			return PKCS11_CKR_PIN_INCORRECT;
	} else {
		return PKCS11_CKR_PIN_INCORRECT;
	}

	return PKCS11_CKR_OK;
}
#endif /* CFG_PKCS11_TA_AUTH_TEE_IDENTITY */

/*
 * Release resources relate to persistent database
 */
void close_persistent_db(struct ck_token *token)
{
	if (!token)
		return;

	TEE_Free(token->db_main);
	token->db_main = NULL;
	token->db_obj_count = 0;
}

/*
 * The object database in the database file of the token: the number of
 * objects, then their UUIDs (struct token_persistent_objs). It is not
 * copied in memory: the object list of the token holds every registered
 * UUID, and the file is read and written in place.
 *
 * Each write to a persistent object is atomic, a sequence of them is not;
 * the order of the writes keeps the database usable if the TA stops
 * between two of them:
 * - registration writes the UUID past the last one, then the new count:
 *   stopped in between, the UUID lies past the count and is ignored;
 * - unregistration copies the last UUID over the one removed, then writes
 *   the count less one: stopped in between, the last UUID is there twice,
 *   which loading the database repairs (load_persistent_objects()).
 * In both cases the file of the object stays in secure storage unused,
 * as when the TA stops between the file and the database updates.
 */
#define DB_COUNT_OFFSET		sizeof(struct token_persistent_main)
#define DB_UUID_OFFSET(idx)	(DB_COUNT_OFFSET + \
				 sizeof(struct token_persistent_objs) + \
				 (idx) * sizeof(TEE_UUID))
/* UUIDs read at once when scanning the database, on the stack */
#define DB_UUID_CHUNK		8

static TEE_Result write_db_data(TEE_ObjectHandle db_hdl, size_t offset,
				const void *data, size_t size)
{
	TEE_Result res = TEE_ERROR_GENERIC;

	res = TEE_SeekObjectData(db_hdl, offset, TEE_DATA_SEEK_SET);
	if (res)
		return res;

	return TEE_WriteObjectData(db_hdl, data, size);
}

static TEE_Result read_db_uuids(TEE_ObjectHandle db_hdl, uint32_t first,
				TEE_UUID *uuids, size_t count)
{
	TEE_Result res = TEE_ERROR_GENERIC;
	size_t size = count * sizeof(TEE_UUID);

	res = TEE_SeekObjectData(db_hdl, DB_UUID_OFFSET(first),
				 TEE_DATA_SEEK_SET);
	if (res)
		return res;

	res = TEE_ReadObjectData(db_hdl, uuids, size, &size);
	if (!res && size != count * sizeof(TEE_UUID))
		res = TEE_ERROR_CORRUPT_OBJECT;

	return res;
}

static TEE_Result write_db_count(TEE_ObjectHandle db_hdl, uint32_t count)
{
	return write_db_data(db_hdl, DB_COUNT_OFFSET, &count, sizeof(count));
}

/* Index of @uuid in the object database, or -1 if not found */
static TEE_Result find_db_uuid(struct ck_token *token,
			       TEE_ObjectHandle db_hdl, const TEE_UUID *uuid,
			       int *idx)
{
	TEE_UUID uuids[DB_UUID_CHUNK] = { };
	TEE_Result res = TEE_ERROR_GENERIC;
	uint32_t first = 0;
	size_t n = 0;
	size_t i = 0;

	for (first = 0; first < token->db_obj_count; first += n) {
		n = MIN(token->db_obj_count - first, (uint32_t)DB_UUID_CHUNK);
		res = read_db_uuids(db_hdl, first, uuids, n);
		if (res)
			return res;

		for (i = 0; i < n; i++) {
			if (!TEE_MemCompare(uuids + i, uuid,
					    sizeof(TEE_UUID))) {
				*idx = first + i;
				return TEE_SUCCESS;
			}
		}
	}

	*idx = -1;
	return TEE_SUCCESS;
}

/* The token object of UUID @uuid, NULL if none */
static struct pkcs11_object *find_token_uuid(struct ck_token *token,
					     const TEE_UUID *uuid)
{
	struct pkcs11_object *obj = NULL;

	LIST_FOREACH(obj, &token->object_list, link)
		if (obj->uuid && !TEE_MemCompare(obj->uuid, uuid,
						 sizeof(TEE_UUID)))
			return obj;

	return NULL;
}

/* UUID for persistent object */
enum pkcs11_rc create_object_uuid(struct ck_token *token,
				  struct pkcs11_object *obj)
{
	assert(!obj->uuid);

	obj->uuid = &obj->uuid_val;
	obj->token = token;

	do {
		TEE_GenerateRandom(obj->uuid, sizeof(TEE_UUID));
	} while (find_token_uuid(token, obj->uuid));

	return PKCS11_CKR_OK;
}

void destroy_object_uuid(struct ck_token *token __unused,
			 struct pkcs11_object *obj)
{
	obj->uuid = NULL;
}

enum pkcs11_rc unregister_persistent_object(struct ck_token *token,
					    const TEE_UUID *uuid)
{
	TEE_ObjectHandle db_hdl = TEE_HANDLE_NULL;
	TEE_Result res = TEE_ERROR_GENERIC;
	TEE_UUID last_uuid = { };
	uint32_t last = 0;
	int idx = 0;

	if (!uuid)
		return PKCS11_CKR_OK;

	res = open_db_file(token, &db_hdl);
	if (res)
		return tee2pkcs_error(res);

	res = find_db_uuid(token, db_hdl, uuid, &idx);
	if (res)
		goto out;

	if (idx < 0) {
		DMSG("Cannot unregister an invalid persistent object");
		TEE_CloseObject(db_hdl);
		return PKCS11_RV_NOT_FOUND;
	}

	last = token->db_obj_count - 1;
	if ((uint32_t)idx != last) {
		res = read_db_uuids(db_hdl, last, &last_uuid, 1);
		if (res)
			goto out;

		res = write_db_data(db_hdl, DB_UUID_OFFSET(idx), &last_uuid,
				    sizeof(last_uuid));
		if (res)
			goto out;
	}

	res = write_db_count(db_hdl, last);
	if (res) {
		/* Put the UUID back, else loading repairs the duplicate */
		if ((uint32_t)idx != last &&
		    write_db_data(db_hdl, DB_UUID_OFFSET(idx), uuid,
				  sizeof(*uuid)))
			EMSG("Object database left with a duplicate UUID");
		goto out;
	}

	token->db_obj_count = last;

out:
	if (res)
		DMSG("Failed to update database: %#"PRIx32, res);
	TEE_CloseObject(db_hdl);

	return tee2pkcs_error(res);
}

/* Empty the object database, for the reinitialization of the token */
enum pkcs11_rc unregister_all_persistent_objects(struct ck_token *token)
{
	TEE_ObjectHandle db_hdl = TEE_HANDLE_NULL;
	TEE_Result res = TEE_ERROR_GENERIC;

	res = open_db_file(token, &db_hdl);
	if (res)
		return tee2pkcs_error(res);

	res = write_db_count(db_hdl, 0);
	if (!res) {
		token->db_obj_count = 0;
		/* The UUIDs past the count are unused: drop them */
		if (TEE_TruncateObjectData(db_hdl, DB_UUID_OFFSET(0)))
			DMSG("Failed to truncate the database");
	}

	TEE_CloseObject(db_hdl);

	return tee2pkcs_error(res);
}

enum pkcs11_rc register_persistent_object(struct ck_token *token,
					  const TEE_UUID *uuid)
{
	TEE_ObjectHandle db_hdl = TEE_HANDLE_NULL;
	TEE_Result res = TEE_ERROR_GENERIC;
	uint32_t count = token->db_obj_count;

	if (find_token_uuid(token, uuid))
		TEE_Panic(0);

	if (count == UINT32_MAX)
		return PKCS11_CKR_DEVICE_MEMORY;

	res = open_db_file(token, &db_hdl);
	if (res)
		return tee2pkcs_error(res);

	res = write_db_data(db_hdl, DB_UUID_OFFSET(count), uuid,
			    sizeof(*uuid));
	if (!res)
		res = write_db_count(db_hdl, count + 1);
	if (!res)
		token->db_obj_count = count + 1;

	TEE_CloseObject(db_hdl);

	return tee2pkcs_error(res);
}

/* Move the attributes of @obj from the cache to the heap, if there */
static enum pkcs11_rc attributes_to_heap(struct pkcs11_object *obj)
{
	size_t size = sizeof(*obj->attributes) + obj->attributes->attrs_size;
	struct obj_attrs *attrs = NULL;

	if (!object_cache_holds(obj->attributes))
		return PKCS11_CKR_OK;

	attrs = TEE_Malloc(size, TEE_USER_MEM_HINT_NO_FILL_ZERO);
	if (!attrs)
		return PKCS11_CKR_DEVICE_MEMORY;

	TEE_MemMove(attrs, obj->attributes, size);
	object_attrs_free(obj->attributes);
	obj->attributes = attrs;

	return PKCS11_CKR_OK;
}

enum pkcs11_rc load_persistent_object_attributes(struct pkcs11_object *obj)
{
	enum pkcs11_rc rc = PKCS11_CKR_GENERAL_ERROR;
	TEE_Result res = TEE_ERROR_GENERIC;
	TEE_ObjectHandle hdl = obj->attribs_hdl;
	TEE_ObjectInfo info = { };
	struct obj_attrs *attr = NULL;
	size_t read_bytes = 0;

	if (obj->attributes)
		return PKCS11_CKR_OK;

	if (hdl == TEE_HANDLE_NULL) {
		res = TEE_OpenPersistentObject(TEE_STORAGE_PRIVATE,
					       obj->uuid, sizeof(*obj->uuid),
					       TEE_DATA_FLAG_ACCESS_READ, &hdl);
		if (res) {
			EMSG("OpenPersistent failed %#"PRIx32, res);
			return tee2pkcs_error(res);
		}
	}

	TEE_MemFill(&info, 0, sizeof(info));
	res = TEE_GetObjectInfo1(hdl, &info);
	if (res) {
		EMSG("GetObjectInfo failed %#"PRIx32, res);
		rc = tee2pkcs_error(res);
		goto out;
	}

	/* The attributes are a header and the attrs_size bytes after it */
	if (info.dataSize < sizeof(*attr)) {
		EMSG("Object of %zu bytes", info.dataSize);
		rc = PKCS11_CKR_GENERAL_ERROR;
		goto out;
	}

	/* A load too large for the cache is served from the heap */
	attr = object_cache_alloc(info.dataSize);
	if (!attr)
		attr = TEE_Malloc(info.dataSize, TEE_MALLOC_FILL_ZERO);
	if (!attr) {
		rc = PKCS11_CKR_DEVICE_MEMORY;
		goto out;
	}

	res = TEE_ReadObjectData(hdl, attr, info.dataSize, &read_bytes);
	if (!res) {
		res = TEE_SeekObjectData(hdl, 0, TEE_DATA_SEEK_SET);
		if (res)
			EMSG("Seek to 0 failed %#"PRIx32, res);
	}

	if (res) {
		rc = tee2pkcs_error(res);
		EMSG("Read %zu bytes, failed %#"PRIx32,
		     read_bytes, res);
		goto out;
	}
	if (read_bytes != info.dataSize ||
	    attr->attrs_size > info.dataSize - sizeof(*attr)) {
		EMSG("Read %zu bytes, expected %zu",
		     read_bytes, info.dataSize);
		rc = PKCS11_CKR_GENERAL_ERROR;
		goto out;
	}

	/*
	 * An update that made the attributes smaller writes them, then
	 * truncates the object: interrupted in between, the object keeps a
	 * stale tail after them. Keep the attributes alone, in a block of
	 * their size, as the cache frees them by the size they give.
	 */
	if (attr->attrs_size < info.dataSize - sizeof(*attr)) {
		size_t size = sizeof(*attr) + attr->attrs_size;
		struct obj_attrs *exact = object_cache_alloc(size);

		if (!exact)
			exact = TEE_Malloc(size,
					   TEE_USER_MEM_HINT_NO_FILL_ZERO);
		if (!exact) {
			rc = PKCS11_CKR_DEVICE_MEMORY;
			goto out;
		}
		TEE_MemMove(exact, attr, size);
		attr->attrs_size = info.dataSize - sizeof(*attr);
		object_attrs_free(attr);
		attr = exact;
	}

	obj->attributes = attr;
	attr = NULL;
	object_cache_touch(obj);
	object_cache_count_load();

	rc = PKCS11_CKR_OK;

out:
	/*
	 * A failed read leaves the header as it read it, if at all: free
	 * the attributes by the size they were allocated for
	 */
	if (attr)
		attr->attrs_size = info.dataSize - sizeof(*attr);
	object_attrs_free(attr);
	/* Close object only if it was open from this function */
	if (obj->attribs_hdl == TEE_HANDLE_NULL)
		TEE_CloseObject(hdl);

	/*
	 * Objects stored before CKA_UNIQUE_ID was supported get one derived
	 * from their storage UUID, the same at each load, not stored: it is
	 * stored with the attributes when they change
	 */
	if (!rc && get_attribute_ptr(obj->attributes, PKCS11_CKA_UNIQUE_ID,
				     NULL, NULL) == PKCS11_RV_NOT_FOUND) {
		/* set_attribute() reallocates: attributes in the heap */
		rc = attributes_to_heap(obj);
		if (!rc)
			rc = set_stored_unique_id(&obj->attributes, obj->uuid);
		if (rc)
			release_persistent_object_attributes(obj);
	}

	/* The attributes are as when the index was built, if it was */
	if (!rc && !obj->index)
		object_index_update(obj);

	return rc;
}

void release_persistent_object_attributes(struct pkcs11_object *obj)
{
	object_attrs_free(obj->attributes);
	obj->attributes = NULL;
}

enum pkcs11_rc update_persistent_object_attributes(struct pkcs11_object *obj)
{
	TEE_Result res = TEE_ERROR_GENERIC;
	TEE_ObjectHandle hdl = TEE_HANDLE_NULL;
	uint32_t tee_obj_flags = TEE_DATA_FLAG_ACCESS_WRITE;
	size_t size = 0;

	assert(obj && obj->attributes);

	res = TEE_OpenPersistentObject(TEE_STORAGE_PRIVATE,
				       obj->uuid, sizeof(*obj->uuid),
				       tee_obj_flags, &hdl);
	if (res) {
		EMSG("OpenPersistent failed %#"PRIx32, res);
		return tee2pkcs_error(res);
	}

	size = sizeof(struct obj_attrs) + obj->attributes->attrs_size;

	res = TEE_WriteObjectData(hdl, obj->attributes, size);
	if (res)
		goto out;

	res = TEE_TruncateObjectData(hdl, size);

out:
	TEE_CloseObject(hdl);
	if (!res)
		object_index_update(obj);
	return tee2pkcs_error(res);
}

/*
 * Create the token objects of the @count UUIDs of the object database,
 * without their attributes. A UUID found twice can only be the last one,
 * left by an unregistration that did not complete: the count is then
 * written again without it.
 */
static void load_persistent_objects(struct ck_token *token,
				    TEE_ObjectHandle db_hdl, uint32_t count)
{
	TEE_UUID uuids[DB_UUID_CHUNK] = { };
	struct pkcs11_object *obj = NULL;
	uint32_t first = 0;
	size_t n = 0;
	size_t i = 0;

	for (first = 0; first < count; first += n) {
		n = MIN(count - first, (uint32_t)DB_UUID_CHUNK);
		if (read_db_uuids(db_hdl, first, uuids, n))
			TEE_Panic(0);

		for (i = 0; i < n; i++) {
			if (find_token_uuid(token, uuids + i)) {
				if (first + i != count - 1)
					TEE_Panic(0);

				IMSG("PKCS11 token %u: drop duplicate UUID",
				     get_token_id(token));
				if (write_db_count(db_hdl, count - 1))
					TEE_Panic(0);
				token->db_obj_count = count - 1;
				return;
			}

			/* Create an empty object instance */
			obj = create_token_object(NULL, uuids + i, token);
			if (!obj)
				TEE_Panic(0);

			LIST_INSERT_HEAD(&token->object_list, obj, link);
		}
	}

	token->db_obj_count = count;
}

/*
 * Return the token instance, either initialized from reset or initialized
 * from the token persistent state if found.
 */
struct ck_token *init_persistent_db(unsigned int token_id)
{
	struct ck_token *token = get_token(token_id);
	TEE_Result res = TEE_ERROR_GENERIC;
	TEE_ObjectHandle db_hdl = TEE_HANDLE_NULL;
	/* Copy of the main database; the object database stays in the file */
	struct token_persistent_main *db_main = NULL;
	struct token_persistent_objs db_objs = { };
	void *initial_data = NULL;
	uint32_t initial_data_size = 0;

	if (!token)
		return NULL;

	LIST_INIT(&token->object_list);
	LIST_INIT(&token->profile_objects);

	db_main = TEE_Malloc(sizeof(*db_main), TEE_MALLOC_FILL_ZERO);
	if (!db_main)
		goto error;

	res = open_db_file(token, &db_hdl);

	if (res == TEE_SUCCESS) {
		size_t size = 0;

		IMSG("PKCS11 token %u: load db", token_id);

		size = sizeof(*db_main);
		res = TEE_ReadObjectData(db_hdl, db_main, size, &size);
		if (res || size != sizeof(*db_main))
			TEE_Panic(0);

		size = sizeof(db_objs);
		res = TEE_ReadObjectData(db_hdl, &db_objs, size, &size);
		if (res || size != sizeof(db_objs))
			TEE_Panic(0);

		load_persistent_objects(token, db_hdl, db_objs.count);

	} else if (res == TEE_ERROR_ITEM_NOT_FOUND) {
		char file[PERSISTENT_OBJECT_ID_LEN] = { };

		IMSG("PKCS11 token %u: init db", token_id);

		TEE_MemFill(db_main, 0, sizeof(*db_main));
		TEE_MemFill(db_main->label, '*', sizeof(db_main->label));

		db_main->flags = PKCS11_CKFT_SO_PIN_TO_BE_CHANGED |
				 PKCS11_CKFT_USER_PIN_TO_BE_CHANGED |
				 PKCS11_CKFT_RNG |
				 PKCS11_CKFT_LOGIN_REQUIRED;

		res = get_db_file_name(token, file, sizeof(file));
		if (res)
			TEE_Panic(0);

		/*
		 * Object stores persistent state + persistent object
		 * references.
		 *
		 * Allocate the initial_data buffer to encompass the data from
		 * both db_main and db_objs. Since the initial data for the
		 * objects will be zeroed out upon creation, there’s no need
		 * to copy it from db_objs.
		 */
		initial_data_size = sizeof(*db_main) + sizeof(db_objs);
		initial_data = TEE_Malloc(initial_data_size,
					  TEE_MALLOC_FILL_ZERO);
		if (!initial_data) {
			EMSG("Failed to allocate initial_data buffer");
			goto error;
		}
		TEE_MemMove(initial_data, db_main, sizeof(*db_main));
		res = TEE_CreatePersistentObject(TEE_STORAGE_PRIVATE,
						 file, sizeof(file),
						 TEE_DATA_FLAG_ACCESS_READ |
						 TEE_DATA_FLAG_ACCESS_WRITE,
						 TEE_HANDLE_NULL,
						 initial_data,
						 initial_data_size,
						 &db_hdl);
		TEE_Free(initial_data);
		if (res) {
			EMSG("Failed to create db: %#"PRIx32, res);
			goto error;
		}

	} else {
		goto error;
	}

	token->db_main = db_main;
	TEE_CloseObject(db_hdl);

	return token;

error:
	TEE_Free(db_main);
	if (db_hdl != TEE_HANDLE_NULL)
		TEE_CloseObject(db_hdl);

	return NULL;
}
