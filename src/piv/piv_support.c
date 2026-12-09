/*
 * PIV support routines extracted from pico-openpgp (src/openpgp/openpgp.c).
 * Copyright (c) 2022 Pol Henarejos. AGPL-3.0.
 *
 * Only the code paths used by PIV are kept (key container storage, no DEK).
 */

#ifdef ESP_PLATFORM
#include "compat/esp_compat.h"
#define MBEDTLS_ALLOW_PRIVATE_ACCESS
#endif
#include "picokeys.h"
#include "piv.h"
#include "piv_support.h"
#include "mbedtls/constant_time.h"
#include "mbedtls/platform_util.h"

/* ---------------------------------------------------------------- PIN ---- */

static int pin_reset_retries_internal(const file_t *pin, bool force, bool commit) {
    if (!pin) {
        return PICOKEYS_ERR_NULL_PARAM;
    }
    file_t *pw_status = file_search_by_fid(EF_PW_PRIV, NULL, SPECIFY_EF);
    file_t *pw_retries = file_search_by_fid(EF_PW_RETRIES, NULL, SPECIFY_EF);
    if (!pw_status || !pw_retries) {
        return PICOKEYS_ERR_FILE_NOT_FOUND;
    }
    uint8_t p[64];
    uint16_t status_len = MIN(file_get_size(pw_status), sizeof(p));
    if (3u + (pin->fid & 0xfu) >= status_len || (pin->fid & 0xfu) >= file_get_size(pw_retries)) {
        return PICOKEYS_ERR_MEMORY_FATAL;
    }
    memcpy(p, file_get_data(pw_status), status_len);
    uint8_t retries = p[3 + (pin->fid & 0xf)];
    if (retries == 0 && force == false) {
        return PICOKEYS_ERR_BLOCKED;
    }
    uint8_t max_retries = file_get_data(pw_retries)[(pin->fid & 0xf)];
    p[3 + (pin->fid & 0xf)] = max_retries;
    int r = file_put_data(pw_status, CONST_BYTE_ARRAY(p, status_len));
    if (commit) {
        flash_commit();
    }
    return r;
}

int pin_reset_retries(const file_t *pin, bool force) {
    return pin_reset_retries_internal(pin, force, true);
}

static int pin_spend_retry(const file_t *pin, uint8_t *remaining) {
    if (!pin || !remaining) {
        return PICOKEYS_ERR_NULL_PARAM;
    }
    file_t *pw_status = file_search_by_fid(EF_PW_PRIV, NULL, SPECIFY_EF);
    if (!pw_status || !file_has_data(pw_status)) {
        return PICOKEYS_ERR_FILE_NOT_FOUND;
    }
    uint16_t status_len = file_get_size(pw_status);
    uint16_t retry_index = 3u + (pin->fid & 0xfu);
    if (status_len > 64u || retry_index >= status_len) {
        return PICOKEYS_ERR_MEMORY_FATAL;
    }
    uint8_t status[64];
    memcpy(status, file_get_data(pw_status), status_len);
    if (status[retry_index] == 0) {
        return PICOKEYS_ERR_BLOCKED;
    }
    *remaining = --status[retry_index];
    int r = file_put_data(pw_status, CONST_BYTE_ARRAY(status, status_len));
    if (r != PICOKEYS_OK) {
        return r;
    }
    flash_commit();
    if (!file_has_data(pw_status) || file_get_size(pw_status) != status_len || file_get_data(pw_status)[retry_index] != *remaining) {
        return PICOKEYS_ERR_MEMORY_FATAL;
    }
    return PICOKEYS_OK;
}

/* PIV always stores verifiers as [len, format=1, verifier(32)] (offset 2). */
int pin_check_verifier(const file_t *pin, const uint8_t *data, size_t len, uint8_t offset, bool *mismatch) {
    if (!file_has_data(pin)) {
        return SW_REFERENCE_NOT_FOUND();
    }
    if (mismatch) {
        *mismatch = false;
    }
    if (offset != 2 || file_get_size(pin) != sizeof(uint8_t[32]) + offset || file_get_data(pin)[1] != 1u) {
        return SW_CONDITIONS_NOT_SATISFIED();
    }
    uint8_t dhash[32];
    pin_derive_verifier(CONST_BYTE_ARRAY(data, len), dhash);
    uint8_t remaining = 0;
    int r = pin_spend_retry(pin, &remaining);
    if (r == PICOKEYS_ERR_BLOCKED) {
        return SW_PIN_BLOCKED();
    }
    if (r != PICOKEYS_OK) {
        return SW_MEMORY_FAILURE();
    }
    if (mbedtls_ct_memcmp(file_get_data(pin) + offset, dhash, sizeof(dhash)) != 0) {
        if (mismatch) {
            *mismatch = true;
        }
        if (remaining == 0) {
            return SW_PIN_BLOCKED();
        }
        return set_res_sw(0x63, 0xc0 | remaining);
    }
    if (pin_reset_retries(pin, true) != PICOKEYS_OK) {
        return SW_MEMORY_FAILURE();
    }
    return SW_OK();
}

/* --------------------------------------------------------------- keys ---- */

static int serialize_key(void *key_ctx, int type, uint8_t *kdata, size_t capacity, size_t *key_size) {
    if (!key_ctx || !kdata || !key_size) {
        return PICOKEYS_ERR_NULL_PARAM;
    }
    *key_size = 0;
    if (type == ALGO_RSA) {
        mbedtls_rsa_context *rsa = (mbedtls_rsa_context *) key_ctx;
        *key_size = mbedtls_mpi_size(&rsa->P) + mbedtls_mpi_size(&rsa->Q);
        if (*key_size > capacity || mbedtls_mpi_write_binary(&rsa->P, kdata, *key_size / 2) != 0 || mbedtls_mpi_write_binary(&rsa->Q, kdata + *key_size / 2, *key_size / 2) != 0) {
            return PICOKEYS_WRONG_DATA;
        }
    }
    else if (type == ALGO_ECDSA || type == ALGO_ECDH || type == ALGO_EDDSA) {
        mbedtls_ecp_keypair *ecdsa = (mbedtls_ecp_keypair *) key_ctx;
        size_t olen = 0;
        if (capacity < 2) {
            return PICOKEYS_WRONG_DATA;
        }
        kdata[0] = ecdsa->grp.id & 0xff;
        if (mbedtls_ecp_write_key_ext(ecdsa, &olen, kdata + 1, capacity - 1) != 0) {
            return PICOKEYS_WRONG_DATA;
        }
        *key_size = olen + 1;
    }
    else {
        return PICOKEYS_WRONG_DATA;
    }
    return PICOKEYS_OK;
}

int store_keys(void *key_ctx, int type, uint16_t key_id, bool use_kek) {
    if (!file_search_by_fid(key_id, NULL, SPECIFY_EF) || !openpgp_key_container_supported(key_id)) {
        return PICOKEYS_ERR_FILE_NOT_FOUND;
    }
    uint8_t kdata[4096 / 8];
    size_t key_size = 0;
    int r = serialize_key(key_ctx, type, kdata, sizeof(kdata), &key_size);
    if (r == PICOKEYS_OK) {
        r = openpgp_key_container_store(key_id, kdata, key_size, NULL, 0, !use_kek);
    }
    mbedtls_platform_zeroize(kdata, sizeof(kdata));
    if (r != PICOKEYS_OK) {
        return r;
    }
    flash_commit();
    return PICOKEYS_OK;
}

static int load_key_data(file_t *fkey, byte_buffer_t *out) {
    if (!file_has_data(fkey) || !out || out->len > out->capacity || (!out->data && out->capacity > 0)) {
        return PICOKEYS_WRONG_DATA;
    }
    if (!openpgp_key_container_is_marker(fkey)) {
        return PICOKEYS_WRONG_DATA;
    }
    return openpgp_key_container_read_private(fkey->fid, FILE_OBJECT_OPERATION_USE, true, out);
}

int load_private_key_rsa(mbedtls_rsa_context *ctx, file_t *fkey, bool use_dek) {
    (void) use_dek;
    uint8_t kdata[4096 / 8];
    byte_buffer_t key = BYTE_BUFFER(kdata, sizeof(kdata));
    int r = load_key_data(fkey, &key);
    size_t key_size = key.len;
    if (r != PICOKEYS_OK || key_size == 0 || key_size % 2 != 0) {
        mbedtls_platform_zeroize(kdata, sizeof(kdata));
        return r == PICOKEYS_OK ? PICOKEYS_WRONG_DATA : r;
    }
    r = PICOKEYS_WRONG_DATA;
    if (mbedtls_mpi_read_binary(&ctx->P, kdata, key_size / 2) == 0 &&
        mbedtls_mpi_read_binary(&ctx->Q, kdata + key_size / 2, key_size / 2) == 0 &&
        mbedtls_mpi_lset(&ctx->E, 0x10001) == 0 &&
        mbedtls_rsa_import(ctx, NULL, &ctx->P, &ctx->Q, NULL, &ctx->E) == 0 &&
        mbedtls_rsa_complete(ctx) == 0 &&
        mbedtls_rsa_check_privkey(ctx) == 0) {
        r = PICOKEYS_OK;
    }
    else {
        mbedtls_rsa_free(ctx);
    }
    mbedtls_platform_zeroize(kdata, sizeof(kdata));
    return r;
}

int load_private_key_ecdsa(mbedtls_ecp_keypair *ctx, file_t *fkey, bool use_dek) {
    (void) use_dek;
    uint8_t kdata[67]; // Worst case, 521 bit + 1 byte
    byte_buffer_t key = BYTE_BUFFER(kdata, sizeof(kdata));
    int r = load_key_data(fkey, &key);
    size_t key_size = key.len;
    if (r != PICOKEYS_OK || key_size < 2) {
        mbedtls_platform_zeroize(kdata, sizeof(kdata));
        return r == PICOKEYS_OK ? PICOKEYS_WRONG_DATA : r;
    }
    mbedtls_ecp_group_id gid = kdata[0];
    r = mbedtls_ecp_read_key(gid, ctx, kdata + 1, key_size - 1);
    mbedtls_platform_zeroize(kdata, sizeof(kdata));
    if (r != 0) {
        mbedtls_ecp_keypair_free(ctx);
        return PICOKEYS_EXEC_ERROR;
    }
    r = mbedtls_ecp_keypair_calc_public(ctx, random_fill_iterator, NULL);
    if (r != 0) {
        mbedtls_ecp_keypair_free(ctx);
        return PICOKEYS_EXEC_ERROR;
    }
    return PICOKEYS_OK;
}

void make_rsa_response(mbedtls_rsa_context *rsa) {
    memcpy(res_APDU, "\x7f\x49\x82\x00\x00", 5);
    res_APDU_size = 5;
    res_APDU[res_APDU_size++] = 0x81;
    res_APDU[res_APDU_size++] = 0x82;
    put_uint16_be(mbedtls_mpi_size(&rsa->N), res_APDU + res_APDU_size); res_APDU_size += 2;
    mbedtls_mpi_write_binary(&rsa->N, res_APDU + res_APDU_size, mbedtls_mpi_size(&rsa->N));
    res_APDU_size += mbedtls_mpi_size(&rsa->N);
    res_APDU[res_APDU_size++] = 0x82;
    res_APDU[res_APDU_size++] = mbedtls_mpi_size(&rsa->E) & 0xff;
    mbedtls_mpi_write_binary(&rsa->E, res_APDU + res_APDU_size, mbedtls_mpi_size(&rsa->E));
    res_APDU_size += mbedtls_mpi_size(&rsa->E);
    put_uint16_be(res_APDU_size - 5, res_APDU + 3);
}

void make_ecdsa_response(mbedtls_ecp_keypair *ecdsa) {
    uint8_t pt[MBEDTLS_ECP_MAX_PT_LEN];
    size_t plen = 0;
    mbedtls_ecp_point_write_binary(&ecdsa->grp, &ecdsa->Q, MBEDTLS_ECP_PF_UNCOMPRESSED, &plen, pt, sizeof(pt));
    res_APDU[res_APDU_size++] = 0x7f;
    res_APDU[res_APDU_size++] = 0x49;
    if (plen >= 128) {
        res_APDU[res_APDU_size++] = 0x81;
    }
    res_APDU[res_APDU_size++] = plen + (plen >= 128 ? 3 : 2);
    res_APDU[res_APDU_size++] = 0x86;
    if (plen >= 128) {
        res_APDU[res_APDU_size++] = 0x81;
    }
    res_APDU[res_APDU_size++] = plen;
    memcpy(res_APDU + res_APDU_size, pt, plen);
    res_APDU_size += plen;
}

/* ----------------------------------------------------------- metadata ---- */

static uint16_t piv_meta_fid(uint16_t fid) {
    return (uint16_t)((PIV_META_PREFIX << 8) | (fid & 0xff));
}

byte_array_t piv_meta_find(uint16_t fid) {
    file_t *ef = file_search(piv_meta_fid(fid));
    if (!file_has_data(ef)) {
        return BYTE_ARRAY(NULL, 0);
    }
    return BYTE_ARRAY(file_get_data(ef), file_get_size(ef));
}

int piv_meta_add(uint16_t fid, const_byte_array_t data) {
    if (!data.data || data.len == 0 || data.len > 32) {
        return PICOKEYS_ERR_NULL_PARAM;
    }
    file_t *ef = file_new(piv_meta_fid(fid));
    if (!ef) {
        return PICOKEYS_ERR_NO_MEMORY;
    }
    return file_put_data(ef, data) == PICOKEYS_OK ? PICOKEYS_OK : PICOKEYS_EXEC_ERROR;
}

int piv_meta_delete(uint16_t fid) {
    file_t *ef = file_search(piv_meta_fid(fid));
    if (!ef || !ef->data) {
        return PICOKEYS_OK;
    }
    if (flash_clear_file(ef) != PICOKEYS_OK) {
        return PICOKEYS_EXEC_ERROR;
    }
    flash_commit();
    return PICOKEYS_OK;
}

/* --------------------------------------------------------------- wipe ---- */

static const uint16_t piv_static_fids[] = {
    EF_PIV_ADMIN_DATA, EF_PIV_ATTESTATION, EF_PIV_MSCMAP, EF_PIV_MSROOTS1, EF_PIV_MSROOTS2,
    EF_PIV_MSROOTS3, EF_PIV_MSROOTS4, EF_PIV_MSROOTS5,
    EF_PIV_KEY_AUTHENTICATION, EF_PIV_KEY_CARDMGM, EF_PIV_KEY_SIGNATURE, EF_PIV_KEY_KEYMGM,
    EF_PIV_KEY_CARDAUTH, EF_PIV_KEY_RETIRED1, EF_PIV_KEY_RETIRED2, EF_PIV_KEY_RETIRED3,
    EF_PIV_KEY_RETIRED4, EF_PIV_KEY_RETIRED5, EF_PIV_KEY_RETIRED6, EF_PIV_KEY_RETIRED7,
    EF_PIV_KEY_RETIRED8, EF_PIV_KEY_RETIRED9, EF_PIV_KEY_RETIRED10, EF_PIV_KEY_RETIRED11,
    EF_PIV_KEY_RETIRED12, EF_PIV_KEY_RETIRED13, EF_PIV_KEY_RETIRED14, EF_PIV_KEY_RETIRED15,
    EF_PIV_KEY_RETIRED16, EF_PIV_KEY_RETIRED17, EF_PIV_KEY_RETIRED18, EF_PIV_KEY_RETIRED19,
    EF_PIV_KEY_RETIRED20, EF_PIV_KEY_ATTESTATION,
    EF_PIV_CAPABILITY, EF_PIV_CHUID, EF_PIV_AUTHENTICATION, EF_PIV_FINGERPRINTS, EF_PIV_SECURITY,
    EF_PIV_FACIAL, EF_PIV_PRINTED, EF_PIV_SIGNATURE, EF_PIV_KEY_MANAGEMENT, EF_PIV_CARD_AUTH,
    EF_PIV_KEY_HISTORY, EF_PIV_IRIS, EF_PIV_BITGT, EF_PIV_SM_SIGNER, EF_PIV_PC_REF_DATA,
    EF_PIV_RETIRED1, EF_PIV_RETIRED2, EF_PIV_RETIRED3, EF_PIV_RETIRED4, EF_PIV_RETIRED5,
    EF_PIV_RETIRED6, EF_PIV_RETIRED7, EF_PIV_RETIRED8, EF_PIV_RETIRED9, EF_PIV_RETIRED10,
    EF_PIV_RETIRED11, EF_PIV_RETIRED12, EF_PIV_RETIRED13, EF_PIV_RETIRED14, EF_PIV_RETIRED15,
    EF_PIV_RETIRED16, EF_PIV_RETIRED17, EF_PIV_RETIRED18, EF_PIV_RETIRED19, EF_PIV_RETIRED20,
    EF_PIV_PIN, EF_PIV_PUK, EF_PW_PRIV, EF_PW_RETRIES, EF_DEK_PWPIV,
};

/* Dynamic PIV files: 0xA0xx..0xA6xx (key containers and metadata). */
static bool piv_is_dynamic_fid(uint16_t fid) {
    uint8_t prefix = fid >> 8;
    return prefix >= 0xa0u && prefix <= PIV_META_PREFIX;
}

#define PIV_WIPE_MAX_DYNAMIC 128u
typedef struct {
    file_t *files[PIV_WIPE_MAX_DYNAMIC];
    size_t count;
} piv_wipe_ctx_t;

static bool piv_collect_dynamic(file_t *file, void *ctx) {
    piv_wipe_ctx_t *w = (piv_wipe_ctx_t *) ctx;
    if (piv_is_dynamic_fid(file->fid) && w->count < PIV_WIPE_MAX_DYNAMIC) {
        w->files[w->count++] = file;
    }
    return true;
}

int piv_wipe(void) {
    int ret = PICOKEYS_OK;
    for (size_t i = 0; i < sizeof(piv_static_fids) / sizeof(piv_static_fids[0]); i++) {
        file_t *ef = file_search_by_fid(piv_static_fids[i], NULL, SPECIFY_ANY);
        if (ef && (file_get_type(ef) & FILE_DATA_FUNC) != FILE_DATA_FUNC && flash_clear_file(ef) != PICOKEYS_OK) {
            ret = PICOKEYS_EXEC_ERROR;
        }
    }
    piv_wipe_ctx_t *w = (piv_wipe_ctx_t *) calloc(1, sizeof(piv_wipe_ctx_t));
    if (!w) {
        return PICOKEYS_ERR_MEMORY_FATAL;
    }
    /* Cleared files have no data and are not collected again: repeat until a
     * pass finds nothing, so more than PIV_WIPE_MAX_DYNAMIC files are handled. */
    for (int pass = 0; pass < 16; pass++) {
        w->count = 0;
        file_for_each_dynamic(piv_collect_dynamic, w);
        if (w->count == 0) {
            break;
        }
        for (size_t i = 0; i < w->count; i++) {
            if (flash_clear_file(w->files[i]) != PICOKEYS_OK) {
                ret = PICOKEYS_EXEC_ERROR;
            }
        }
        if (ret != PICOKEYS_OK || pass == 15) {
            ret = PICOKEYS_EXEC_ERROR;
            break;
        }
    }
    free(w);
    flash_commit();
    return ret;
}
