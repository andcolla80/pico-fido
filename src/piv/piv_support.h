/*
 * PIV support routines extracted from pico-openpgp (src/openpgp/openpgp.c/.h).
 * Copyright (c) 2022 Pol Henarejos. AGPL-3.0.
 *
 * Replaces the OpenPGP dependencies of the PIV applet so that it can live
 * inside pico-fido without the OpenPGP applet.
 */

#ifndef _PIV_SUPPORT_H_
#define _PIV_SUPPORT_H_

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "picokeys.h"
#include "apdu.h"
#include "crypto_utils.h"
#include "piv_files.h"
#include "mbedtls/rsa.h"
#include "mbedtls/ecp.h"

#define ALGO_RSA        0x01
#define ALGO_ECDH       0x12
#define ALGO_ECDSA      0x13
#define ALGO_EDDSA      0x16
#define ALGO_AES        0x70
#define ALGO_AES_128    0x71
#define ALGO_AES_192    0x72
#define ALGO_AES_256    0x74

#define DEK_SIZE        (IV_SIZE + 32)
#define DEK_AAD_SIZE    (PIN_KDF_SIZE(DEK_SIZE))
#define DEK_FILE_SIZE   (1 + DEK_AAD_SIZE)

#define OPENPGP_MAX_OBJECT_SIZE   PIV_MAX_OBJECT_SIZE
#define OPENPGP_MAX_RESPONSE_SIZE PIV_MAX_RESPONSE_SIZE

extern bool has_pwpiv;
extern uint8_t session_pwpiv[32];

bool piv_key_operation_authorized(uint16_t operation, bool internal_firmware);

int pin_reset_retries(const file_t *pin, bool force);
int pin_check_verifier(const file_t *pin, const uint8_t *data, size_t len, uint8_t offset, bool *mismatch);

int store_keys(void *key_ctx, int type, uint16_t key_id, bool use_kek);
int load_private_key_rsa(mbedtls_rsa_context *ctx, file_t *fkey, bool use_dek);
int load_private_key_ecdsa(mbedtls_ecp_keypair *ctx, file_t *fkey, bool use_dek);
void make_rsa_response(mbedtls_rsa_context *rsa);
void make_ecdsa_response(mbedtls_ecp_keypair *ecdsa);

/* PIV key metadata (algorithm, PIN policy, touch policy, ...), one dynamic
 * file per key at (PIV_META_PREFIX << 8) | key_ref. The SDK EF_META (0xE010)
 * is not used because that FID collides with pico-fido resident records. */
byte_array_t piv_meta_find(uint16_t fid);
int piv_meta_add(uint16_t fid, const_byte_array_t data);
int piv_meta_delete(uint16_t fid);
#define meta_find   piv_meta_find
#define meta_add    piv_meta_add
#define meta_delete piv_meta_delete

/* Removes every PIV object (static PIV entries and PIV dynamic files). Never
 * touches FIDO/OATH/OTP data. */
int piv_wipe(void);

#endif
