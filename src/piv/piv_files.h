/*
 * PIV file identifiers, extracted from pico-openpgp (src/openpgp/files.h).
 * Copyright (c) 2022 Pol Henarejos. AGPL-3.0.
 *
 * Only the PIV subset is kept. None of these FIDs is used by pico-fido.
 */

#ifndef _PIV_FILES_H_
#define _PIV_FILES_H_

#include "file.h"

#define PIV_VERSION 0x0507
#define PIV_VERSION_MAJOR ((PIV_VERSION >> 8) & 0xff)
#define PIV_VERSION_MINOR (PIV_VERSION & 0xff)

#define EF_PW_PRIV      0x10c4
#define EF_PW_RETRIES   0x10c5
#define EF_DEK_PWPIV    0x109d

#define EF_PIV_PIN  0x1184
#define EF_PIV_PUK  0x1185

#define EF_PIV_ADMIN_DATA  0xff00
#define EF_PIV_ATTESTATION 0xff01
#define EF_PIV_MSCMAP      0xff10
#define EF_PIV_MSROOTS1    0xff11
#define EF_PIV_MSROOTS2    0xff12
#define EF_PIV_MSROOTS3    0xff13
#define EF_PIV_MSROOTS4    0xff14
#define EF_PIV_MSROOTS5    0xff15

#define EF_PIV_KEY_AUTHENTICATION   0x009a
#define EF_PIV_KEY_CARDMGM          0x009b
#define EF_PIV_KEY_SIGNATURE        0x009c
#define EF_PIV_KEY_KEYMGM           0x009d
#define EF_PIV_KEY_CARDAUTH         0x009e
#define EF_PIV_KEY_RETIRED1         0x0082
#define EF_PIV_KEY_RETIRED2         0x0083
#define EF_PIV_KEY_RETIRED3         0x0084
#define EF_PIV_KEY_RETIRED4         0x0085
#define EF_PIV_KEY_RETIRED5         0x0086
#define EF_PIV_KEY_RETIRED6         0x0087
#define EF_PIV_KEY_RETIRED7         0x0088
#define EF_PIV_KEY_RETIRED8         0x0089
#define EF_PIV_KEY_RETIRED9         0x008a
#define EF_PIV_KEY_RETIRED10        0x008b
#define EF_PIV_KEY_RETIRED11        0x008c
#define EF_PIV_KEY_RETIRED12        0x008d
#define EF_PIV_KEY_RETIRED13        0x008e
#define EF_PIV_KEY_RETIRED14        0x008f
#define EF_PIV_KEY_RETIRED15        0x0090
#define EF_PIV_KEY_RETIRED16        0x0091
#define EF_PIV_KEY_RETIRED17        0x0092
#define EF_PIV_KEY_RETIRED18        0x0096 // It's 0x93 but assigned to EF_SIG_COUNT
#define EF_PIV_KEY_RETIRED19        0x0094
#define EF_PIV_KEY_RETIRED20        0x0095
#define EF_PIV_KEY_ATTESTATION      0x00fb // It's 0xf9 but assigned to EF_KDF

#define EF_PIV_CAPABILITY       0xc107
#define EF_PIV_CHUID            0xc102
#define EF_PIV_AUTHENTICATION   0xc105 /* cert for 9a key */
#define EF_PIV_FINGERPRINTS     0xc103
#define EF_PIV_SECURITY         0xc106
#define EF_PIV_FACIAL           0xc108
#define EF_PIV_PRINTED          0xc109
#define EF_PIV_SIGNATURE        0xc10a /* cert for 9c key */
#define EF_PIV_KEY_MANAGEMENT   0xc10b /* cert for 9d key */
#define EF_PIV_CARD_AUTH        0xc101 /* cert for 9e key */
#define EF_PIV_DISCOVERY        0x007e
#define EF_PIV_KEY_HISTORY      0xc10c
#define EF_PIV_IRIS             0xc121
#define EF_PIV_BITGT            0x7f61
#define EF_PIV_SM_SIGNER        0xc122
#define EF_PIV_PC_REF_DATA      0xc123

#define EF_PIV_RETIRED1  0xc10d
#define EF_PIV_RETIRED2  0xc10e
#define EF_PIV_RETIRED3  0xc10f
#define EF_PIV_RETIRED4  0xc110
#define EF_PIV_RETIRED5  0xc111
#define EF_PIV_RETIRED6  0xc112
#define EF_PIV_RETIRED7  0xc113
#define EF_PIV_RETIRED8  0xc114
#define EF_PIV_RETIRED9  0xc115
#define EF_PIV_RETIRED10 0xc116
#define EF_PIV_RETIRED11 0xc117
#define EF_PIV_RETIRED12 0xc118
#define EF_PIV_RETIRED13 0xc119
#define EF_PIV_RETIRED14 0xc11a
#define EF_PIV_RETIRED15 0xc11b
#define EF_PIV_RETIRED16 0xc11c
#define EF_PIV_RETIRED17 0xc11d
#define EF_PIV_RETIRED18 0xc11e
#define EF_PIV_RETIRED19 0xc11f
#define EF_PIV_RETIRED20 0xc120

/* Dynamic FIDs owned by PIV (never used by pico-fido or the SDK):
 * 0xA0xx-0xA5xx key containers (see piv_key_container.c), 0xA6xx key metadata. */
#define PIV_META_PREFIX 0xa6u

#define PIV_MAX_OBJECT_SIZE   2048u
#define PIV_MAX_RESPONSE_SIZE 2048u

#endif
