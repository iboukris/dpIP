/* SPDX-License-Identifier: BSD-3-Clause
 * Copyright (c) 2001-2004 Swedish Institute of Computer Science.
 * Copyright (c) 2025 Isaac Boukris
 */

#ifndef DPIP_HDR_ARCH_H
#define DPIP_HDR_ARCH_H

#include <stddef.h>
#include <stdint.h>
#include <inttypes.h>
#include <limits.h>
#include <stdlib.h>
#include <unistd.h>

typedef uint8_t u8_t;
typedef int8_t s8_t;
typedef uint16_t u16_t;
typedef int16_t s16_t;
typedef uint32_t u32_t;
typedef int32_t s32_t;

/* printf format specifiers for the types above */
#define X8_F  "02" PRIx8
#define U16_F PRIu16
#define S16_F PRId16
#define X16_F PRIx16
#define U32_F PRIu32
#define S32_F PRId32
#define X32_F PRIx32

#define DPIP_RAND() dpip_rand()	/* CSPRNG: rte_rand is a linear LFSR */

#define DPIP_CONST_CAST(target_type, val) ((target_type)((ptrdiff_t)val))
#define DPIP_PACKED_CAST(target_type, val) DPIP_CONST_CAST(target_type, val)

/* On-the-wire structs (the prot headers) are packed. */
#define PACK_STRUCT_BEGIN
#define PACK_STRUCT_END
#define PACK_STRUCT_STRUCT __attribute__((packed))
#define PACK_STRUCT_FIELD(x) x
#define PACK_STRUCT_FLD_8(x) PACK_STRUCT_FIELD(x)
#define PACK_STRUCT_FLD_S(x) PACK_STRUCT_FIELD(x)

#define DPIP_UNUSED_ARG(x) (void)x

#endif /* DPIP_HDR_ARCH_H */
