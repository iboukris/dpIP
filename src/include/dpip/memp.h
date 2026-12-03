/* SPDX-License-Identifier: BSD-3-Clause
 * Copyright (c) 2025 Isaac Boukris
 */

#ifndef DPIP_HDR_MEMP_H
#define DPIP_HDR_MEMP_H

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Control-block classes.  Packets are mbufs; everything else the stack
   allocates at run time is one of these. */
typedef enum {
	MEMP_UDP_PCB,
	MEMP_RAW_PCB,
	MEMP_TCP_PCB,
	MEMP_TCP_SEG,
	MEMP_ARP_QUEUE,
	MEMP_ND6_QUEUE,
	MEMP_MAX
} memp_t;

/* An allocator for control blocks (see struct dpip_config).  alloc returns
   NULL when it has nothing left; the stack copes (drops the packet, refuses
   the connection).  type lets the allocator keep a pool per class: size is
   always the same for a given type. */
struct dpip_allocator {
	void *(*alloc)(void *ctx, memp_t type, size_t size);
	void (*free)(void *ctx, memp_t type, void *ptr);
	void *ctx;
};

/* Stack internal. */
void memp_init(const struct dpip_allocator *allocator, unsigned max);
void *memp_malloc(memp_t type);
void memp_free(memp_t type, void *mem);

#ifdef __cplusplus
}
#endif
#endif /* DPIP_HDR_MEMP_H */
