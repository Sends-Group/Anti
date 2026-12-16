#ifndef ANTIBODY_COLLECTOR_SHA256_H
#define ANTIBODY_COLLECTOR_SHA256_H

#include <stddef.h>
#include <stdint.h>

struct sha256_ctx {
  uint32_t state[8];
  uint64_t bits;
  uint8_t block[64];
  size_t used;
};

void sha256_init(struct sha256_ctx *ctx);
void sha256_update(struct sha256_ctx *ctx, const void *data, size_t len);
void sha256_final(struct sha256_ctx *ctx, uint8_t out[32]);
void sha256_to_hex(const uint8_t digest[32], char hex[65]);

#endif
