// SPDX-License-Identifier: Apache-2.0
#ifndef AEGIS_BEHAVIOR_MODEL_H
#define AEGIS_BEHAVIOR_MODEL_H
#include <stdint.h>

enum { AEGIS_BINS = 10, AEGIS_HISTORY = 8, AEGIS_FEATURES = 2 };
enum { AEGIS_STALE, AEGIS_WARMUP, AEGIS_MONITORING, AEGIS_ELEVATED };

typedef struct {
    uint64_t minute;
    uint64_t bits[AEGIS_FEATURES][2];
} AegisMinute;

typedef struct {
    uint64_t minute;
    uint32_t state, samples, flags;
    uint32_t observed[AEGIS_FEATURES], median[AEGIS_FEATURES], threshold[AEGIS_FEATURES];
} AegisReading;

void aegis_behavior_observe(AegisMinute bins[AEGIS_BINS], uint64_t timestamp,
                            uint64_t now, uint8_t flow_hash, uint8_t peer_hash);
void aegis_behavior_read(const AegisMinute bins[AEGIS_BINS], uint64_t now,
                         AegisReading *reading);
#endif
