// SPDX-License-Identifier: Apache-2.0
#include "behavior_model.h"
#include <string.h>

_Static_assert(sizeof(AegisMinute) == 40, "Rust minute layout");
_Static_assert(sizeof(AegisReading) == 48, "Rust reading layout");

static uint32_t occupied(const uint64_t words[2]) {
    return (uint32_t)(__builtin_popcountll(words[0]) + __builtin_popcountll(words[1]));
}

void aegis_behavior_observe(AegisMinute bins[AEGIS_BINS], uint64_t timestamp,
                            uint64_t now, uint8_t flow_hash, uint8_t peer_hash) {
    if (timestamp == 0 || timestamp > now || now - timestamp > 60) return;
    uint64_t minute = timestamp / 60;
    AegisMinute *bin = &bins[minute % AEGIS_BINS];
    if (bin->minute > minute) return;
    if (bin->minute != minute) {
        memset(bin, 0, sizeof(*bin));
        bin->minute = minute;
    }
    const uint8_t hashes[] = {flow_hash, peer_hash};
    for (unsigned f = 0; f < AEGIS_FEATURES; ++f) {
        unsigned bit = hashes[f] & 127;
        bin->bits[f][bit / 64] |= UINT64_C(1) << (bit % 64);
    }
}

// Upper median on even samples makes both the reference and its dispersion conservative.
static uint32_t median(uint32_t values[AEGIS_HISTORY], unsigned count) {
    for (unsigned i = 1; i < count; ++i) {
        uint32_t value = values[i];
        unsigned j = i;
        while (j && values[j - 1] > value) {
            values[j] = values[j - 1];
            --j;
        }
        values[j] = value;
    }
    return values[count / 2];
}

static AegisReading score(const AegisMinute bins[AEGIS_BINS], uint64_t minute) {
    AegisReading r = {0};
    const AegisMinute *current = &bins[minute % AEGIS_BINS];
    if (current->minute != minute || !occupied(current->bits[0])) return r;
    r.minute = minute;
    r.state = AEGIS_WARMUP;
    uint32_t history[AEGIS_FEATURES][AEGIS_HISTORY] = {{0}};
    for (unsigned age = 1; age <= AEGIS_HISTORY && age <= minute; ++age) {
        const AegisMinute *past = &bins[(minute - age) % AEGIS_BINS];
        if (past->minute != minute - age || !occupied(past->bits[0])) continue;
        for (unsigned f = 0; f < AEGIS_FEATURES; ++f)
            history[f][r.samples] = occupied(past->bits[f]);
        ++r.samples;
    }
    for (unsigned f = 0; f < AEGIS_FEATURES; ++f) {
        r.observed[f] = occupied(current->bits[f]);
        if (r.samples < 6) continue;
        uint32_t center = median(history[f], r.samples);
        for (unsigned j = 0; j < r.samples; ++j) {
            uint32_t v = history[f][j];
            history[f][j] = v > center ? v - center : center - v;
        }
        uint32_t delta = 6 * median(history[f], r.samples);
        uint32_t floor = f == 0 ? 12 : 6;
        if (delta < floor) delta = floor;
        if (delta < center) delta = center;
        r.median[f] = center;
        r.threshold[f] = center + delta;
        if (r.observed[f] >= r.threshold[f]) r.flags |= 1u << f;
    }
    if (r.samples >= 6) r.state = r.flags ? AEGIS_ELEVATED : AEGIS_MONITORING;
    return r;
}

void aegis_behavior_read(const AegisMinute bins[AEGIS_BINS], uint64_t now,
                         AegisReading *reading) {
    uint64_t minute = now / 60;
    *reading = score(bins, minute);
    if (minute && reading->state != AEGIS_ELEVATED) {
        AegisReading previous = score(bins, minute - 1);
        // A fresh minute must not immediately hide the completed minute's signal.
        if (reading->state == AEGIS_STALE || previous.state == AEGIS_ELEVATED)
            *reading = previous;
    }
}
