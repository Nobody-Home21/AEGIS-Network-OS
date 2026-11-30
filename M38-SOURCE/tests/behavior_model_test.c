// SPDX-License-Identifier: Apache-2.0
#define _POSIX_C_SOURCE 200809L
#include "../src/behavior_model.h"
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

static AegisMinute bins[AEGIS_BINS];
static const uint64_t start = 6000;

static void emit(unsigned minute, unsigned flows, unsigned peers) {
    for (unsigned i = 0; i < flows; ++i)
        aegis_behavior_observe(bins, start + minute * 60, start + minute * 60,
                               (uint8_t)i, (uint8_t)(i % peers));
}
static AegisReading read_at(unsigned minute) {
    AegisReading r;
    aegis_behavior_read(bins, start + minute * 60, &r);
    return r;
}
static void baseline(unsigned n) {
    memset(bins, 0, sizeof(bins));
    for (unsigned i = 0; i < n; ++i) emit(i, 4, 2);
}
static double clock_seconds(void) {
    struct timespec t;
    assert(clock_gettime(CLOCK_MONOTONIC, &t) == 0);
    return (double)t.tv_sec + (double)t.tv_nsec / 1000000000.0;
}

static void benchmark(void) {
    static AegisMinute hosts[256][AEGIS_BINS];
    for (unsigned h = 0; h < 256; ++h) {
        for (unsigned m = 0; m < 9; ++m) {
            uint64_t t = start + m * 60;
            for (unsigned i = 0; i < 16; ++i)
                aegis_behavior_observe(hosts[h], t, t, (uint8_t)i, (uint8_t)(i % 6));
        }
    }
    const uint64_t at = start + 480;
    const unsigned updates = 4000000, reports = 4000;
    uint64_t checksum = 0;
    double begin = clock_seconds();
    for (unsigned i = 0; i < updates; ++i)
        aegis_behavior_observe(hosts[i % 256], at, at, (uint8_t)(i / 256), (uint8_t)(i / 4096));
    double middle = clock_seconds();
    for (unsigned i = 0; i < reports; ++i) {
        for (unsigned h = 0; h < 256; ++h) {
            AegisReading r;
            aegis_behavior_read(hosts[h], at, &r);
            checksum += r.flags;
        }
    }
    double end = clock_seconds();
    assert(checksum == UINT64_C(3) * reports * 256);
    printf("updates=%u seconds=%.6f ns_per_update=%.2f batches_256=%u seconds=%.6f us_per_batch=%.2f ring_bytes_per_host=%zu\n",
           updates, middle - begin, (middle - begin) * 1e9 / updates,
           reports, end - middle, (end - middle) * 1e6 / reports, sizeof(hosts[0]));
}

int main(int argc, char **argv) {
    if (argc == 2 && strcmp(argv[1], "--bench") == 0) {
        benchmark();
        return 0;
    }

    baseline(0);
    assert(read_at(0).state == AEGIS_STALE);
    baseline(5);
    emit(5, 123, 120);
    assert(read_at(5).state == AEGIS_WARMUP);
    baseline(6);
    emit(6, 4, 2);
    AegisReading r = read_at(6);
    assert(r.state == AEGIS_MONITORING && r.samples == 6 && r.flags == 0);
    assert(r.median[0] == 4 && r.threshold[0] == 16);
    assert(r.median[1] == 2 && r.threshold[1] == 8);
    emit(6, 15, 2);
    assert(read_at(6).flags == 0);
    emit(6, 16, 2);
    assert(read_at(6).flags == 1);
    emit(6, 16, 8);
    assert(read_at(6).flags == 3);
    r = read_at(6);
    for (unsigned i = 0; i < 10000; ++i) emit(6, 1, 1);
    assert(read_at(6).observed[0] == r.observed[0] && read_at(6).observed[1] == r.observed[1]);
    emit(7, 2, 1);
    assert(read_at(7).flags == 3 && read_at(7).minute == start/60 + 6);
    assert(read_at(8).flags == 0 && read_at(9).state == AEGIS_STALE);
    AegisMinute saved[AEGIS_BINS];
    memcpy(saved, bins, sizeof(bins));
    aegis_behavior_observe(bins, start, start + 90, 255, 255);
    aegis_behavior_observe(bins, start + 61, start, 254, 254);
    aegis_behavior_observe(bins, 0, 0, 255, 255);
    assert(memcmp(saved, bins, sizeof(bins)) == 0);
    baseline(6);
    emit(6, 8, 8);
    assert(read_at(6).flags == 2);
    baseline(6);
    emit(6, 256, 256);
    assert(read_at(6).observed[0] == 128 && read_at(6).observed[1] == 128);
    emit(16, 1, 1);
    assert(read_at(16).state == AEGIS_WARMUP && read_at(16).samples == 0);
    baseline(4);
    emit(6, 2, 2);
    emit(8, 2, 2);
    assert(read_at(8).samples == 5 && read_at(8).state == AEGIS_WARMUP);
    baseline(8);
    emit(3, 128, 128);
    emit(8, 16, 8);
    assert(read_at(8).flags == 3 && read_at(8).median[0] == 4);
    baseline(0);
    for (unsigned i = 0; i < 8; ++i) emit(i, 128, 128);
    emit(8, 128, 128);
    assert(read_at(8).state == AEGIS_MONITORING);
    printf("PASS: warmup, independent features, edges, replay, expiry, gap, saturation, rollover, outlier resistance\n");
    return 0;
}
