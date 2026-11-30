#define _POSIX_C_SOURCE 200809L
#include "../src/autonomy.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>
#include <time.h>

static void check(const struct aegis_alert_pair *p, size_t n, size_t k) {
    size_t distinct = 0;
    int signatures = 0, peers = 0;
    for (size_t i = 0; i < n; ++i) {
        signatures |= p[i].signature != p[0].signature;
        peers |= p[i].peer != p[0].peer;
        size_t j = 0;
        while (j < i && (p[j].signature != p[i].signature || p[j].peer != p[i].peer)) ++j;
        distinct += j == i;
    }
    uint16_t out[16];
    size_t got = aegis_select_alerts(p,n,k,out);
    assert(got == ((distinct >= k && signatures && peers) ? k : 0));
    if (!got) return;
    assert(p[out[0]].signature != p[out[1]].signature && p[out[0]].peer != p[out[1]].peer);
    for (size_t i = 0; i < got; ++i) {
        assert(out[i] < n);
        for (size_t j = 0; j < i; ++j)
            assert(p[out[i]].signature != p[out[j]].signature || p[out[i]].peer != p[out[j]].peer);
    }
}
static void benchmark(void) {
    /* Quorum of 16 with the independent observations at the end of a full batch. */
    struct aegis_alert_pair pairs[512] = {{1,1}};
    for (size_t i = 0; i < 497; ++i) pairs[i] = (struct aegis_alert_pair){1,1};
    for (uint32_t i = 497; i < 512; ++i) pairs[i] = (struct aegis_alert_pair){i,i};
    const size_t passes = 100000;
    size_t receipts = 0;
    uint16_t out[16];
    struct timespec start, end;
    assert(clock_gettime(CLOCK_MONOTONIC, &start) == 0);
    for (size_t i = 0; i < passes; ++i) receipts += aegis_select_alerts(pairs,512,16,out);
    assert(clock_gettime(CLOCK_MONOTONIC, &end) == 0);
    assert(receipts == passes * 16);
    double elapsed = (double)(end.tv_sec-start.tv_sec) + 1e-9 * (double)(end.tv_nsec-start.tv_nsec);
    printf("selector_batches=%zu pairs_per_batch=512 quorum=16 mean_us=%.2f\n",passes,elapsed*1e6/passes);
}
int main(int argc, char **argv) {
    if (argc == 2 && strcmp(argv[1], "--bench") == 0) { benchmark(); return 0; }
    struct aegis_alert_pair p[512] = {{0}};
    uint16_t out[16];
    /* All ordered six-alert histories over two signatures by two peers. */
    for (unsigned input = 0; input < 4096; ++input) {
        unsigned bits = input;
        for (unsigned i = 0; i < 6; ++i, bits >>= 2) {
            p[i].signature = (bits & 1) + 1;
            p[i].peer = (bits >> 1) & 1;
        }
        for (size_t k = 2; k <= 6; ++k) check(p,6,k);
    }
    memset(p,0,sizeof(p));
    for (unsigned i = 497; i < 512; ++i) p[i] = (struct aegis_alert_pair){ i, i };
    for (size_t k = 2; k <= 16; ++k) check(p,512,k);
    assert(!aegis_select_alerts(NULL,512,2,out));
    assert(!aegis_select_alerts(p,512,2,NULL));
    assert(!aegis_select_alerts(p,513,2,out));
    assert(!aegis_select_alerts(p,512,1,out));
    assert(!aegis_select_alerts(p,512,17,out));
    assert(!aegis_select_alerts(p,1,2,out));
    puts("PASS 20480 exhaustive quorum comparisons, 15 full-buffer tail-quorum cases and 6 invalid calls");
}
