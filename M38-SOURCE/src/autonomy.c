#include "autonomy.h"

/* Find two independent witnesses first, then fill the configured quorum with
   unique pairs. A greedy first choice can miss the two arms of an L shape. */
size_t aegis_select_alerts(const struct aegis_alert_pair *pairs, size_t count,
                          size_t required, uint16_t out[16]) {
    if (!pairs || !out || required < 2 || required > 16 ||
        count < required || count > 512) return 0;
    size_t first = 0, second = 0, other_signature = 0, other_peer = 0;
    for (size_t i = 1; i < count; ++i) {
        int different_signature = pairs[i].signature != pairs[0].signature;
        int different_peer = pairs[i].peer != pairs[0].peer;
        if (different_signature && different_peer) { second = i; break; }
        if (different_signature) other_signature = i;
        if (different_peer) other_peer = i;
        if (other_signature && other_peer) {
            first = other_signature;
            second = other_peer;
            break;
        }
    }
    if (!second) return 0;
    out[0] = (uint16_t)first;
    out[1] = (uint16_t)second;
    size_t used = 2;
    for (size_t i = 0; used < required && i < count; ++i) {
        size_t j = 0;
        while (j < used && (pairs[out[j]].signature != pairs[i].signature ||
                            pairs[out[j]].peer != pairs[i].peer)) ++j;
        if (j == used) out[used++] = (uint16_t)i;
    }
    return used == required ? used : 0;
}
