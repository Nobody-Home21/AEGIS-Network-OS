#ifndef AEGIS_AUTONOMY_H
#define AEGIS_AUTONOMY_H
#include <stddef.h>
#include <stdint.h>

/* The caller partitions fresh native alerts by exact source and model minute.
   Peer is a collision-free index into the batch's canonical address table. */
struct aegis_alert_pair { uint32_t signature, peer; };
size_t aegis_select_alerts(const struct aegis_alert_pair *pairs, size_t count,
                          size_t required, uint16_t out[16]);
#endif
