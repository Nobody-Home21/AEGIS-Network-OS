#ifndef AEGIS_NIC_FEATURES_H
#define AEGIS_NIC_FEATURES_H
#include <stdint.h>
#define AEGIS_NIC_BITS 256
#define AEGIS_NIC_NAME 32
struct aegis_nic_bit {
    char name[AEGIS_NIC_NAME];
    uint8_t active, available, requested, fixed;
};
struct aegis_nic_state {
    uint32_t count;
    struct aegis_nic_bit bits[AEGIS_NIC_BITS];
};
int aegis_nic_read(const char *, unsigned int, const unsigned char *, struct aegis_nic_state *);
/* Only four fixed features are writable. Negative errno indicates failure.
 * EUCLEAN means restoration could not be verified and needs inspection. */
int aegis_nic_set(const char *, unsigned int, const unsigned char *, const struct aegis_nic_state *, unsigned int, int);
const char *aegis_nic_block(const struct aegis_nic_state *, unsigned int, int);
#endif
