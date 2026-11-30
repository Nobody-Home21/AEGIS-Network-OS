#define _DEFAULT_SOURCE
#include "nic_features.h"
#include <errno.h>
#include <linux/ethtool.h>
#include <linux/sockios.h>
#include <net/if.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <unistd.h>

/* These are kernel feature names from ETH_SS_FEATURES, not ethtool CLI group names. */
static const char *const managed[] = {
    "rx-checksum", "tx-checksum-ip-generic", "tx-tcp-segmentation", "tx-tcp6-segmentation"
};

static int index_of(const struct aegis_nic_state *s, const char *name) {
    for (unsigned int i = 0; i < s->count; ++i)
        if (!strncmp(s->bits[i].name, name, AEGIS_NIC_NAME)) return (int)i;
    return -1;
}
static int active(const struct aegis_nic_state *s, const char *name) {
    int i = index_of(s, name);
    return i >= 0 && s->bits[i].active;
}
static int begins(const char *s, const char *prefix) {
    return !strncmp(s, prefix, strlen(prefix));
}
const char *aegis_nic_block(const struct aegis_nic_state *s, unsigned int feature, int on) {
    if (s->count > AEGIS_NIC_BITS || feature >= 4 || (on != 0 && on != 1)) return "Invalid feature request.";
    int id = index_of(s, managed[feature]);
    if (id < 0) return "The NIC driver does not advertise this feature.";
    const struct aegis_nic_bit *bit = &s->bits[id];
    if (bit->fixed || !bit->available) return "The driver marks this feature fixed or unavailable for changes.";
    if (bit->active == on) return "The driver already reports this state.";
    for (unsigned int i = 0; i < s->count; ++i) {
        const struct aegis_nic_bit *other = &s->bits[i];
        if (other->available && other->requested != other->active)
            return "A driver feature has a pending or suppressed request. Resolve it before changing another setting.";
    }
    if (on && feature >= 2) {
        if (!active(s, "tx-scatter-gather")) return "TCP segmentation requires active transmit scatter/gather.";
        if (!active(s, managed[1]) && !active(s, feature == 2 ? "tx-checksum-ipv4" : "tx-checksum-ipv6"))
            return "TCP segmentation requires active transmit checksum offload for this IP family.";
    }
    for (unsigned int i = 0; i < s->count; ++i) {
        const char *n = s->bits[i].name;
        if (!s->bits[i].active) continue;
        if (feature == 0 && !on && (!strcmp(n,"rx-gro-hw") || !strcmp(n,"rx-lro")))
            return "Active hardware receive aggregation depends on receive checksumming. Resolve GRO-HW/LRO first.";
        if (feature == 1 && !on && ((begins(n,"tx-") && strstr(n,"segmentation") != NULL) ||
            begins(n,"tx-tls-") || begins(n,"esp-") || begins(n,"tls-hw-")))
            return "An active segmentation, TLS, or ESP offload can depend on transmit checksumming. Resolve that dependency first.";
        if (feature >= 2 && !on && (!strcmp(n,"tx-tcp-ecn-segmentation") ||
            (feature == 2 && !strcmp(n,"tx-tcp-mangleid-segmentation"))))
            return "An active ECN or IPv4 ID segmentation feature uses TCP segmentation. Resolve it first.";
    }
    return NULL;
}

static int identify(int fd, const char *name, unsigned int index, const unsigned char *mac, struct ifreq *ifr) {
    size_t len = strnlen(name, IFNAMSIZ);
    if (!len || len >= IFNAMSIZ || !index) return -EINVAL;
    memset(ifr, 0, sizeof(*ifr));
    memcpy(ifr->ifr_name, name, len);
    if (ioctl(fd, SIOCGIFINDEX, ifr) < 0) return -errno;
    if ((unsigned int)ifr->ifr_ifindex != index) return -ESTALE;
    if (ioctl(fd, SIOCGIFHWADDR, ifr) < 0) return -errno;
    if (memcmp(ifr->ifr_hwaddr.sa_data, mac, 6)) return -ESTALE;
    return 0;
}

static int query(int fd, struct ifreq *ifr, void *data) {
    ifr->ifr_data = data;
    int r = ioctl(fd, SIOCETHTOOL, ifr);
    return r < 0 ? -errno : r;
}

static int capture(int fd, const char *name, unsigned int index, const unsigned char *mac,
                   struct aegis_nic_state *out) {
    struct ifreq ifr;
    int r = identify(fd, name, index, mac, &ifr);
    if (r) return r;
    /* Use correctly aligned caller-owned storage for the kernel's flexible arrays. */
    uint64_t info_mem[(sizeof(struct ethtool_sset_info) + sizeof(uint32_t) + 7) / 8] = {0};
    struct ethtool_sset_info *info = (void *)info_mem;
    info->cmd = ETHTOOL_GSSET_INFO;
    info->sset_mask = UINT64_C(1) << ETH_SS_FEATURES;
    if ((r = query(fd, &ifr, info)) < 0) return r;
    if (!info->sset_mask || !info->data[0] || info->data[0] > AEGIS_NIC_BITS) return -EOPNOTSUPP;
    unsigned int count = info->data[0], blocks = (count + 31) / 32;
    struct ethtool_gstrings *names = calloc(1,sizeof(*names) + count * ETH_GSTRING_LEN);
    struct ethtool_gfeatures *feat = calloc(1,sizeof(*feat) + blocks * sizeof(feat->features[0]));
    if (!names || !feat) { r = -ENOMEM; goto done; }
    names->cmd = ETHTOOL_GSTRINGS;
    names->string_set = ETH_SS_FEATURES;
    names->len = count;
    feat->cmd = ETHTOOL_GFEATURES;
    feat->size = blocks;
    if ((r = query(fd, &ifr, names)) < 0 || (r = query(fd, &ifr, feat)) < 0) goto done;
    if (names->len != count || feat->size != blocks) { r = -ESTALE; goto done; }
    memset(out,0,sizeof(*out));
    out->count = count;
    for (unsigned int i = 0; i < count; ++i) {
        struct aegis_nic_bit *bit = &out->bits[i];
        const struct ethtool_get_features_block *block = &feat->features[i / 32];
        uint32_t mask = UINT32_C(1) << (i % 32);
        memcpy(bit->name, names->data + i * ETH_GSTRING_LEN, sizeof(bit->name));
        if (!memchr(bit->name,0,sizeof(bit->name))) { r = -EOVERFLOW; goto done; }
        bit->active = !!(block->active & mask);
        bit->available = !!(block->available & mask);
        bit->requested = !!(block->requested & mask);
        bit->fixed = !!(block->never_changed & mask);
    }
    r = identify(fd, name, index, mac, &ifr);
done:
    free(names); free(feat);
    return r;
}
int aegis_nic_read(const char *name, unsigned int index, const unsigned char *mac, struct aegis_nic_state *out) {
    int fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (fd < 0) return -errno;
    int r = capture(fd, name, index, mac, out);
    close(fd);
    return r;
}
static int set_one(int fd, const char *name, unsigned int index, const unsigned char *mac,
                   unsigned int count, unsigned int id, int on) {
    struct ifreq ifr;
    int r = identify(fd, name, index, mac, &ifr);
    if (r) return r;
    unsigned int blocks = (count + 31) / 32;
    struct ethtool_sfeatures *set = calloc(1, sizeof(*set) + blocks * sizeof(set->features[0]));
    if (!set) return -ENOMEM;
    set->cmd = ETHTOOL_SFEATURES;
    set->size = blocks;
    uint32_t mask = UINT32_C(1) << (id % 32);
    set->features[id / 32].valid = mask;
    set->features[id / 32].requested = on ? mask : 0;
    r = query(fd, &ifr, set);
    free(set);
    return r;
}
int aegis_nic_set(const char *name, unsigned int index, const unsigned char *mac,
                  const struct aegis_nic_state *prior, unsigned int feature, int on) {
    if (aegis_nic_block(prior, feature, on)) return -EPERM;
    int fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (fd < 0) return -errno;
    struct aegis_nic_state observed, wanted = *prior;
    int r = capture(fd, name, index, mac, &observed);
    if (r) goto done;
    if (memcmp(prior,&observed,sizeof(observed))) { r = -ESTALE; goto done; }
    int id = index_of(prior,managed[feature]);
    wanted.bits[id].requested = wanted.bits[id].active = (unsigned char)on;
    int written = set_one(fd,name,index,mac,prior->count,(unsigned int)id,on);
    r = capture(fd,name,index,mac,&observed);
    if (r) { r = -EUCLEAN; goto done; }
    if (!written && !memcmp(&wanted,&observed,sizeof(observed))) { r = 0; goto done; }
    if (!memcmp(prior,&observed,sizeof(observed))) { r = written < 0 ? written : -EOPNOTSUPP; goto done; }
    /* Restore only our requested bit. Never replay an entire stale driver bitmap. */
    if (observed.count != prior->count || index_of(&observed,managed[feature]) != id ||
        set_one(fd,name,index,mac,prior->count,(unsigned int)id,prior->bits[id].requested) < 0 ||
        capture(fd,name,index,mac,&observed) || memcmp(prior,&observed,sizeof(observed))) r = -EUCLEAN;
    else r = -ECANCELED;
done:
    close(fd);
    return r;
}
