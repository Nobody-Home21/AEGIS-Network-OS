#define _DEFAULT_SOURCE
#include "../src/nic_features.h"
#include <assert.h>
#include <errno.h>
#include <linux/ethtool.h>
#include <linux/sockios.h>
#include <net/if.h>
#include <stdarg.h>
#include <stdio.h>
#include <string.h>

static const char *const names[]={"rx-checksum","tx-checksum-ip-generic","tx-tcp-segmentation",
    "tx-tcp6-segmentation","tx-scatter-gather","rx-gro-hw","tx-tcp-ecn-segmentation","tx-checksum-ipv6"};
static unsigned mask, fixed, writes, mode;
static unsigned char mac[]={2,0,0,0,0,1};
int __wrap_ioctl(int fd, unsigned long request, ...) {
    (void)fd;
    va_list args; va_start(args, request);
    struct ifreq *ifr=va_arg(args,struct ifreq *); va_end(args);
    assert(!strcmp(ifr->ifr_name,"fixture0"));
    if (request==SIOCGIFINDEX) { ifr->ifr_ifindex=11; return 0; }
    if (request==SIOCGIFHWADDR) { memcpy(ifr->ifr_hwaddr.sa_data,mac,6); return 0; }
    assert(request==SIOCETHTOOL);
    void *payload=ifr->ifr_data;
    switch (*(unsigned*)payload) {
        case ETHTOOL_GSSET_INFO: ((struct ethtool_sset_info*)payload)->data[0]=8; break;
        case ETHTOOL_GSTRINGS: {
            struct ethtool_gstrings *g=payload;
            for(unsigned i=0;i<8;i++) memcpy(g->data+i*ETH_GSTRING_LEN,names[i],strlen(names[i]));
            break;
        }
        case ETHTOOL_GFEATURES: {
            struct ethtool_gfeatures *g=payload;
            g->features[0]=(struct ethtool_get_features_block){.active=mask,.available=255,
                .requested=mask,.never_changed=fixed};
            break;
        }
        case ETHTOOL_SFEATURES: {
            struct ethtool_sfeatures *s=payload;
            unsigned v=s->features[0].valid;
            assert(v && !(v&(v-1)));
            writes++;
            if(mode==1){errno=EPERM;return -1;}
            mask=(mask&~v)|(s->features[0].requested&v);
            if(mode==2 || (mode==3 && writes==1)) mask^=1u<<7;
            break;
        }
        default: assert(0);
    }
    return 0;
}
static struct aegis_nic_state sample(void) {
    struct aegis_nic_state s;
    assert(!aegis_nic_read("fixture0",11,mac,&s));
    return s;
}
int main(void){
    struct aegis_nic_state s=sample();
    assert(aegis_nic_block(&s,2,1)); /* No scatter/gather */
    mask=16;s=sample();assert(aegis_nic_block(&s,2,1)); /* No IPv4 checksum */
    mask|=2;s=sample();assert(!aegis_nic_block(&s,2,1)); /* Both prerequisites */
    assert(!aegis_nic_set("fixture0",11,mac,&s,2,1));assert(mask==22 && writes==1);
    s=sample();assert(aegis_nic_block(&s,1,0)); /* Active TSO */
    mask|=64;s=sample();assert(aegis_nic_block(&s,2,0)); /* ECN segmentation */
    mask=33;s=sample();assert(aegis_nic_block(&s,0,0)); /* Hardware GRO */
    mask=0;fixed=1;s=sample();assert(aegis_nic_block(&s,0,1));
    fixed=0;s=sample();s.bits[3].requested=1;assert(aegis_nic_block(&s,0,1));
    s=sample();assert(aegis_nic_set("fixture0",12,mac,&s,0,1)==-ESTALE);
    mask=16;assert(aegis_nic_set("fixture0",11,mac,&s,0,1)==-ESTALE);
    s=sample();mode=1;assert(aegis_nic_set("fixture0",11,mac,&s,0,1)==-EPERM);
    mode=2;writes=0;assert(aegis_nic_set("fixture0",11,mac,&s,0,1)==-ECANCELED);
    assert(mask==16 && writes==2);
    mode=3;writes=0;assert(aegis_nic_set("fixture0",11,mac,&s,0,1)==-EUCLEAN);
    assert(writes==2);
    puts("NIC ioctl fixtures passed for prerequisites, dependencies, fixed features, drift, rejection, verified changes, rollback and uncertain recovery.");
}
