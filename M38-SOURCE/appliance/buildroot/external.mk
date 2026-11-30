include $(sort $(wildcard $(BR2_EXTERNAL_AEGIS_PATH)/package/*/*.mk))

# Suricata's upstream configure defaults to -march=native even under a cross
# compiler. An appliance must follow the selected target CPU, not the machine
# that happened to build it. Global PIE/SSP/RELRO remain owned by Buildroot.
SURICATA_CONF_OPTS += --disable-gccmarch-native

# These are required runtime capabilities, not distribution service defaults.
# AEGIS owns the generated configuration and each supervised process.
SQUID_CONF_OPTS += --enable-ssl-crtd --enable-icap-client --enable-storeio=rock,ufs \
	--libexecdir=/usr/libexec/squid --sbindir=/usr/sbin --with-default-user=aegis-proxy
FRR_CONF_OPTS += --sbindir=/usr/lib/frr --enable-user=aegis-routing --enable-group=aegis-routing
DHCPCD_CONFIG_OPTS += --sbindir=/usr/sbin --dbdir=/var/lib/dhcpcd
# The package's automatic user entry is processed after fixed users and would
# overwrite dhcpcd's required empty chroot home with '/'. The AEGIS user table
# supplies this identity, fixed UID and protected home for both build paths.
DHCPCD_USERS =

# BR2_GLOBAL_PATCH_DIR applies the AEGIS-local RTM_NEWLINK alias change. Bind
# the exact modified source bytes after patch application, before compilation.
define AEGIS_VERIFY_KERNEL_PATCHES
	python3 $(BR2_EXTERNAL_AEGIS_PATH)/board/x86_64/verify-kernel-patches.py \
		--source-dir $(@D) --mode verify --output $(@D)/aegis-kernel-patches.json
endef
LINUX_POST_PATCH_HOOKS += AEGIS_VERIFY_KERNEL_PATCHES

# The source profile has a different Squid version from the Debian engineering
# image. Verify its separately ported strict IP/DNS identity correction.
define AEGIS_VERIFY_SQUID_IDENTITY_PATCH
	python3 $(BR2_EXTERNAL_AEGIS_PATH)/board/x86_64/verify-squid-identity-patch.py \
		--source-dir $(@D) --output $(@D)/aegis-squid-identity-patch.json
endef
SQUID_POST_PATCH_HOOKS += AEGIS_VERIFY_SQUID_IDENTITY_PATCH

ifeq ($(BR2_PACKAGE_DNSMASQ_DNSSEC),y)
define AEGIS_INSTALL_DNSSEC_ANCHORS
	$(INSTALL) -D -m 0644 $(@D)/trust-anchors.conf $(TARGET_DIR)/etc/dnsmasq.d/trust-anchors.conf
endef
DNSMASQ_POST_INSTALL_TARGET_HOOKS += AEGIS_INSTALL_DNSSEC_ANCHORS
endif
