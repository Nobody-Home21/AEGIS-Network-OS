################################################################################
# AEGIS source is local to the deliverable; dependencies are locked by Cargo.lock.
################################################################################
AEGIS_VERSION = 0.6.4
AEGIS_SITE = $(BR2_EXTERNAL_AEGIS_PATH)/../..
AEGIS_SITE_METHOD = local
AEGIS_LICENSE = Apache-2.0
AEGIS_LICENSE_FILES = LICENSE
AEGIS_OVERRIDE_SRCDIR_RSYNC_EXCLUSIONS = --include='/Cargo.toml' --include='/Cargo.lock' --include='/LICENSE' --include='/src/***' --include='/web/***' --exclude='*'
AEGIS_DEPENDENCIES = host-pkgconf

# cargo-package otherwise replaces Cargo.toml's compact release profile with
# Buildroot's global C optimization defaults (including LTO off / 16 units).
# Preserve the controller's release profile; packet engines keep their own
# Buildroot settings.
AEGIS_CARGO_ENV = \
	CARGO_PROFILE_RELEASE_OPT_LEVEL="s" \
	CARGO_PROFILE_RELEASE_LTO="true" \
	CARGO_PROFILE_RELEASE_CODEGEN_UNITS="1"

# A local source package skips Buildroot's archive download post-processor.
# Vendor its locked dependencies explicitly after host-rustc is available;
# subsequent cargo build/install remain offline under cargo-package.
define AEGIS_CONFIGURE_CMDS
	mkdir -p $(@D)/.cargo
	cd $(@D) && $(HOST_MAKE_ENV) CARGO_HOME=$(BR_CARGO_HOME) \
		cargo vendor --locked --versioned-dirs vendor > .cargo/config.toml
endef

# Local source archives may have normalized timestamps older than a cached
# Buildroot source copy. Match the lock implementation by content before Cargo
# computes its fingerprints, even when rsync -u retained a newer cached file.
define AEGIS_SYNC_LOCK_SOURCES
	set -e; for name in storage runtime provider_credentials; do \
		src="$(AEGIS_SITE)/src/$$name.rs"; dest="$(@D)/src/$$name.rs"; \
		cmp -s "$$src" "$$dest" || $(INSTALL) -m 0644 "$$src" "$$dest"; \
	done
endef
AEGIS_PRE_BUILD_HOOKS += AEGIS_SYNC_LOCK_SOURCES

define AEGIS_INSTALL_INIT_SYSV
	$(INSTALL) -D -m 0755 $(BR2_EXTERNAL_AEGIS_PATH)/board/x86_64/overlay/etc/init.d/S40aegis $(TARGET_DIR)/etc/init.d/S40aegis
endef

$(eval $(cargo-package))
