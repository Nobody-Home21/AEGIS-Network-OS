.PHONY: build test fmt lab appliance-configure appliance-core appliance-defense

build:
	cargo build --release --locked

test:
	./scripts/test.sh

fmt:
	cargo fmt

lab:
	./scripts/run-lab.sh

appliance-configure:
	./scripts/build-appliance.sh configure

appliance-core:
	./scripts/build-appliance.sh core

appliance-defense:
	AEGIS_BUILD_DIR="$${AEGIS_BUILD_DIR:-$(CURDIR)/output/buildroot-defense}" ./scripts/build-appliance.sh defense
