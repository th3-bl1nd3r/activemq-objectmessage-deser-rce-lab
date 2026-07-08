# ActiveMQ ObjectMessage deserialization RCE lab
#
#   make demo         -> reproduce the RCE (VULNERABLE mode) and print the verdict
#   make demo-fixed   -> same payload against the fixed consumer (SAFE mode) -> blocked
#   make logs         -> tail consumer logs
#   make clean        -> tear everything down + remove marker

SHELL := /bin/bash

.PHONY: build demo demo-fixed attack up down logs verdict clean

build:
	docker compose build

## Full happy-path demo: start broker+consumer (vulnerable), fire the attacker, show proof.
demo: clean build
	@rm -f output/marker.txt
	SAFE=false docker compose up -d broker consumer
	@echo ">> waiting for broker + consumer to come up..."; sleep 8
	docker compose run --rm attacker
	@echo ">> waiting for consumer to deserialize..."; sleep 4
	@$(MAKE) --no-print-directory verdict

## Same attack, but the consumer applies the recommended fix (setTrustedPackages).
demo-fixed: clean build
	@rm -f output/marker.txt
	SAFE=true docker compose up -d broker consumer
	@echo ">> waiting for broker + consumer to come up..."; sleep 8
	docker compose run --rm attacker
	@echo ">> waiting..."; sleep 4
	@echo ""
	@echo "===== consumer log (SAFE mode) ====="
	@docker compose logs consumer | grep -E "MODE|getObject" || true
	@$(MAKE) --no-print-directory verdict

up:
	SAFE=$(SAFE) docker compose up -d broker consumer

attack:
	docker compose run --rm attacker

logs:
	docker compose logs -f consumer

verdict:
	@echo ""
	@echo "==================== VERDICT ===================="
	@if [ -f output/marker.txt ]; then \
		echo "  >>> VULNERABILITY CONFIRMED: attacker code executed inside the consumer."; \
		echo "  >>> proof written by the deserialized gadget:"; \
		echo "  ------------------------------------------------"; \
		sed 's/^/  | /' output/marker.txt; \
		echo "  ------------------------------------------------"; \
	else \
		echo "  >>> NOT exploited: no marker file. (Expected in SAFE/fixed mode.)"; \
	fi
	@echo "================================================="
	@echo ""

clean:
	-docker compose down -v --remove-orphans 2>/dev/null
	-rm -f output/marker.txt
