SHELL := /bin/bash
.PHONY: quickcheck verify benchmark prove test test-live prepare compare slh slh-inputs slh-prove

# Build products live outside the source tree. Override any path on the make line.
WORK ?= $(HOME)/.cache/midnight-pq-accounts
BINS ?= $(WORK)/bin
DONORS ?= $(WORK)/donors
INPUTS ?= $(WORK)/account
PASSPORT ?= $(WORK)/passport
export WORK BINS DONORS INPUTS PASSPORT LAB TOOLS OUT IR OP LOGIC RECEIPT LOWER SLH_INPUTS SLH_VK_ASSEMBLY_MIB SLH_CONTROL
export RUSTUP_TOOLCHAIN := 1.98.1
export W8_BACKEND := original
export RAYON_NUM_THREADS := 3
export TOKIO_WORKER_THREADS := 1

quickcheck verify benchmark prove test test-live prepare compare slh slh-inputs slh-prove:
	bash tools/run.sh $@
