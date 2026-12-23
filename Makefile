CC       ?= gcc
CLANG    ?= clang
WASM_CC  ?= clang
NVCC     ?= nvcc
CFLAGS   := -O3 -std=c11 -Wall -Wextra -Werror -ffp-contract=off -Wstack-usage=4096
WFLAGS   := --target=wasm32 -O3 -msimd128 -mbulk-memory -fno-builtin -nostdlib -ffp-contract=off -Wall -Wextra -Werror
GPU_LOCK := /dev/shm/colony_rtx3070_gpu.lock

.PHONY: all native wasm cuda cuda-sm75 test adversarial bench lean clean

all: native wasm

native: bin/pdiff

bin/pdiff: src/pdiff_core.c include/pdiff_abi.h
	@mkdir -p bin
	$(CC) $(CFLAGS) -DPDIFF_NATIVE_MAIN src/pdiff_core.c -o bin/pdiff.tmp && mv -f bin/pdiff.tmp bin/pdiff

wasm: wasm/pdiff.wasm

wasm/pdiff.wasm: src/pdiff_core.c include/pdiff_abi.h
	@mkdir -p wasm
	$(WASM_CC) $(WFLAGS) -Wl,--no-entry -Wl,--export-dynamic -Wl,--gc-sections src/pdiff_core.c -o wasm/pdiff.wasm.tmp && mv -f wasm/pdiff.wasm.tmp wasm/pdiff.wasm

cuda: bin/pdiff_gpu_sm86 cuda-sm75

bin/pdiff_gpu_sm86: cuda/pdiff_gpu_sm86.cu include/pdiff_abi.h
	@mkdir -p bin
	$(NVCC) -ccbin clang-14 -arch=sm_86 -O3 --fmad=false -Iinclude -Xptxas=-v,--warn-on-local-memory-usage,--warn-on-spills -Xcompiler "-Wall -Wextra -Werror" cuda/pdiff_gpu_sm86.cu -o bin/pdiff_gpu_sm86.tmp && mv -f bin/pdiff_gpu_sm86.tmp bin/pdiff_gpu_sm86

cuda-sm75: cuda/pdiff_gpu_sm86.cu include/pdiff_abi.h
	$(NVCC) -ccbin clang-14 -arch=sm_75 -cubin -O3 --fmad=false -Iinclude -Xptxas=-v,--warn-on-local-memory-usage,--warn-on-spills cuda/pdiff_gpu_sm86.cu -o /tmp/pdiff_sm75_check.cubin && rm -f /tmp/pdiff_sm75_check.cubin

lean: lean/PdiffProofs.lean
	lean -DwarningAsError=true lean/PdiffProofs.lean

adversarial: src/pdiff_core.c include/pdiff_abi.h tests/test_pdiff_adversarial.c
	@$(CC) $(CFLAGS) -fsanitize=address,undefined -fno-sanitize-recover=all tests/test_pdiff_adversarial.c -o /tmp/pdiff_adv_san
	@ASAN_OPTIONS=verify_asan_link_order=0:detect_leaks=0 /tmp/pdiff_adv_san
	@rm -f /tmp/pdiff_adv_san

test: native wasm adversarial
	@echo "=== Checking GCC -O0 == GCC -O3 == Clang -O3 == WASM bit-exact parity ==="
	@$(CC) -O0 -std=c11 -Wall -Wextra -Werror -ffp-contract=off -DPDIFF_NATIVE_MAIN src/pdiff_core.c -o /tmp/pdiff_o0_check
	@$(CLANG) -O3 -std=c11 -Wall -Wextra -Werror -ffp-contract=off -DPDIFF_NATIVE_MAIN src/pdiff_core.c -o /tmp/pdiff_clang_check
	@O0=$$(/tmp/pdiff_o0_check verify); \
	 O3=$$(./bin/pdiff verify); \
	 CL=$$(/tmp/pdiff_clang_check verify); \
	 rm -f /tmp/pdiff_o0_check /tmp/pdiff_clang_check; \
	 test "$$O0" = "$$O3" || (echo "GCC -O0 != GCC -O3"; exit 1); \
	 test "$$O3" = "$$CL" || (echo "GCC -O3 != Clang -O3"; exit 1)
	@node bin/pdiff.mjs verify --wasm --json
	@node bin/pdiff.mjs fork --wasm --json
	@node bin/pdiff.mjs diff --wasm --json
	@node bin/pdiff.mjs merge --wasm --json
	@node bin/pdiff.mjs rewind --wasm --json
	@echo "ALL PDIFF CPU + WASM PARITY GATES PASS"

bench: native wasm cuda
	@./bin/pdiff bench --ops 500000
	@./bin/pdiff bench-fast --ops 500000
	@node bin/pdiff.mjs bench --ops 500000 --wasm --json
	@node bin/pdiff.mjs bench-fast --ops 500000 --wasm --json
	@flock $(GPU_LOCK) ./bin/pdiff_gpu_sm86

clean:
	rm -f bin/pdiff bin/pdiff_gpu_sm86 *.o *.tmp
