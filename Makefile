CC ?= cc
AR ?= ar
PYTHON ?= python3
BUILD_DIR ?= build
NOPEN_SCRIPT_DIR ?= ../NopenScript
CFLAGS ?= -O2 -g

API = $(BUILD_DIR)/libnopenos.a
API_HEADER = include/nopenos/system.h
WARNINGS = -std=c11 -Wall -Wextra -Werror
NOPEN_RUNTIME = $(NOPEN_SCRIPT_DIR)/Runtime
VM_SOURCES = $(addprefix $(NOPEN_RUNTIME)/src/,napp_loader.c napp_verifier.c napp_native.c napp_vm.c nopen_embed.c nopen_std_native.c)
VM_HEADERS = $(wildcard $(NOPEN_RUNTIME)/src/*.h $(NOPEN_RUNTIME)/include/*.h)

.PHONY: all api runtime initramfs test test-runtime test-boot
.DELETE_ON_ERROR:

all: api runtime
api: $(API) $(BUILD_DIR)/nopenctl
runtime: $(BUILD_DIR)/nopenruntime

$(BUILD_DIR):
	mkdir -p "$@"

$(BUILD_DIR)/system.o: magma/system.c $(API_HEADER) Makefile | $(BUILD_DIR)
	$(CC) $(CPPFLAGS) -D_GNU_SOURCE -Iinclude $(CFLAGS) $(WARNINGS) -c $< -o "$@"

$(API): $(BUILD_DIR)/system.o
	$(AR) rcs "$@" "$<"

$(BUILD_DIR)/nopenctl: tools/nopenctl.c $(API) $(API_HEADER) Makefile
	$(CC) $(CPPFLAGS) -Iinclude $(CFLAGS) $(WARNINGS) $(LDFLAGS) -static $< $(API) -o "$@"

ifeq ($(wildcard $(NOPEN_RUNTIME)/include/nopen_embed.h),)
.PHONY: $(BUILD_DIR)/nopenruntime
$(BUILD_DIR)/nopenruntime:
	@echo 'NopenScript Runtime missing. Set NOPEN_SCRIPT_DIR to the checkout described in README.md.' >&2
	@exit 1
else
$(BUILD_DIR)/nopenruntime: runtime/main.c runtime/app.c runtime/app.h $(API) $(API_HEADER) $(VM_SOURCES) $(VM_HEADERS) Makefile
	$(CC) $(CPPFLAGS) -D_GNU_SOURCE -Iinclude -I"$(NOPEN_RUNTIME)/include" -I"$(NOPEN_RUNTIME)/src" \
		$(CFLAGS) $(WARNINGS) -fno-fast-math -ffp-contract=off $(LDFLAGS) -static \
		runtime/main.c runtime/app.c $(VM_SOURCES) $(API) -pthread -lm -ldl -o "$@"
endif

initramfs: all
	$(PYTHON) tools/mkinitramfs.py --runtime "$(BUILD_DIR)/nopenruntime" \
		--ctl "$(BUILD_DIR)/nopenctl" --boot-app "$(BOOT_APP)" "$(BUILD_DIR)/initramfs.cpio.gz"

$(BUILD_DIR)/test-system: tests/system.c $(API) $(API_HEADER) Makefile
	$(CC) $(CPPFLAGS) -Iinclude $(CFLAGS) -UNDEBUG $(WARNINGS) $(LDFLAGS) $< $(API) -o "$@"

test: api $(BUILD_DIR)/test-system
	"$(BUILD_DIR)/test-system"
	"$(BUILD_DIR)/nopenctl" info
	"$(BUILD_DIR)/nopenctl" devices net

test-runtime: runtime
	$(PYTHON) tests/runtime.py "$(BUILD_DIR)/nopenruntime" "$(NOPEN_RUNTIME)/fixtures/01_arith_tut.app"

test-boot: all
	$(PYTHON) tests/boot.py "$(KERNEL)" "$(BUILD_DIR)" "$(NOPEN_RUNTIME)/fixtures/01_arith_tut.app"
