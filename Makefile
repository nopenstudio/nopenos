CC ?= cc
AR ?= ar
PYTHON ?= python3
BUILD_DIR ?= build
NOPEN_SCRIPT_DIR ?= ../NopenScript
CFLAGS ?= -O2 -g
RUNTIME_LINK ?= -static

API = $(BUILD_DIR)/libnopenos.a
API_HEADER = include/nopenos/system.h
WARNINGS = -std=c11 -Wall -Wextra -Werror
NOPEN_RUNTIME = $(NOPEN_SCRIPT_DIR)/Runtime
VM_SOURCES = $(addprefix $(NOPEN_RUNTIME)/src/,napp_loader.c napp_verifier.c napp_native.c napp_vm.c nopen_embed.c nopen_std_native.c)
BCL_DIR = api/v1
BCL_HEADERS = $(wildcard $(BCL_DIR)/include/*.h $(BCL_DIR)/src/*.h $(BCL_DIR)/src/*.inc)
BCL_SOURCES = $(wildcard $(BCL_DIR)/src/*.c)
BCL_SDK = $(BUILD_DIR)/api1-sdk
BCL_VARS = -I$(BCL_DIR)/include -I$(BCL_DIR)/src -I$(BCL_SDK)
VM_HEADERS = $(wildcard $(NOPEN_RUNTIME)/src/*.h $(NOPEN_RUNTIME)/include/*.h)

.PHONY: all api runtime initramfs test test-runtime test-boot api1 api1-test api1-sanitize api1-sdk api1-e2e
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

ifeq ($(wildcard $(NOPEN_RUNTIME)/include/nopen_native_context.h),)
.PHONY: $(BUILD_DIR)/nopenruntime
$(BUILD_DIR)/nopenruntime:
	@echo 'NopenScript API 1 Runtime support missing. Set NOPEN_SCRIPT_DIR to the checkout described in README.md.' >&2
	@exit 1
else
$(BUILD_DIR)/nopenruntime: runtime/main.c runtime/app.c runtime/app.h $(API) $(API_HEADER) $(VM_SOURCES) $(VM_HEADERS) $(BCL_SOURCES) $(BCL_HEADERS) $(BCL_DIR)/host/posix.c $(BCL_DIR)/sdk/native.c $(BCL_SDK)/api1_modules.inc Makefile
	$(CC) $(CPPFLAGS) -D_GNU_SOURCE -Iinclude $(BCL_VARS) -I"$(NOPEN_RUNTIME)/include" -I"$(NOPEN_RUNTIME)/src" \
		$(CFLAGS) $(WARNINGS) -fno-fast-math -ffp-contract=off $(LDFLAGS) $(RUNTIME_LINK) \
		runtime/main.c runtime/app.c $(VM_SOURCES) $(BCL_SOURCES) $(BCL_DIR)/sdk/native.c \
		$(BCL_DIR)/host/posix.c $(API) -pthread -lm -ldl -o "$@"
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

$(BCL_SDK)/api1_modules.inc: $(BCL_DIR)/sdk/generate.py $(BCL_DIR)/sdk/modules.tsv
	$(PYTHON) $(BCL_DIR)/sdk/generate.py "$(BCL_SDK)"

api1-sdk: $(BCL_SDK)/api1_modules.inc

api1 api1-test api1-sanitize:
	$(MAKE) -C $(BCL_DIR) $(@:api1%=all%) OUT="$(abspath $(BUILD_DIR)/api1)"

DOTNET ?= dotnet
api1-e2e: runtime api1-sdk
	$(DOTNET) build "$(NOPEN_SCRIPT_DIR)/Compiler" -c Release
	$(PYTHON) $(BCL_DIR)/tests/e2e.py "$(DOTNET)" "$(NOPEN_SCRIPT_DIR)/Compiler/bin/Release/net10.0/Nopen.Compiler.dll" "$(BUILD_DIR)"

CMAKE ?= cmake
.PHONY: api1-shared api1-e2e-shared
api1-shared:
	$(CMAKE) -S $(BCL_DIR) -B "$(BUILD_DIR)/api1-shared" \
		-DNPA_RUNTIME_DIR="$(abspath $(NOPEN_RUNTIME))" -DNPA_BUILD_TESTS=ON -DBUILD_TESTING=OFF
	+$(CMAKE) --build "$(BUILD_DIR)/api1-shared"

api1-e2e-shared: runtime api1-sdk api1-shared
	$(DOTNET) build "$(NOPEN_SCRIPT_DIR)/Compiler" -c Release
	$(PYTHON) $(BCL_DIR)/tests/e2e.py "$(DOTNET)" "$(NOPEN_SCRIPT_DIR)/Compiler/bin/Release/net10.0/Nopen.Compiler.dll" "$(BUILD_DIR)" "$(BUILD_DIR)/api1-shared"
