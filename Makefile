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
BCL2_DIR = api/v2
BCL2_HEADERS = $(wildcard $(BCL2_DIR)/include/*.h $(BCL2_DIR)/src/*.h)
BCL2_SOURCES = $(wildcard $(BCL2_DIR)/src/*.c)
BCL2_SDK = $(BUILD_DIR)/api2-sdk
BCL2_VARS = -I$(BCL2_DIR)/include -I$(BCL2_DIR)/src -I$(BCL2_SDK)
BCL3_DIR = api/v3
BCL3_SDK = $(BUILD_DIR)/api3-sdk
BCL3_SOURCES = $(wildcard $(BCL3_DIR)/src/*.c)
BCL3_HEADERS = $(wildcard $(BCL3_DIR)/include/*.h $(BCL3_DIR)/src/*.h)
BCL3_VARS = -I$(BCL3_DIR)/include -I$(BCL3_DIR)/src -I$(BCL3_SDK)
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
$(BUILD_DIR)/nopenruntime: runtime/main.c runtime/app.c runtime/app.h $(API) $(API_HEADER) $(VM_SOURCES) $(VM_HEADERS) $(BCL_SOURCES) $(BCL_HEADERS) $(BCL_DIR)/host/posix.c $(BCL_DIR)/sdk/native.c $(BCL_SDK)/api1_modules.inc $(BCL2_SOURCES) $(BCL2_HEADERS) $(BCL2_DIR)/host/system.c $(BCL2_DIR)/sdk/native.c $(BCL2_SDK)/api2_modules.inc $(BCL3_SOURCES) $(BCL3_HEADERS) $(BCL3_DIR)/sdk/native.c $(BCL3_SDK)/api3_modules.inc Makefile
	$(CC) $(CPPFLAGS) -D_GNU_SOURCE -Iinclude $(BCL_VARS) $(BCL2_VARS) $(BCL3_VARS) -I"$(NOPEN_RUNTIME)/include" -I"$(NOPEN_RUNTIME)/src" \
		$(CFLAGS) $(WARNINGS) -fno-fast-math -ffp-contract=off $(LDFLAGS) $(RUNTIME_LINK) \
		runtime/main.c runtime/app.c $(VM_SOURCES) $(BCL_SOURCES) $(BCL_DIR)/sdk/native.c \
		$(BCL_DIR)/host/posix.c $(BCL2_SOURCES) $(BCL2_DIR)/host/system.c $(BCL2_DIR)/sdk/native.c $(BCL3_SOURCES) $(BCL3_DIR)/sdk/native.c $(API) -pthread -lm -ldl -o "$@"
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

.PHONY: api2 api2-sdk api2-test api2-sanitize api2-e2e
api2:
	$(CMAKE) -S $(BCL2_DIR) -B "$(BUILD_DIR)/api2" -DNPA_RUNTIME_DIR="$(abspath $(NOPEN_RUNTIME))" -DBUILD_TESTING=OFF
	+$(CMAKE) --build "$(BUILD_DIR)/api2"

$(BCL2_SDK)/api2_modules.inc: $(BCL2_DIR)/sdk/generate.py $(BCL2_DIR)/sdk/modules.tsv $(BCL_DIR)/sdk/generate.py $(BCL_DIR)/sdk/modules.tsv
	$(PYTHON) $(BCL2_DIR)/sdk/generate.py "$(BCL2_SDK)"

api2-sdk: $(BCL2_SDK)/api2_modules.inc

API2_TEST = $(BUILD_DIR)/api2-test
API2_TEST_SOURCES = $(wildcard $(BCL2_DIR)/tests/*.c) $(BCL_SOURCES) $(BCL2_SOURCES) $(BCL_DIR)/host/posix.c $(BCL2_DIR)/host/system.c
API2_TEST_INCLUDES = -I$(BCL_DIR)/include -I$(BCL_DIR)/src -I$(BCL2_DIR)/include -I$(BCL2_DIR)/src

$(API2_TEST): $(API2_TEST_SOURCES) $(BCL_HEADERS) $(BCL2_HEADERS) Makefile | $(BUILD_DIR)
	$(CC) $(WARNINGS) -pedantic -UNDEBUG $(API2_TEST_INCLUDES) $(CFLAGS) $(API2_TEST_SOURCES) -lm -pthread $(LDFLAGS) -o "$@"

$(API2_TEST)-sanitize: $(API2_TEST_SOURCES) $(BCL_HEADERS) $(BCL2_HEADERS) Makefile | $(BUILD_DIR)
	$(CC) $(WARNINGS) -pedantic -UNDEBUG $(API2_TEST_INCLUDES) -O1 -g -fno-omit-frame-pointer -fno-pie -no-pie \
	    -fsanitize=address,undefined $(API2_TEST_SOURCES) -lm -pthread $(LDFLAGS) -o "$@"

api2-test: $(API2_TEST)
	$(PYTHON) $(BCL2_DIR)/tests/interoperability.py "$(API2_TEST)" "$(BUILD_DIR)"

api2-sanitize: $(API2_TEST)-sanitize
	ASAN_OPTIONS=detect_leaks=1:halt_on_error=1 UBSAN_OPTIONS=halt_on_error=1 \
	    $(PYTHON) $(BCL2_DIR)/tests/interoperability.py "$(API2_TEST)-sanitize" "$(BUILD_DIR)"

api2-e2e: runtime api2-sdk
	$(DOTNET) build "$(NOPEN_SCRIPT_DIR)/Compiler" -c Release
	$(PYTHON) $(BCL2_DIR)/tests/e2e.py "$(DOTNET)" "$(NOPEN_SCRIPT_DIR)/Compiler/bin/Release/net10.0/Nopen.Compiler.dll" "$(BUILD_DIR)"

$(BCL3_SDK)/api3_modules.inc: $(BCL3_DIR)/sdk/generate.py $(BCL3_DIR)/sdk/modules.tsv $(BCL_DIR)/sdk/generate.py $(BCL_DIR)/sdk/modules.tsv $(BCL2_DIR)/sdk/modules.tsv
	$(PYTHON) $(BCL3_DIR)/sdk/generate.py "$(BCL3_SDK)"
.PHONY: api3-sdk api3-parser api3-test api3-sanitize
api3-sdk: $(BCL3_SDK)/api3_modules.inc
api3-parser:
	$(DOTNET) build "$(NOPEN_SCRIPT_DIR)/Compiler" -c Release
	$(PYTHON) "$(NOPEN_SCRIPT_DIR)/Tests/api3-spaced-verbs.py" "$(DOTNET)" "$(NOPEN_SCRIPT_DIR)/Compiler/bin/Release/net10.0/Nopen.Compiler.dll"
API3_ALL = $(VM_SOURCES) $(BCL_SOURCES) $(BCL2_SOURCES) $(BCL3_SOURCES) $(BCL_DIR)/sdk/native.c $(BCL2_DIR)/sdk/native.c $(BCL3_DIR)/sdk/native.c $(BCL_DIR)/host/posix.c $(BCL2_DIR)/host/system.c
API3_FLAGS = -D_GNU_SOURCE $(WARNINGS) $(BCL_VARS) $(BCL2_VARS) $(BCL3_VARS) -I$(NOPEN_RUNTIME)/src -I$(NOPEN_RUNTIME)/include
$(BUILD_DIR)/api3-test: $(API3_ALL) $(BCL3_HEADERS) $(BCL3_SDK)/api3_modules.inc $(BCL_SDK)/api1_modules.inc $(BCL2_SDK)/api2_modules.inc $(BCL3_DIR)/tests/core.c
	$(CC) $(API3_FLAGS) -UNDEBUG $(CFLAGS) $(API3_ALL) $(BCL3_DIR)/tests/core.c -pthread -lm -ldl -o "$@"
$(BUILD_DIR)/api3-test-sanitize: $(API3_ALL) $(BCL3_HEADERS) $(BCL3_SDK)/api3_modules.inc $(BCL_SDK)/api1_modules.inc $(BCL2_SDK)/api2_modules.inc $(BCL3_DIR)/tests/core.c
	$(CC) $(API3_FLAGS) -UNDEBUG -O1 -g -fno-omit-frame-pointer -fno-pie -no-pie -fsanitize=address,undefined $(API3_ALL) $(BCL3_DIR)/tests/core.c -pthread -lm -ldl -o "$@"
api3-test: $(BUILD_DIR)/api3-test
	"$<" "$(API3_WORKER)"
api3-sanitize: $(BUILD_DIR)/api3-test-sanitize
	ASAN_OPTIONS=detect_leaks=1:halt_on_error=1 UBSAN_OPTIONS=halt_on_error=1 "$<" "$(API3_WORKER)"

$(BUILD_DIR)/api3-echo.app: $(BCL3_DIR)/examples/echo.ns $(BCL3_SDK)/api3_modules.inc
	$(DOTNET) build "$(NOPEN_SCRIPT_DIR)/Compiler" -c Release
	$(DOTNET) "$(NOPEN_SCRIPT_DIR)/Compiler/bin/Release/net10.0/Nopen.Compiler.dll" compile "$<" -o "$@" \
	    --native-manifest "$(BCL3_SDK)/os.gorev.npm2" --native-manifest "$(BCL3_SDK)/os.bayt.npm2" \
	    --native-import "Görev.Mesaj Al" os.gorev "mesaj al" --native-import "Görev.Mesaj Gönder" os.gorev "mesaj gönder" \
	    --native-import Bayt.Kapat os.bayt baytkapat --native-import Bayt.Metinden os.bayt baytmetinden
API3_WORKER ?= $(BUILD_DIR)/api3-echo.app
api3-test api3-sanitize: $(BUILD_DIR)/api3-echo.app
.PHONY: api3-e2e api3
api3-e2e: runtime api3-sdk
	$(DOTNET) build "$(NOPEN_SCRIPT_DIR)/Compiler" -c Release
	$(PYTHON) $(BCL3_DIR)/tests/e2e.py "$(DOTNET)" "$(NOPEN_SCRIPT_DIR)/Compiler/bin/Release/net10.0/Nopen.Compiler.dll"
api3: runtime api3-sdk
