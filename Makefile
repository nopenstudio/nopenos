CC ?= cc
AR ?= ar
PYTHON ?= python3
BUILD_DIR ?= build
NOPEN_SCRIPT_DIR ?= ../NopenScript
CFLAGS ?= -O2 -g
RUNTIME_LINK ?= -static

API = $(BUILD_DIR)/libnopenos.a
API_HEADER = include/nopenos/system.h
ROOTS = magma/roots.c include/nopenos/roots.h
SANDBOX = magma/sandbox.c include/nopenos/sandbox.h
SIPAHI_CORE_SOURCES = magma/bekci_supervisor.c magma/sipahi_vault_crypto.c magma/sipahi_vault.c magma/sipahi_net_filter.c magma/sipahi_ipc.c
SIPAHI_CORE_OBJECTS = $(BUILD_DIR)/bekci-supervisor.o $(BUILD_DIR)/sipahi-vault-crypto.o $(BUILD_DIR)/sipahi-vault.o $(BUILD_DIR)/sipahi-net-filter.o $(BUILD_DIR)/sipahi-ipc.o
ADMIN_OBJECTS = $(BUILD_DIR)/orbit-admin.o $(BUILD_DIR)/magma-sandbox.o $(BUILD_DIR)/magma-perm.o $(BUILD_DIR)/magma-files.o $(SIPAHI_CORE_OBJECTS) $(BUILD_DIR)/npi-protocol.o
ADMIN_SOURCES = magma/orbit_admin.c magma/sandbox.c magma/perm.c magma/files.c $(SIPAHI_CORE_SOURCES) nopenium/protocol.c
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
BCL35_DIR = api/v35
BCL35_HEADERS = $(wildcard $(BCL35_DIR)/include/*.h $(BCL35_DIR)/src/*.h)
BCL35_SOURCES = $(BCL35_DIR)/src/net_core.c $(BCL35_DIR)/src/net_posix.c $(BCL35_DIR)/src/tls_openssl.c $(BCL35_DIR)/src/http.c $(BCL35_DIR)/src/ws.c
BCL35_SDK = $(BUILD_DIR)/api35-sdk
BCL35_VARS = -I$(BCL35_DIR)/include -I$(BCL35_DIR)/src -I$(BCL35_SDK)
BCL4_DIR = api/v4
BCL4_HEADERS = $(wildcard $(BCL4_DIR)/include/*.h $(BCL4_DIR)/src/*.h)
BCL4_SOURCES = $(wildcard $(BCL4_DIR)/src/*.c)
BCL4_SDK = $(BUILD_DIR)/api4-sdk
BCL4_VARS = -I$(BCL4_DIR)/include -I$(BCL4_DIR)/src -I$(BCL4_SDK)
NET_LIBS ?= -lssl -lcrypto
VM_HEADERS = $(wildcard $(NOPEN_RUNTIME)/src/*.h $(NOPEN_RUNTIME)/include/*.h)

.PHONY: all api runtime initramfs test test-runtime test-boot api1 api1-test api1-sanitize api1-sdk api1-e2e api35 api35-sdk api35-test api35-sanitize api35-e2e
.DELETE_ON_ERROR:

all: api runtime
api: $(API) $(BUILD_DIR)/nopenctl
runtime: $(BUILD_DIR)/nopenruntime

$(BUILD_DIR):
	mkdir -p "$@"

$(BUILD_DIR)/system.o: magma/system.c $(API_HEADER) Makefile | $(BUILD_DIR)
	$(CC) $(CPPFLAGS) -D_GNU_SOURCE -Iinclude $(CFLAGS) $(WARNINGS) -c $< -o "$@"

$(BUILD_DIR)/magma-identity.o: magma/identity.c include/nopenos/identity.h $(API_HEADER) Makefile | $(BUILD_DIR)
	$(CC) $(CPPFLAGS) -D_GNU_SOURCE -Iinclude $(CFLAGS) $(WARNINGS) -c $< -o "$@"

$(BUILD_DIR)/magma-browser-identity.o: magma/browser_identity.c include/nopenos/identity.h $(API_HEADER) Makefile | $(BUILD_DIR)
	$(CC) $(CPPFLAGS) -D_GNU_SOURCE -Iinclude $(CFLAGS) $(WARNINGS) -c $< -o "$@"

$(API): $(BUILD_DIR)/system.o $(BUILD_DIR)/magma-identity.o $(BUILD_DIR)/magma-browser-identity.o
	$(AR) rcs "$@" $^

$(BUILD_DIR)/nopenctl: tools/nopenctl.c $(API) $(API_HEADER) $(ADMIN_OBJECTS) Makefile
	$(CC) $(CPPFLAGS) -Iinclude $(CFLAGS) $(WARNINGS) $(LDFLAGS) -static $< $(API) $(ADMIN_OBJECTS) -o "$@"

ifeq ($(wildcard $(NOPEN_RUNTIME)/include/nopen_native_context.h),)
.PHONY: $(BUILD_DIR)/nopenruntime
$(BUILD_DIR)/nopenruntime:
	@echo 'NopenScript API 1 Runtime support missing. Set NOPEN_SCRIPT_DIR to the checkout described in README.md.' >&2
	@exit 1
else
$(BUILD_DIR)/nopenruntime: runtime/main.c runtime/app.c runtime/app.h $(ROOTS) $(SANDBOX) $(API) $(API_HEADER) $(VM_SOURCES) $(VM_HEADERS) $(BCL_SOURCES) $(BCL_HEADERS) $(BCL_DIR)/host/posix.c $(BCL_DIR)/sdk/native.c $(BCL_SDK)/api1_modules.inc $(BCL2_SOURCES) $(BCL2_HEADERS) $(BCL2_DIR)/host/system.c $(BCL2_DIR)/sdk/native.c $(BCL2_SDK)/api2_modules.inc $(BCL35_SOURCES) $(BCL35_HEADERS) $(BCL35_DIR)/sdk/native.c $(BCL35_SDK)/api35_modules.inc $(BCL4_SOURCES) $(BCL4_HEADERS) $(BCL4_DIR)/sdk/native.c $(BCL4_SDK)/api4_modules.inc $(ADMIN_SOURCES) include/nopenos/orbit_admin.h $(RUNTIME_TEST_DEPS) Makefile
	$(CC) $(CPPFLAGS) -D_GNU_SOURCE -Iinclude $(BCL_VARS) $(BCL2_VARS) $(BCL35_VARS) $(BCL4_VARS) -I"$(NOPEN_RUNTIME)/include" -I"$(NOPEN_RUNTIME)/src" \
		$(CFLAGS) $(WARNINGS) -fno-fast-math -ffp-contract=off $(LDFLAGS) $(RUNTIME_LINK) \
		runtime/main.c runtime/app.c magma/roots.c $(VM_SOURCES) $(BCL_SOURCES) $(BCL_DIR)/sdk/native.c \
		$(BCL_DIR)/host/posix.c $(BCL2_SOURCES) $(BCL2_DIR)/host/system.c $(BCL2_DIR)/sdk/native.c \
		$(BCL35_SOURCES) $(BCL35_DIR)/sdk/native.c $(BCL4_SOURCES) $(BCL4_DIR)/sdk/native.c $(ADMIN_SOURCES) $(API) $(NET_LIBS) -pthread -lm -ldl -o "$@"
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

$(BCL35_SDK)/api35_modules.inc: $(BCL35_DIR)/sdk/generate.py $(BCL35_DIR)/sdk/modules.tsv $(BCL_DIR)/sdk/generate.py $(BCL_DIR)/sdk/modules.tsv $(BCL2_DIR)/sdk/modules.tsv
	$(PYTHON) $(BCL35_DIR)/sdk/generate.py "$(BCL35_SDK)"

api35-sdk: $(BCL35_SDK)/api35_modules.inc

api35:
	$(CMAKE) -S $(BCL35_DIR) -B "$(BUILD_DIR)/api35" -DNPA_RUNTIME_DIR="$(abspath $(NOPEN_RUNTIME))" -DBUILD_TESTING=OFF
	+$(CMAKE) --build "$(BUILD_DIR)/api35"

API35_TEST = $(BUILD_DIR)/api35-test
API35_TEST_SOURCES = $(BCL35_DIR)/tests/net_test.c $(BCL_SOURCES) $(BCL2_SOURCES) $(BCL35_SOURCES) $(BCL_DIR)/host/posix.c $(BCL2_DIR)/host/system.c
API35_TEST_INCLUDES = -I$(BCL_DIR)/include -I$(BCL_DIR)/src -I$(BCL2_DIR)/include -I$(BCL2_DIR)/src -I$(BCL35_DIR)/include -I$(BCL35_DIR)/src

$(API35_TEST): $(API35_TEST_SOURCES) $(BCL_HEADERS) $(BCL2_HEADERS) $(BCL35_HEADERS) Makefile | $(BUILD_DIR)
	$(CC) $(WARNINGS) -pedantic -UNDEBUG $(API35_TEST_INCLUDES) $(CFLAGS) $(API35_TEST_SOURCES) $(NET_LIBS) -lm -pthread -ldl $(LDFLAGS) -o "$@"

$(API35_TEST)-sanitize: $(API35_TEST_SOURCES) $(BCL_HEADERS) $(BCL2_HEADERS) $(BCL35_HEADERS) Makefile | $(BUILD_DIR)
	$(CC) $(WARNINGS) -pedantic -UNDEBUG $(API35_TEST_INCLUDES) -O1 -g -fno-omit-frame-pointer -fno-pie -no-pie \
	    -fsanitize=address,undefined $(API35_TEST_SOURCES) $(NET_LIBS) -lm -pthread -ldl $(LDFLAGS) -o "$@"

api35-test: $(API35_TEST)
	"$(API35_TEST)"

api35-sanitize: $(API35_TEST)-sanitize
	ASAN_OPTIONS=detect_leaks=1:halt_on_error=1 UBSAN_OPTIONS=halt_on_error=1 "$(API35_TEST)-sanitize"

api35-e2e: runtime api35-sdk
	$(DOTNET) build "$(NOPEN_SCRIPT_DIR)/Compiler" -c Release
	$(PYTHON) $(BCL35_DIR)/tests/e2e.py "$(DOTNET)" "$(NOPEN_SCRIPT_DIR)/Compiler/bin/Release/net10.0/Nopen.Compiler.dll" "$(BUILD_DIR)"


PKG_CONFIG ?= pkg-config
NPI_CFLAGS ?= $(shell $(PKG_CONFIG) --cflags libdrm xkbcommon)
NPI_LIBS ?= $(shell $(PKG_CONFIG) --libs libdrm xkbcommon)
NPI_SOURCES = nopenium/protocol.c nopenium/session.c
NPI_HEADERS = include/nopenos/nopenium.h nopenium/session.h

.PHONY: nopenium nopenium-client test-nopenium nopenium-image
nopenium-client: $(BUILD_DIR)/libnopenium.a
nopenium: nopenium-client $(BUILD_DIR)/nopenium-server

$(BUILD_DIR)/npi-protocol.o: nopenium/protocol.c include/nopenos/nopenium.h | $(BUILD_DIR)
	$(CC) $(CPPFLAGS) -D_GNU_SOURCE -Iinclude $(WARNINGS) $(CFLAGS) -c $< -o "$@"

$(BUILD_DIR)/libnopenium.a: $(BUILD_DIR)/magma-orbit.o $(BUILD_DIR)/magma-ota-ipc.o $(ADMIN_OBJECTS)
	$(AR) rcs "$@" $^

CURSOR_SOURCES = nopenium/cursor.c nopenium/cursor_policy.c nopenium/cursor_theme.c nopenium/ncp.c
CURSOR_HEADERS = nopenium/cursor.h nopenium/cursor_policy.h nopenium/cursor_theme.h nopenium/ncp.h
CURSOR_CFLAGS ?= $(shell $(PKG_CONFIG) --cflags libpng libzstd)
CURSOR_LIBS ?= $(shell $(PKG_CONFIG) --libs libpng libzstd) -pthread -lm
$(BUILD_DIR)/nopenium-server: $(CURSOR_SOURCES) $(CURSOR_HEADERS) nopenium/server.c nopenium/kms.c nopenium/kms.h $(NPI_SOURCES) $(NPI_HEADERS) $(SANDBOX) $(BUILD_DIR)/orbit-admin.o $(BUILD_DIR)/magma-perm.o $(BUILD_DIR)/magma-files.o $(SIPAHI_CORE_OBJECTS) | $(BUILD_DIR)
	$(CC) $(CPPFLAGS) -D_GNU_SOURCE -Iinclude $(NPI_CFLAGS) $(CURSOR_CFLAGS) $(WARNINGS) $(CFLAGS) $(LDFLAGS) \
		nopenium/server.c nopenium/kms.c $(NPI_SOURCES) magma/sandbox.c $(BUILD_DIR)/orbit-admin.o $(BUILD_DIR)/magma-perm.o $(BUILD_DIR)/magma-files.o $(SIPAHI_CORE_OBJECTS) $(CURSOR_SOURCES) $(NPI_LIBS) $(CURSOR_LIBS) -o "$@"

$(BUILD_DIR)/test-nopenium: tests/nopenium.c $(NPI_SOURCES) $(NPI_HEADERS) | $(BUILD_DIR)
	$(CC) $(CPPFLAGS) -D_GNU_SOURCE -Iinclude -Inopenium $(WARNINGS) $(CFLAGS) $(LDFLAGS) \
		tests/nopenium.c $(NPI_SOURCES) -o "$@"

test-nopenium: $(BUILD_DIR)/test-nopenium
	"$<"

NOPENIUM_ROOT ?= $(BUILD_DIR)/nopenium-root
nopenium-image: all
	$(PYTHON) tools/mkinitramfs.py --runtime "$(BUILD_DIR)/nopenruntime" \
		--ctl "$(BUILD_DIR)/nopenctl" --boot-app "$(BOOT_APP)" --overlay "$(NOPENIUM_ROOT)" \
		"$(BUILD_DIR)/nopenium.cpio.gz"

$(BUILD_DIR)/magma-orbit.o: magma/orbit.c include/nopenos/orbit.h | $(BUILD_DIR)
	$(CC) $(CPPFLAGS) -D_GNU_SOURCE -Iinclude $(WARNINGS) $(CFLAGS) -c $< -o "$@"

$(BUILD_DIR)/magma-files.o: magma/files.c include/nopenos/files.h | $(BUILD_DIR)
	$(CC) $(CPPFLAGS) -D_GNU_SOURCE -Iinclude $(WARNINGS) $(CFLAGS) -c $< -o "$@"

$(BUILD_DIR)/magma-perm.o: magma/perm.c include/nopenos/perm.h include/nopenos/files.h include/nopenos/roots.h | $(BUILD_DIR)
	$(CC) $(CPPFLAGS) -D_GNU_SOURCE -Iinclude $(WARNINGS) $(CFLAGS) -c $< -o "$@"

.PHONY: files-test files-sanitize perm-test perm-sanitize
files-test: $(BUILD_DIR)/files-test
	"$<"

files-sanitize: $(BUILD_DIR)/files-test-sanitize
	ASAN_OPTIONS=detect_leaks=1:halt_on_error=1 UBSAN_OPTIONS=halt_on_error=1 "$<"

$(BUILD_DIR)/files-test: tests/files.c magma/files.c include/nopenos/files.h | $(BUILD_DIR)
	$(CC) $(CPPFLAGS) -D_GNU_SOURCE -Iinclude $(WARNINGS) $(CFLAGS) -UNDEBUG tests/files.c magma/files.c -o "$@"

$(BUILD_DIR)/files-test-sanitize: tests/files.c magma/files.c include/nopenos/files.h | $(BUILD_DIR)
	$(CC) $(CPPFLAGS) -D_GNU_SOURCE -Iinclude $(WARNINGS) -UNDEBUG -O1 -g -fno-omit-frame-pointer \
		-fsanitize=address,undefined -fno-sanitize-recover=undefined tests/files.c magma/files.c -o "$@"

perm-test: $(BUILD_DIR)/perm-test
	"$<"

perm-sanitize: $(BUILD_DIR)/perm-test-sanitize
	ASAN_OPTIONS=detect_leaks=1:halt_on_error=1 UBSAN_OPTIONS=halt_on_error=1 "$<"

$(BUILD_DIR)/perm-test: tests/perm.c magma/perm.c magma/files.c include/nopenos/perm.h include/nopenos/files.h include/nopenos/roots.h | $(BUILD_DIR)
	$(CC) $(CPPFLAGS) -D_GNU_SOURCE -Iinclude $(WARNINGS) $(CFLAGS) -UNDEBUG tests/perm.c magma/perm.c magma/files.c -o "$@"

$(BUILD_DIR)/perm-test-sanitize: tests/perm.c magma/perm.c magma/files.c include/nopenos/perm.h include/nopenos/files.h include/nopenos/roots.h | $(BUILD_DIR)
	$(CC) $(CPPFLAGS) -D_GNU_SOURCE -Iinclude $(WARNINGS) -UNDEBUG -O1 -g -fno-omit-frame-pointer \
		-fsanitize=address,undefined -fno-sanitize-recover=undefined tests/perm.c magma/perm.c magma/files.c -o "$@"

$(BUILD_DIR)/perm-guest: tests/perm.c magma/perm.c magma/files.c include/nopenos/perm.h include/nopenos/files.h include/nopenos/roots.h | $(BUILD_DIR)
	$(CC) $(CPPFLAGS) -D_GNU_SOURCE -Iinclude $(WARNINGS) $(CFLAGS) -UNDEBUG -static tests/perm.c magma/perm.c magma/files.c -o "$@"

$(BUILD_DIR)/bekci-supervisor.o: magma/bekci_supervisor.c include/nopenos/sipahi.h include/nopenos/perm.h | $(BUILD_DIR)
	$(CC) $(CPPFLAGS) -D_GNU_SOURCE -Iinclude $(WARNINGS) $(CFLAGS) -c $< -o "$@"

$(BUILD_DIR)/sipahi-vault-crypto.o: magma/sipahi_vault_crypto.c include/nopenos/sipahi.h include/nopenos/perm.h | $(BUILD_DIR)
	$(CC) $(CPPFLAGS) -D_GNU_SOURCE -Iinclude $(WARNINGS) $(CFLAGS) -c $< -o "$@"

$(BUILD_DIR)/sipahi-vault.o: magma/sipahi_vault.c include/nopenos/sipahi.h include/nopenos/perm.h | $(BUILD_DIR)
	$(CC) $(CPPFLAGS) -D_GNU_SOURCE -Iinclude $(WARNINGS) $(CFLAGS) -c $< -o "$@"

$(BUILD_DIR)/sipahi-net-filter.o: magma/sipahi_net_filter.c include/nopenos/sipahi.h include/nopenos/perm.h | $(BUILD_DIR)
	$(CC) $(CPPFLAGS) -D_GNU_SOURCE -Iinclude $(WARNINGS) $(CFLAGS) -c $< -o "$@"

$(BUILD_DIR)/sipahi-ipc.o: magma/sipahi_ipc.c include/nopenos/sipahi.h include/nopenos/perm.h | $(BUILD_DIR)
	$(CC) $(CPPFLAGS) -D_GNU_SOURCE -Iinclude $(WARNINGS) $(CFLAGS) -c $< -o "$@"

.PHONY: sipahi2-test sipahi2-sanitize
sipahi2-test: $(BUILD_DIR)/sipahi2-test
	"$<"

sipahi2-sanitize: $(BUILD_DIR)/sipahi2-test-sanitize
	ASAN_OPTIONS=detect_leaks=1:halt_on_error=1 UBSAN_OPTIONS=halt_on_error=1 "$<"

$(BUILD_DIR)/sipahi2-test: tests/sipahi_core.c $(SIPAHI_CORE_SOURCES) include/nopenos/sipahi.h include/nopenos/perm.h | $(BUILD_DIR)
	$(CC) $(CPPFLAGS) -D_GNU_SOURCE -Iinclude $(WARNINGS) $(CFLAGS) -UNDEBUG tests/sipahi_core.c $(SIPAHI_CORE_SOURCES) -o "$@"

$(BUILD_DIR)/sipahi2-test-sanitize: tests/sipahi_core.c $(SIPAHI_CORE_SOURCES) include/nopenos/sipahi.h include/nopenos/perm.h | $(BUILD_DIR)
	$(CC) $(CPPFLAGS) -D_GNU_SOURCE -Iinclude $(WARNINGS) $(CFLAGS) -UNDEBUG -O1 -g -fno-omit-frame-pointer \
		-fsanitize=address,undefined -fno-sanitize-recover=undefined tests/sipahi_core.c $(SIPAHI_CORE_SOURCES) -o "$@"

$(BUILD_DIR)/sipahi2-guest: tests/sipahi2_guest.c $(SIPAHI_CORE_SOURCES) magma/sandbox.c include/nopenos/sipahi.h include/nopenos/perm.h include/nopenos/sandbox.h | $(BUILD_DIR)
	$(CC) $(CPPFLAGS) -D_GNU_SOURCE -Iinclude $(WARNINGS) $(CFLAGS) -UNDEBUG -static tests/sipahi2_guest.c $(SIPAHI_CORE_SOURCES) magma/sandbox.c -o "$@"

.PHONY: identity-test identity-sanitize
identity-test: $(BUILD_DIR)/identity-test
	"$<"

identity-sanitize: $(BUILD_DIR)/identity-test-sanitize
	ASAN_OPTIONS=detect_leaks=1:halt_on_error=1 UBSAN_OPTIONS=halt_on_error=1 "$<"

$(BUILD_DIR)/identity-test: tests/identity.c magma/identity.c magma/browser_identity.c magma/system.c include/nopenos/identity.h include/nopenos/system.h | $(BUILD_DIR)
	$(CC) $(CPPFLAGS) -D_GNU_SOURCE -Iinclude $(WARNINGS) $(CFLAGS) -UNDEBUG tests/identity.c magma/identity.c magma/browser_identity.c magma/system.c -o "$@"

$(BUILD_DIR)/identity-test-sanitize: tests/identity.c magma/identity.c magma/browser_identity.c magma/system.c include/nopenos/identity.h include/nopenos/system.h | $(BUILD_DIR)
	$(CC) $(CPPFLAGS) -D_GNU_SOURCE -Iinclude $(WARNINGS) $(CFLAGS) -UNDEBUG -O1 -g -fno-omit-frame-pointer \
		-fsanitize=address,undefined -fno-sanitize-recover=undefined tests/identity.c magma/identity.c magma/browser_identity.c magma/system.c -o "$@"

$(BUILD_DIR)/magma-ota-ipc.o: magma/ota_ipc.c include/nopenos/ota_ipc.h | $(BUILD_DIR)
	$(CC) $(CPPFLAGS) -D_GNU_SOURCE -Iinclude $(WARNINGS) $(CFLAGS) -c $< -o "$@"

$(BUILD_DIR)/orbit-admin.o: magma/orbit_admin.c include/nopenos/orbit_admin.h include/nopenos/ota_ipc.h include/nopenos/perm.h include/nopenos/sipahi.h include/nopenos/roots.h include/nopenos/sandbox.h include/nopenos/nopenium.h | $(BUILD_DIR)
	$(CC) $(CPPFLAGS) -Iinclude $(WARNINGS) $(CFLAGS) -c $< -o "$@"


.PHONY: api4 api4-sdk api4-test api4-sanitize api4-e2e
api4: runtime api4-sdk $(BUILD_DIR)/kabuk.app $(BUILD_DIR)/kabuk-us.app

api4-sdk: $(BCL4_SDK)/api4_modules.inc

$(BCL4_SDK)/api4_modules.inc: $(BCL4_DIR)/sdk/generate.py $(BCL4_DIR)/sdk/modules.tsv $(BCL35_SDK)/api35_modules.inc
	$(PYTHON) "$(BCL4_DIR)/sdk/generate.py" "$(BCL4_SDK)" "$(BCL35_SDK)"

$(BUILD_DIR)/api4-test: $(BCL4_SOURCES) $(BCL4_HEADERS) $(BCL4_DIR)/tests/shell.c $(BCL_SOURCES) $(BCL_HEADERS) $(ADMIN_SOURCES) | $(BUILD_DIR)
	$(CC) $(CPPFLAGS) $(WARNINGS) $(CFLAGS) $(BCL_VARS) $(BCL4_VARS) -Iinclude -UNDEBUG \
		$(BCL4_DIR)/tests/shell.c $(BCL4_SOURCES) $(BCL_SOURCES) $(ADMIN_SOURCES) -D_GNU_SOURCE -lm -pthread $(LDFLAGS) -o "$@"

api4-test: $(BUILD_DIR)/api4-test
	"$<"

$(BUILD_DIR)/api4-test-sanitize: $(BCL4_SOURCES) $(BCL4_HEADERS) $(BCL4_DIR)/tests/shell.c $(BCL_SOURCES) $(BCL_HEADERS) $(ADMIN_SOURCES) | $(BUILD_DIR)
	$(CC) $(CPPFLAGS) $(WARNINGS) -O1 -g -fno-omit-frame-pointer -fno-pie -no-pie -fsanitize=address,undefined \
		$(BCL_VARS) $(BCL4_VARS) -Iinclude -UNDEBUG \
		$(BCL4_DIR)/tests/shell.c $(BCL4_SOURCES) $(BCL_SOURCES) $(ADMIN_SOURCES) -D_GNU_SOURCE -lm -pthread $(LDFLAGS) -o "$@"

api4-sanitize: $(BUILD_DIR)/api4-test-sanitize
	ASAN_OPTIONS=detect_leaks=1:halt_on_error=1 UBSAN_OPTIONS=halt_on_error=1 "$<"

$(BUILD_DIR)/kabuk.app $(BUILD_DIR)/kabuk-us.app &: $(BCL4_DIR)/examples/kabuk.ns $(BCL4_DIR)/examples/us.ns $(BCL4_DIR)/sdk/build_shell.py $(BCL4_SDK)/api4_modules.inc
	$(DOTNET) build "$(NOPEN_SCRIPT_DIR)/Compiler" -c Release
	$(PYTHON) $(BCL4_DIR)/sdk/build_shell.py "$(DOTNET)" "$(NOPEN_SCRIPT_DIR)/Compiler/bin/Release/net10.0/Nopen.Compiler.dll" "$(BUILD_DIR)" "$(BCL4_SDK)"

api4-e2e: api4
	+$(MAKE) BUILD_DIR="$(abspath $(BUILD_DIR))/api4-runtime-sanitize" RUNTIME_LINK= \
		CFLAGS="-O1 -g -fno-omit-frame-pointer -fsanitize=address,undefined" \
		LDFLAGS="-fsanitize=address,undefined -no-pie" runtime
	$(PYTHON) $(BCL4_DIR)/tests/e2e.py "$(BUILD_DIR)" "$(BUILD_DIR)/api4-runtime-sanitize/nopenruntime"

OTA_DIR = system/ota
OTA_SOURCES = $(OTA_DIR)/manifest.c $(OTA_DIR)/download.c $(OTA_DIR)/stage.c $(OTA_DIR)/boot.c
OTA_IPC_SOURCES = $(OTA_DIR)/server.c magma/ota_ipc.c
OTA_IPC_HEADERS = $(OTA_DIR)/server.h include/nopenos/ota_ipc.h
OTA_NET_SOURCES = $(filter-out $(BCL35_DIR)/tests/net_test.c,$(API35_TEST_SOURCES))
OTA_TEST_DEPS = $(OTA_DIR)/ota.h $(OTA_DIR)/boot.h $(BCL_HEADERS) $(BCL2_HEADERS) $(BCL35_HEADERS) Makefile
OTA_LIBS = $(NET_LIBS) -lm -pthread -ldl
OTA_STATIC_LIBS ?= $(shell $(PKG_CONFIG) --static --libs openssl) -lm -pthread -ldl
OTA_LINK ?= -static
OTA_TEST = $(BUILD_DIR)/ota-test
OTA_IPC_TEST = $(BUILD_DIR)/ota-ipc-test

.PHONY: ota-test ota-sanitize
$(OTA_TEST): $(OTA_DIR)/tests/ota.c $(OTA_SOURCES) $(OTA_NET_SOURCES) $(OTA_TEST_DEPS) | $(BUILD_DIR)
	$(CC) $(CPPFLAGS) $(WARNINGS) -DNOPEN_OTA_TEST $(API35_TEST_INCLUDES) -I$(OTA_DIR) \
		$(CFLAGS) $< $(OTA_SOURCES) $(OTA_NET_SOURCES) $(OTA_LIBS) $(LDFLAGS) -o "$@"

$(OTA_TEST)-sanitize: $(OTA_DIR)/tests/ota.c $(OTA_SOURCES) $(OTA_NET_SOURCES) $(OTA_TEST_DEPS) | $(BUILD_DIR)
	$(CC) $(CPPFLAGS) $(WARNINGS) -DNOPEN_OTA_TEST $(API35_TEST_INCLUDES) -I$(OTA_DIR) \
		-O1 -g -fno-omit-frame-pointer -fno-pie -no-pie -fsanitize=address,undefined \
		$< $(OTA_SOURCES) $(OTA_NET_SOURCES) $(OTA_LIBS) $(LDFLAGS) -o "$@"

$(OTA_IPC_TEST): $(OTA_DIR)/tests/ipc.c $(OTA_SOURCES) $(OTA_IPC_SOURCES) $(OTA_NET_SOURCES) $(OTA_TEST_DEPS) $(OTA_IPC_HEADERS) | $(BUILD_DIR)
	$(CC) $(CPPFLAGS) $(WARNINGS) -DNOPEN_OTA_TEST -UNDEBUG $(API35_TEST_INCLUDES) -Iinclude -I$(OTA_DIR) \
		$(CFLAGS) $< $(OTA_SOURCES) $(OTA_IPC_SOURCES) $(OTA_NET_SOURCES) $(OTA_LIBS) $(LDFLAGS) -o "$@"

$(OTA_IPC_TEST)-sanitize: $(OTA_DIR)/tests/ipc.c $(OTA_SOURCES) $(OTA_IPC_SOURCES) $(OTA_NET_SOURCES) $(OTA_TEST_DEPS) $(OTA_IPC_HEADERS) | $(BUILD_DIR)
	$(CC) $(CPPFLAGS) $(WARNINGS) -DNOPEN_OTA_TEST -UNDEBUG $(API35_TEST_INCLUDES) -Iinclude -I$(OTA_DIR) \
		-O1 -g -fno-omit-frame-pointer -fno-pie -no-pie -fsanitize=address,undefined \
		$< $(OTA_SOURCES) $(OTA_IPC_SOURCES) $(OTA_NET_SOURCES) $(OTA_LIBS) $(LDFLAGS) -o "$@"

ota-test: $(OTA_TEST) $(OTA_IPC_TEST) $(BUILD_DIR)/ota-disk-test
	$(PYTHON) $(OTA_DIR)/tests/https.py "$(OTA_TEST)"
	$(PYTHON) $(OTA_DIR)/tests/ipc.py "$(OTA_IPC_TEST)"
	$(PYTHON) $(OTA_DIR)/tests/disk.py "$(BUILD_DIR)/ota-disk-test"

ota-sanitize: $(OTA_TEST)-sanitize $(OTA_IPC_TEST)-sanitize $(BUILD_DIR)/ota-disk-test-sanitize
	ASAN_OPTIONS=detect_leaks=1:halt_on_error=1 UBSAN_OPTIONS=halt_on_error=1 \
		$(PYTHON) $(OTA_DIR)/tests/https.py "$(OTA_TEST)-sanitize"
	ASAN_OPTIONS=detect_leaks=1:halt_on_error=1 UBSAN_OPTIONS=halt_on_error=1 \
		$(PYTHON) $(OTA_DIR)/tests/ipc.py "$(OTA_IPC_TEST)-sanitize"
	ASAN_OPTIONS=detect_leaks=1:halt_on_error=1 UBSAN_OPTIONS=halt_on_error=1 \
		$(PYTHON) $(OTA_DIR)/tests/disk.py "$(BUILD_DIR)/ota-disk-test-sanitize"

OTA_DISK_TEST = $(OTA_DIR)/tests/disk.c $(OTA_DIR)/disk_guard.c
$(BUILD_DIR)/ota-disk-test: $(OTA_DISK_TEST) $(OTA_DIR)/disk_guard.h | $(BUILD_DIR)
	$(CC) $(CPPFLAGS) $(WARNINGS) -I$(OTA_DIR) $(CFLAGS) $(OTA_DISK_TEST) $(LDFLAGS) -o "$@"

$(BUILD_DIR)/ota-disk-test-sanitize: $(OTA_DISK_TEST) $(OTA_DIR)/disk_guard.h | $(BUILD_DIR)
	$(CC) $(CPPFLAGS) $(WARNINGS) -I$(OTA_DIR) -O1 -g -fno-omit-frame-pointer -fno-pie -no-pie \
		-fsanitize=address,undefined $(OTA_DISK_TEST) $(LDFLAGS) -o "$@"

.PHONY: ota-installer
ota-installer: $(BUILD_DIR)/nopen-install

$(BUILD_DIR)/nopen-install: $(OTA_DIR)/install.c $(OTA_DIR)/disk_guard.c $(OTA_DIR)/disk_guard.h | $(BUILD_DIR)
	$(CC) $(CPPFLAGS) $(WARNINGS) $(CFLAGS) $(OTA_DIR)/install.c $(OTA_DIR)/disk_guard.c -lcrypto $(LDFLAGS) -o "$@"

.PHONY: ota
ota: $(BUILD_DIR)/nopen-ota ota-installer

$(BUILD_DIR)/nopen-ota: $(OTA_DIR)/manager.c $(ROOTS) $(OTA_DIR)/dhcp.c $(OTA_DIR)/dhcp.h $(OTA_SOURCES) $(OTA_IPC_SOURCES) $(OTA_IPC_HEADERS) $(OTA_NET_SOURCES) $(OTA_TEST_DEPS) $(OTA_DIR)/boot.h | $(BUILD_DIR)
	$(CC) $(CPPFLAGS) $(WARNINGS) $(API35_TEST_INCLUDES) -Iinclude -I$(OTA_DIR) $(CFLAGS) \
		$< magma/roots.c $(OTA_DIR)/dhcp.c $(OTA_SOURCES) $(OTA_IPC_SOURCES) $(OTA_NET_SOURCES) $(OTA_STATIC_LIBS) $(OTA_LINK) $(LDFLAGS) -o "$@"

.PHONY: ota-manifest-check
ota-manifest-check: api4-sdk
	cd "$(BCL4_SDK)" && sha256sum --strict -c "$(abspath api/v4/sdk/npm2-v2.sha256)"
	@test "$$(find "$(BCL4_SDK)" -maxdepth 1 -name '*.npm2' | wc -l)" -eq 20
	@printf 'PASS v2_manifest_sha256 sealed_providers=20\n'

.PHONY: ota-qemu-boot-test
ota-qemu-boot-test:
	$(PYTHON) $(OTA_DIR)/tests/qemu_boot.py $(OTA_QEMU_ARGS)

.PHONY: ota-policy-test
ota-policy-test: runtime
	$(DOTNET) build "$(NOPEN_SCRIPT_DIR)/Compiler" -c Release
	$(PYTHON) $(OTA_DIR)/tests/policy.py "$(DOTNET)" "$(NOPEN_SCRIPT_DIR)/Compiler/bin/Release/net10.0/Nopen.Compiler.dll" \
		"$(BUILD_DIR)/nopenruntime" "$(BUILD_DIR)"

$(BUILD_DIR)/sipahi-guest: tests/sipahi_guest.c $(ROOTS) $(SANDBOX) | $(BUILD_DIR)
	$(CC) $(CPPFLAGS) $(CFLAGS) $(WARNINGS) -Iinclude -static $< magma/sandbox.c $(LDFLAGS) -o "$@"

.PHONY: sipahi-qemu-probes
sipahi-qemu-probes: $(BUILD_DIR)/sipahi-guest
	$(MAKE) BUILD_DIR="$(BUILD_DIR)/sipahi-us" \
		LDFLAGS='$(LDFLAGS) -Wl,--wrap=npa4_admin $(abspath tests/sipahi_us.c)' \
		RUNTIME_TEST_DEPS="$(abspath tests/sipahi_us.c)" api4

$(BUILD_DIR)/magma-sandbox.o: magma/sandbox.c include/nopenos/sandbox.h | $(BUILD_DIR)
	$(CC) $(CPPFLAGS) -Iinclude $(WARNINGS) $(CFLAGS) -c $< -o "$@"

.PHONY: test-cursor
test-cursor: $(BUILD_DIR)/test-cursor
	$(PYTHON) tests/cursor_codec.py "$<" assets/cursors/nopenium

$(BUILD_DIR)/test-cursor: tests/cursor.c $(CURSOR_SOURCES) nopenium/protocol.c $(CURSOR_HEADERS) $(NPI_HEADERS) | $(BUILD_DIR)
	$(CC) $(CPPFLAGS) -D_GNU_SOURCE -Iinclude -Inopenium $(CURSOR_CFLAGS) $(WARNINGS) $(CFLAGS) -UNDEBUG $(LDFLAGS) \
		$(filter %.c,$^) $(CURSOR_LIBS) -lcrypto -Wl,--wrap=malloc,--wrap=calloc,--wrap=realloc,--wrap=free -o "$@"
