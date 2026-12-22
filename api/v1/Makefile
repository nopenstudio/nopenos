CC ?= cc
AR ?= ar
OUT ?= ../../build/api1
CFLAGS ?= -O2 -g
WARN = -std=c11 -pedantic -Wall -Wextra -Werror
INCLUDE = -Iinclude -Isrc
SOURCES = $(wildcard src/*.c)
HEADERS = $(wildcard include/*.h src/*.h src/*.inc)
OBJECTS = $(SOURCES:src/%.c=$(OUT)/%.o)
TESTS = tests/core.c tests/files.c host/posix.c

.PHONY: all all-test all-sanitize
.DELETE_ON_ERROR:

all: $(OUT)/libnopen_api1.a

$(OUT):
	mkdir -p "$@"

$(OUT)/%.o: src/%.c $(HEADERS) Makefile | $(OUT)
	$(CC) $(CPPFLAGS) $(CFLAGS) $(WARN) $(INCLUDE) -c $< -o "$@"

$(OUT)/libnopen_api1.a: $(OBJECTS)
	$(AR) rcs "$@" $(OBJECTS)

$(OUT)/test: $(TESTS) $(OUT)/libnopen_api1.a $(HEADERS) Makefile
	$(CC) $(CPPFLAGS) $(CFLAGS) $(WARN) $(INCLUDE) -UNDEBUG $(TESTS) $(OUT)/libnopen_api1.a $(LDFLAGS) -lm -pthread -o "$@"

$(OUT)/test-sanitize: $(TESTS) $(SOURCES) $(HEADERS) Makefile | $(OUT)
	$(CC) $(CPPFLAGS) $(WARN) $(INCLUDE) -UNDEBUG -O1 -g -fsanitize=address,undefined \
		-fno-omit-frame-pointer -fno-pie -no-pie $(SOURCES) $(TESTS) $(LDFLAGS) -lm -pthread -o "$@"

all-test: $(OUT)/test
	"$(OUT)/test"

all-sanitize: $(OUT)/test-sanitize
	ASAN_OPTIONS=detect_leaks=1:halt_on_error=1 UBSAN_OPTIONS=halt_on_error=1 "$(OUT)/test-sanitize"
