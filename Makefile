CC ?= cc
CPPFLAGS ?= -Iinclude -D_GNU_SOURCE
CFLAGS ?= -std=c11 -O2 -g -Wall -Wextra -fno-stack-protector
LDFLAGS ?=

BUILD := build
TARGET := $(BUILD)/wayondroid-runtime
BINDERD := $(BUILD)/binderd
GUEST := $(BUILD)/guest_hello
GUEST_DYNAMIC := $(BUILD)/guest_dynamic
SOURCES := src/main.c src/runtime.c src/stub.c src/loader.c src/binder_shim.c
OBJECTS := $(SOURCES:src/%.c=$(BUILD)/%.o)
ASM_SOURCES := src/trampoline.S
ASM_OBJECTS := $(ASM_SOURCES:src/%.S=$(BUILD)/%.o)
HEADERS := include/wr_shared.h include/binder_wire.h src/raw_syscall.h src/runtime.h src/loader.h src/binder_compat.h src/binder_shim.h

.PHONY: all test clean

all: $(TARGET) $(BINDERD) $(GUEST) $(GUEST_DYNAMIC)

$(BUILD)/%.o: src/%.c | $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) -c $< -o $@

$(BUILD)/%.o: src/%.S | $(BUILD)
	$(CC) $(CPPFLAGS) -c $< -o $@

$(OBJECTS): $(HEADERS)

$(TARGET): $(OBJECTS) $(ASM_OBJECTS)
	$(CC) $(LDFLAGS) -o $@ $(OBJECTS) $(ASM_OBJECTS)

$(BINDERD): src/binderd.c include/binder_wire.h | $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o $@ $<

$(GUEST): tests/guest_hello.c | $(BUILD)
	$(CC) $(CFLAGS) -static-pie -o $@ $<

$(GUEST_DYNAMIC): tests/guest_hello.c | $(BUILD)
	$(CC) $(CFLAGS) -o $@ $<

$(BUILD):
	mkdir -p $(BUILD)

test: $(TARGET) $(BINDERD) $(GUEST) $(GUEST_DYNAMIC)
	sh tests/fastpath_test.sh
	sh tests/loader_test.sh

clean:
	rm -rf $(BUILD)
