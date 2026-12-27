CC ?= cc
CPPFLAGS ?= -Iinclude -D_GNU_SOURCE
CFLAGS ?= -std=c11 -O2 -g -Wall -Wextra
LDFLAGS ?=

BUILD := build
TARGET := $(BUILD)/wayondroid-runtime
GUEST := $(BUILD)/guest_hello
GUEST_DYNAMIC := $(BUILD)/guest_dynamic
SOURCES := src/main.c src/runtime.c src/stub.c src/loader.c
OBJECTS := $(SOURCES:src/%.c=$(BUILD)/%.o)
HEADERS := include/wr_shared.h src/raw_syscall.h src/runtime.h src/loader.h

.PHONY: all test clean

all: $(TARGET) $(GUEST) $(GUEST_DYNAMIC)

$(BUILD)/%.o: src/%.c | $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) -c $< -o $@

$(OBJECTS): $(HEADERS)

$(TARGET): $(OBJECTS)
	$(CC) $(LDFLAGS) -o $@ $(OBJECTS)

$(GUEST): tests/guest_hello.c | $(BUILD)
	$(CC) $(CFLAGS) -static-pie -o $@ $<

$(GUEST_DYNAMIC): tests/guest_hello.c | $(BUILD)
	$(CC) $(CFLAGS) -o $@ $<

$(BUILD):
	mkdir -p $(BUILD)

test: $(TARGET) $(GUEST) $(GUEST_DYNAMIC)
	sh tests/fastpath_test.sh
	sh tests/loader_test.sh

clean:
	rm -rf $(BUILD)
