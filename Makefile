CC ?= cc
CPPFLAGS ?= -Iinclude -D_GNU_SOURCE
CFLAGS ?= -std=c11 -O2 -g -Wall -Wextra
LDFLAGS ?=

BUILD := build
TARGET := $(BUILD)/wayondroid-runtime
SOURCES := src/main.c src/runtime.c src/stub.c
OBJECTS := $(SOURCES:src/%.c=$(BUILD)/%.o)

.PHONY: all test clean

all: $(TARGET)

$(BUILD)/%.o: src/%.c | $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) -c $< -o $@

$(TARGET): $(OBJECTS)
	$(CC) $(LDFLAGS) -o $@ $(OBJECTS)

$(BUILD):
	mkdir -p $(BUILD)

test: $(TARGET)
	sh tests/fastpath_test.sh

clean:
	rm -rf $(BUILD)
