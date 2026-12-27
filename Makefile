# stuxnet-study -- portable study build
#
#   make          build the simulator (build/stuxnet-study)
#   make check    compile both programs and run only the C tests
#   make verify   run the C tests and offline documentation checks
#   make clean    remove build products
#
# Nothing here needs Windows or any part of the original sample.

CC       ?= cc
CFLAGS   ?= -O2 -g
WARNINGS := -Wall -Wextra -Wpedantic -Wshadow
CPPFLAGS := -Iinclude
PYTHON   ?= python3
BUILD    := build

LIB_SOURCES := \
	src/c2.c \
	src/catalog.c \
	src/config.c \
	src/plc_proxy.c \
	src/rootkit.c \
	src/sequence_ab.c \
	src/sequence_c.c \
	src/usb.c

LIB_OBJECTS := $(patsubst src/%.c,$(BUILD)/%.o,$(LIB_SOURCES))
MAIN_OBJECT := $(BUILD)/main.o
TEST_OBJECT := $(BUILD)/test_study.o

.PHONY: all check docs-check verify clean

all: $(BUILD)/stuxnet-study

$(BUILD):
	mkdir -p $(BUILD)

$(BUILD)/%.o: src/%.c include/stuxnet.h | $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) $(WARNINGS) -std=c11 -c $< -o $@

$(BUILD)/test_study.o: tests/test_study.c include/stuxnet.h | $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) $(WARNINGS) -std=c11 -c $< -o $@

$(BUILD)/stuxnet-study: $(LIB_OBJECTS) $(MAIN_OBJECT)
	$(CC) $(CFLAGS) $^ -o $@

$(BUILD)/test_study: $(LIB_OBJECTS) $(TEST_OBJECT)
	$(CC) $(CFLAGS) $^ -o $@

check: all $(BUILD)/test_study
	./$(BUILD)/test_study

docs-check:
	$(PYTHON) tests/check_docs.py

verify: check docs-check

clean:
	rm -rf $(BUILD)
