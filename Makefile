SHELL := /bin/sh

NAME := hfile
SRC  := hfile.c

BUILD_DIR := build

D_LINUX_X64 := $(BUILD_DIR)/linux-x86_64
D_LINUX_A64 := $(BUILD_DIR)/linux-aarch64
D_LINUX_I386 := $(BUILD_DIR)/linux-i386
D_LINUX_ARMV7 := $(BUILD_DIR)/linux-armv7
D_LINUX_RV64 := $(BUILD_DIR)/linux-riscv64
D_LINUX_MIPS := $(BUILD_DIR)/linux-mips-o32
D_ANDROID := $(BUILD_DIR)/android

BIN_LINUX_X64 := $(D_LINUX_X64)/$(NAME)
BIN_LINUX_A64 := $(D_LINUX_A64)/$(NAME)
BIN_LINUX_I386 := $(D_LINUX_I386)/$(NAME)
BIN_LINUX_ARMV7 := $(D_LINUX_ARMV7)/$(NAME)
BIN_LINUX_RV64 := $(D_LINUX_RV64)/$(NAME)
BIN_LINUX_MIPS := $(D_LINUX_MIPS)/$(NAME)
BIN_ANDROID := $(D_ANDROID)/$(NAME)

UNAME_S := $(shell uname -s 2>/dev/null || echo unknown)
UNAME_M := $(shell uname -m 2>/dev/null || echo unknown)
UNAME_O := $(shell uname -o 2>/dev/null || echo unknown)

HOST_CC ?= cc
STRIP ?= strip
INSTALL ?= install

LINUX_X86_64_CC ?= x86_64-linux-gnu-gcc
LINUX_AARCH64_CC ?= aarch64-linux-gnu-gcc
LINUX_I386_CC ?= i686-linux-gnu-gcc
LINUX_ARMV7_CC ?= arm-linux-gnueabihf-gcc
LINUX_RISCV64_CC ?= riscv64-linux-gnu-gcc
LINUX_MIPS_O32_CC ?= mips-linux-gnu-gcc

ANDROID_CC ?= cc

COMMON_CFLAGS := -Os \
  -fno-builtin \
  -fno-stack-protector \
  -fno-asynchronous-unwind-tables -fno-unwind-tables \
  -fno-ident \
  -ffunction-sections -fdata-sections

COMMON_LDFLAGS := -Wl,--gc-sections -Wl,-s -Wl,--build-id=none

LINUX_FLAGS := -nostdlib -static -no-pie
ANDROID_FLAGS := -fPIE -pie

ifeq ($(PREFIX),)
  ifeq ($(UNAME_O),Android)
    PREFIX := /data/data/com.termux/files/usr
  else
    PREFIX := /usr/local
  endif
endif

BINDIR := $(PREFIX)/bin

.PHONY: all host help check-src check-tool \
  linux-x86_64 linux-aarch64 linux-i386 linux-armv7 linux-riscv64 linux-mips-o32 \
  android install uninstall clean rm

all: host

help:
	@echo "TARGETS"
	@echo "  make host"
	@echo "  make linux-x86_64"
	@echo "  make linux-aarch64"
	@echo "  make linux-i386"
	@echo "  make linux-armv7"
	@echo "  make linux-riscv64"
	@echo "  make linux-mips-o32"
	@echo "  make android"
	@echo "  make install"
	@echo "  make uninstall"
	@echo "  make clean"
	@echo "  make rm"
	@echo ""
	@echo "VARS"
	@echo "  PREFIX=/usr/local"
	@echo "  STRIP=strip"
	@echo "  ANDROID_CC=cc"
	@echo "  LINUX_X86_64_CC=..."
	@echo "  LINUX_AARCH64_CC=..."
	@echo "  LINUX_I386_CC=..."
	@echo "  LINUX_ARMV7_CC=..."
	@echo "  LINUX_RISCV64_CC=..."
	@echo "  LINUX_MIPS_O32_CC=..."

check-src:
	@if [ ! -f "$(SRC)" ]; then \
		echo "error: missing $(SRC)"; \
		exit 1; \
	fi

define req
	@command -v $(1) >/dev/null 2>&1 || { echo "error: missing tool: $(1)"; exit 1; }
endef

host: check-src
ifeq ($(UNAME_O),Android)
	@$(MAKE) --no-print-directory android
else ifeq ($(UNAME_S),Linux)
ifeq ($(UNAME_M),x86_64)
	@$(MAKE) --no-print-directory linux-x86_64
else ifeq ($(UNAME_M),aarch64)
	@$(MAKE) --no-print-directory linux-aarch64
else ifeq ($(UNAME_M),armv7l)
	@$(MAKE) --no-print-directory linux-armv7
else ifeq ($(UNAME_M),i686)
	@$(MAKE) --no-print-directory linux-i386
else
	@echo "error: unsupported host: $(UNAME_S) $(UNAME_M)"
	@echo "use explicit target"
	@exit 1
endif
else
	@echo "error: unsupported host: $(UNAME_S)"
	@exit 1
endif

linux-x86_64: check-src
	$(call req,$(LINUX_X86_64_CC))
	$(call req,$(STRIP))
	@mkdir -p $(D_LINUX_X64)
	$(LINUX_X86_64_CC) $(COMMON_CFLAGS) $(LINUX_FLAGS) $(COMMON_LDFLAGS) $(SRC) -o $(BIN_LINUX_X64)
	$(STRIP) -s $(BIN_LINUX_X64)
	@echo "built: $(BIN_LINUX_X64)"

linux-aarch64: check-src
	$(call req,$(LINUX_AARCH64_CC))
	$(call req,$(STRIP))
	@mkdir -p $(D_LINUX_A64)
	$(LINUX_AARCH64_CC) $(COMMON_CFLAGS) $(LINUX_FLAGS) $(COMMON_LDFLAGS) $(SRC) -o $(BIN_LINUX_A64)
	$(STRIP) -s $(BIN_LINUX_A64)
	@echo "built: $(BIN_LINUX_A64)"

linux-i386: check-src
	$(call req,$(LINUX_I386_CC))
	$(call req,$(STRIP))
	@mkdir -p $(D_LINUX_I386)
	$(LINUX_I386_CC) $(COMMON_CFLAGS) $(LINUX_FLAGS) $(COMMON_LDFLAGS) $(SRC) -o $(BIN_LINUX_I386)
	$(STRIP) -s $(BIN_LINUX_I386)
	@echo "built: $(BIN_LINUX_I386)"

linux-armv7: check-src
	$(call req,$(LINUX_ARMV7_CC))
	$(call req,$(STRIP))
	@mkdir -p $(D_LINUX_ARMV7)
	$(LINUX_ARMV7_CC) $(COMMON_CFLAGS) $(LINUX_FLAGS) $(COMMON_LDFLAGS) $(SRC) -o $(BIN_LINUX_ARMV7)
	$(STRIP) -s $(BIN_LINUX_ARMV7)
	@echo "built: $(BIN_LINUX_ARMV7)"

linux-riscv64: check-src
	$(call req,$(LINUX_RISCV64_CC))
	$(call req,$(STRIP))
	@mkdir -p $(D_LINUX_RV64)
	$(LINUX_RISCV64_CC) $(COMMON_CFLAGS) $(LINUX_FLAGS) $(COMMON_LDFLAGS) $(SRC) -o $(BIN_LINUX_RV64)
	$(STRIP) -s $(BIN_LINUX_RV64)
	@echo "built: $(BIN_LINUX_RV64)"

linux-mips-o32: check-src
	$(call req,$(LINUX_MIPS_O32_CC))
	$(call req,$(STRIP))
	@mkdir -p $(D_LINUX_MIPS)
	$(LINUX_MIPS_O32_CC) $(COMMON_CFLAGS) $(LINUX_FLAGS) $(COMMON_LDFLAGS) $(SRC) -o $(BIN_LINUX_MIPS)
	$(STRIP) -s $(BIN_LINUX_MIPS)
	@echo "built: $(BIN_LINUX_MIPS)"

android: check-src
	$(call req,$(ANDROID_CC))
	$(call req,$(STRIP))
	@mkdir -p $(D_ANDROID)
	$(ANDROID_CC) $(COMMON_CFLAGS) $(ANDROID_FLAGS) $(COMMON_LDFLAGS) $(SRC) -o $(BIN_ANDROID)
	$(STRIP) -s $(BIN_ANDROID)
	@echo "built: $(BIN_ANDROID)"

install: host
	$(call req,$(INSTALL))
	@mkdir -p "$(BINDIR)"
ifeq ($(UNAME_O),Android)
	$(INSTALL) -m 0755 "$(BIN_ANDROID)" "$(BINDIR)/$(NAME)"
else ifeq ($(UNAME_S),Linux)
ifeq ($(UNAME_M),x86_64)
	$(INSTALL) -m 0755 "$(BIN_LINUX_X64)" "$(BINDIR)/$(NAME)"
else ifeq ($(UNAME_M),aarch64)
	$(INSTALL) -m 0755 "$(BIN_LINUX_A64)" "$(BINDIR)/$(NAME)"
else
	@echo "error: install unsupported on this host arch"
	@exit 1
endif
else
	@echo "error: install unsupported host"
	@exit 1
endif
	@echo "installed: $(BINDIR)/$(NAME)"

uninstall:
	@rm -f "$(BINDIR)/$(NAME)"
	@echo "removed: $(BINDIR)/$(NAME)"

clean:
	@rm -rf "$(BUILD_DIR)"
	@echo "removed: $(BUILD_DIR)"

rm: clean