# bw-allow C 版构建（仅 Android）
#
#   make            # 构建两个 Android ABI（arm64 / arm）
#   make test       # 在 adb 连接的模拟器/设备上跑测试（需 root adb）
#   make zip        # 打 Magisk 模块包
#
# 依赖：Android NDK（默认 ~/Library/Android/sdk/ndk/27.1.12297006）

VERSION := 2.0.0
ZIP     := bw-allow-v$(VERSION).zip

NDK    ?= $(HOME)/Library/Android/sdk/ndk/27.1.12297006
API    ?= 29
CLANG  := $(NDK)/toolchains/llvm/prebuilt/$(shell ls $(NDK)/toolchains/llvm/prebuilt | head -1)/bin/clang
STRIP  := $(NDK)/toolchains/llvm/prebuilt/$(shell ls $(NDK)/toolchains/llvm/prebuilt | head -1)/bin/llvm-strip

CFLAGS  := -O2 -Wall -Wextra -Wno-deprecated-declarations
SRC     := src/bw_allow.c
BIN     := bin

all: $(BIN)/bw-allow-arm64 $(BIN)/bw-allow-arm

$(BIN)/bw-allow-arm64: $(SRC)
	@mkdir -p $(BIN)
	$(CLANG) --target=aarch64-linux-android$(API) $(CFLAGS) -fPIE -pie -o $@ $< $(LDFLAGS)
	$(STRIP) --strip-unneeded $@

$(BIN)/bw-allow-arm: $(SRC)
	@mkdir -p $(BIN)
	$(CLANG) --target=armv7a-linux-androideabi$(API) $(CFLAGS) -fPIE -pie -o $@ $< $(LDFLAGS)
	$(STRIP) --strip-unneeded $@

test: all
	sh tests/run_tests.sh

zip: all
	rm -f $(ZIP)
	zip -qr $(ZIP) module.prop customize.sh service.sh config.conf uninstall.sh META-INF $(BIN)

clean:
	rm -f $(ZIP) $(BIN)/bw-allow-*

.PHONY: all test zip clean
