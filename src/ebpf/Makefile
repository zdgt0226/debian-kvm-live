CLANG ?= clang
LLVM_STRIP ?= llvm-strip
OUT := ../../config/includes.chroot/usr/local/lib/appliance-ebpf/sb_tproxy.bpf.o
SRC := sb_tproxy.bpf.c

.PHONY: all clean

all: $(OUT)

$(OUT): $(SRC)
	@mkdir -p $(dir $(OUT))
	$(CLANG) -O2 -g -target bpf -D__TARGET_ARCH_x86 -I/usr/include/x86_64-linux-gnu -Wall -Wextra -Werror -c $(SRC) -o $(OUT)

clean:
	rm -f $(OUT)
