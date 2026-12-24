#!/bin/bash
# Usage: build.sh <pqm4 checkout> <output directory>      (needs arm-none-eabi-gcc)
set -e
P="$(realpath "$1")"; H="$(cd "$(dirname "$0")" && pwd)"; mkdir -p "$2"; O="$(realpath "$2")"; T="$(mktemp -d)"
A="-mcpu=cortex-m4 -mthumb -mfloat-abi=hard -mfpu=fpv4-sp-d16"
C="$A -std=gnu99 -O3 -fno-common -ffunction-sections -DMUPQ -DMUPQ_NAMESPACE= -I$P/common -I$P/mupq/common"
lib() { # name dir "old=new ..."
  mkdir -p $T/$1; for f in $P/$2/*.c $P/$2/*.S $P/$2/*.s; do [ -e "$f" ] && arm-none-eabi-gcc $C -I$P/$2 -c "$f" -o $T/$1/$(basename $f).o; done
  arm-none-eabi-ld -r -o $T/$1.o $T/$1/*.o; K=""; R="--redefine-sym PQCLEAN_randombytes=randombytes"
  for m in $3; do R="$R --redefine-sym ${m%=*}=${m#*=}"; K="$K --keep-global-symbol=${m#*=}"; done
  arm-none-eabi-objcopy $R $T/$1.o $T/$1.r.o; arm-none-eabi-objcopy $K $T/$1.r.o $T/lib_$1.o; }
for n in 512 768 1024; do lib kem$n crypto_kem/ml-kem-$n/m4fspeed "crypto_kem_keypair=kem${n}_keypair crypto_kem_enc=kem${n}_enc crypto_kem_dec=kem${n}_dec"; done
lib dsa65 crypto_sign/ml-dsa-65/m4f "crypto_sign_keypair=dsa65_keypair crypto_sign_signature_ctx=dsa65_sign crypto_sign_verify_ctx=dsa65_verify"
arm-none-eabi-gcc $C -c $P/mupq/common/fips202.c -o $T/fips202.o; arm-none-eabi-gcc $C -c $P/common/keccakf1600.S -o $T/keccak.o
link() { arm-none-eabi-gcc $A -O2 -std=gnu99 -Wall $3 -I$H $H/startup.c $H/main.c $H/$2 $T/lib_*.o $T/fips202.o $T/keccak.o -nostartfiles --specs=nano.specs --specs=nosys.specs -Wl,--gc-sections -Wl,--no-warn-rwx-segments -T$H/link.ld -o $O/$1.elf; }
link qpki_bench_nrf52840 hal_nrf52840.c "-DHAL_NRF52840"
link qpki_bench_qemu hal_qemu.c "-DN_FIXED=5 -DN_SIGN=60 -DN_SEQ=5"
arm-none-eabi-objcopy -O ihex $O/qpki_bench_nrf52840.elf $O/qpki_bench_nrf52840.hex
arm-none-eabi-size $O/*.elf; rm -rf $T
