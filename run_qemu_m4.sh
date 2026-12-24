#!/bin/bash
# Build pqm4 Cortex-M4 firmware for the device-side primitives and execute it on an emulated
# Cortex-M4 (QEMU mps2-an386). Usage: run_qemu_m4.sh <pqm4 checkout> <output dir>
set -u
PQM4="$1"; OUT="$2"; mkdir -p "$OUT"; cd "$PQM4"
SCHEMES="crypto_kem_ml-kem-512_m4fspeed crypto_kem_ml-kem-768_m4fspeed crypto_kem_ml-kem-1024_m4fspeed crypto_sign_ml-dsa-65_m4f"
T=""
for s in $SCHEMES; do for k in test stack speed testvectors; do T="$T elf/${s}_${k}.elf"; done; done
make -j2 PLATFORM=mps2-an386 $T > "$OUT/build.log" 2>&1 || echo BUILD_FAIL >> "$OUT/build.log"
for s in $SCHEMES; do for k in test stack testvectors; do
  timeout 900 qemu-system-arm -M mps2-an386 -nographic -semihosting -kernel elf/${s}_${k}.elf > "$OUT/${s}_${k}.txt" 2>&1
done
  timeout 1800 qemu-system-arm -M mps2-an386 -icount shift=0 -nographic -semihosting -kernel elf/${s}_speed.elf > "$OUT/${s}_speed_icount.txt" 2>&1
done
# cross-check: optimised M4 assembly output must equal the PQClean reference C output on the same emulated core
for s in ml-kem-512 ml-kem-768 ml-kem-1024; do
  make -j2 PLATFORM=mps2-an386 elf/mupq_pqclean_crypto_kem_${s}_clean_testvectors.elf >> "$OUT/build.log" 2>&1
  timeout 900 qemu-system-arm -M mps2-an386 -nographic -semihosting -kernel elf/mupq_pqclean_crypto_kem_${s}_clean_testvectors.elf > "$OUT/crypto_kem_${s}_clean_testvectors.txt" 2>&1
  cmp -s "$OUT/crypto_kem_${s}_clean_testvectors.txt" "$OUT/crypto_kem_${s}_m4fspeed_testvectors.txt" && echo "$s m4fspeed==clean testvectors IDENTICAL" || echo "$s testvectors DIFFER"
done > "$OUT/testvector_crosscheck.txt"
make -j2 PLATFORM=mps2-an386 elf/mupq_pqclean_crypto_sign_ml-dsa-65_clean_testvectors.elf >> "$OUT/build.log" 2>&1
timeout 900 qemu-system-arm -M mps2-an386 -nographic -semihosting -kernel elf/mupq_pqclean_crypto_sign_ml-dsa-65_clean_testvectors.elf > "$OUT/crypto_sign_ml-dsa-65_clean_testvectors.txt" 2>&1
cmp -s "$OUT/crypto_sign_ml-dsa-65_clean_testvectors.txt" "$OUT/crypto_sign_ml-dsa-65_m4f_testvectors.txt" && echo "ml-dsa-65 m4f==clean testvectors IDENTICAL" >> "$OUT/testvector_crosscheck.txt" || echo "ml-dsa-65 testvectors DIFFER" >> "$OUT/testvector_crosscheck.txt"
(cd "$PQM4" && git rev-parse HEAD) > "$OUT/pqm4_commit.txt"; qemu-system-arm --version | head -1 > "$OUT/qemu_version.txt"; arm-none-eabi-gcc --version | head -1 > "$OUT/gcc_version.txt"
echo ALLDONE > "$OUT/done.flag"
