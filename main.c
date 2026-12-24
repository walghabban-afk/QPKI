/* Measurement firmware for the device side of the QPKI-SmartHome handshake (Algorithm 1):
 * ML-KEM-512/768/1024.Encaps, ML-DSA-65.Verify, ML-DSA-65.Sign (hedged), and the complete sequence
 * Verify + Encaps(768) + Sign.  The cryptographic code is the unmodified pqm4 code.
 * Output lines: R,<operation>,<iteration>,<cycles>   (parsed by parse_log.py) */
#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include "hal_qpki.h"

int kem512_keypair(uint8_t *pk, uint8_t *sk);   int kem512_enc(uint8_t *ct, uint8_t *ss, const uint8_t *pk);   int kem512_dec(uint8_t *ss, const uint8_t *ct, const uint8_t *sk);
int kem768_keypair(uint8_t *pk, uint8_t *sk);   int kem768_enc(uint8_t *ct, uint8_t *ss, const uint8_t *pk);   int kem768_dec(uint8_t *ss, const uint8_t *ct, const uint8_t *sk);
int kem1024_keypair(uint8_t *pk, uint8_t *sk);  int kem1024_enc(uint8_t *ct, uint8_t *ss, const uint8_t *pk);  int kem1024_dec(uint8_t *ss, const uint8_t *ct, const uint8_t *sk);
int dsa65_keypair(uint8_t *pk, uint8_t *sk);
int dsa65_sign(uint8_t *sig, size_t *siglen, const uint8_t *m, size_t mlen, const uint8_t *ctx, size_t ctxlen, const uint8_t *sk);
int dsa65_verify(const uint8_t *sig, size_t siglen, const uint8_t *m, size_t mlen, const uint8_t *ctx, size_t ctxlen, const uint8_t *pk);

#ifndef N_FIXED
#define N_FIXED 100      /* encapsulation and verification */
#endif
#ifndef N_SIGN
#define N_SIGN 1000      /* signing uses rejection sampling, so it needs more runs */
#endif
#ifndef N_SEQ
#define N_SEQ 100
#endif
#define SIGBYTES 3309

static uint8_t ek[1568], dk[3168], ct[1568], ss1[32], ss2[32];
static uint8_t pk[1952], sk[4032], sig[SIGBYTES], msg[1568 + 32];
static unsigned errors;

static void put_u(uint32_t v) { char b[11]; int i = 10; b[10] = 0; do { b[--i] = (char)('0' + v % 10); v /= 10; } while (v); hal_puts(b + i); }
static void rec(const char *op, unsigned i, uint32_t cyc) { hal_puts("R,"); hal_puts(op); hal_puts(","); put_u(i); hal_puts(","); put_u(cyc); hal_puts("\n"); }
#define TIME(var, call) do { hal_trigger(1); uint32_t t0_ = hal_cycles(); int rc_ = (call); var = hal_cycles_since(t0_); hal_trigger(0); if (rc_) errors++; } while (0)

typedef int (*kp_t)(uint8_t *, uint8_t *); typedef int (*en_t)(uint8_t *, uint8_t *, const uint8_t *); typedef int (*de_t)(uint8_t *, const uint8_t *, const uint8_t *);
static void bench_kem(const char *name, kp_t kp, en_t en, de_t de)
{
  uint32_t c;
  for (unsigned i = 0; i < N_FIXED; i++) {
    if (kp(ek, dk)) errors++;
    TIME(c, en(ct, ss1, ek)); rec(name, i, c);
    if (de(ss2, ct, dk) || memcmp(ss1, ss2, 32)) errors++;
  }
}

int main(void)
{
  uint32_t c; size_t sl;
  hal_init();
  hal_puts("\nQPKI-BENCH,v1,platform="); hal_puts(HAL_PLATFORM); hal_puts(",clock_hz="); put_u(HAL_CLOCK_HZ); hal_puts("\n");
  bench_kem("encaps512", kem512_keypair, kem512_enc, kem512_dec);
  bench_kem("encaps768", kem768_keypair, kem768_enc, kem768_dec);
  bench_kem("encaps1024", kem1024_keypair, kem1024_enc, kem1024_dec);

  for (unsigned i = 0; i < N_SIGN; i++) {             /* message = ciphertext (1088 B) + transcript hash (32 B) */
    if (i % 100 == 0 && dsa65_keypair(pk, sk)) errors++;
    randombytes(msg, 1120);
    TIME(c, dsa65_sign(sig, &sl, msg, 1120, NULL, 0, sk)); rec("sign65", i, c);
    if (i < N_FIXED) { TIME(c, dsa65_verify(sig, sl, msg, 1120, NULL, 0, pk)); rec("verify65", i, c); }
    else if (i % 50 == 0 && dsa65_verify(sig, sl, msg, 1120, NULL, 0, pk)) errors++;
    if (i < 3) { msg[0] ^= 1; if (dsa65_verify(sig, sl, msg, 1120, NULL, 0, pk) == 0) errors++; }   /* must reject */
  }

  if (kem768_keypair(ek, dk)) errors++;
  for (unsigned i = 0; i < N_SEQ; i++) {              /* steps 11 to 13 of Algorithm 1 back to back */
    uint8_t h[32]; randombytes(h, 32);
    if (dsa65_sign(sig, &sl, h, 32, NULL, 0, sk)) errors++;      /* stands for the gateway signature */
    hal_trigger(1);
    uint32_t t = hal_cycles();
    int rc = dsa65_verify(sig, sl, h, 32, NULL, 0, pk);
    rc |= kem768_enc(ct, ss1, ek);
    memcpy(msg, ct, 1088); memcpy(msg + 1088, h, 32);
    rc |= dsa65_sign(sig, &sl, msg, 1120, NULL, 0, sk);
    c = hal_cycles_since(t);
    hal_trigger(0);
    if (rc) errors++;
    rec("sequence768", i, c);
  }
  hal_puts("QPKI-BENCH,done,errors="); put_u(errors); hal_puts("\n");
  hal_exit();
  for (;;) { }
}
