/* HAL used only to test the firmware logic and memory layout under QEMU. Its times are meaningless. */
#include "hal_qpki.h"
#define REG(a) (*(volatile uint32_t *)(a))
static uint32_t x = 0x1234567;
static int sh(int op, const void *a) { register int r0 __asm__("r0") = op; register const void *r1 __asm__("r1") = a; __asm__ volatile("bkpt 0xAB" : "+r"(r0) : "r"(r1) : "memory"); return r0; }
void hal_init(void) { REG(0xE000E014) = 0xFFFFFF; REG(0xE000E018) = 0; REG(0xE000E010) = 5; }
void hal_puts(const char *s) { sh(4, s); }
uint32_t hal_cycles(void) { return REG(0xE000E018); }
uint32_t hal_cycles_since(uint32_t t0) { return (t0 - REG(0xE000E018)) & 0xFFFFFF; }
void hal_trigger(int on) { (void)on; }
void hal_exit(void) { sh(0x18, (void *)0x20026); }
int randombytes(uint8_t *b, size_t n) { while (n--) { x ^= x << 13; x ^= x >> 17; x ^= x << 5; *b++ = (uint8_t)x; } return 0; }
