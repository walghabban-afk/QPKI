/* Bare-metal HAL for the Nordic nRF52840 (Cortex-M4F, 64 MHz, 256 KB RAM, 1 MB Flash, IEEE 802.15.4).
 * UART0 TX on P0.06 at 115200 baud (on-board debugger of the nRF52840-DK); trigger on P0.03. */
#include "hal_qpki.h"
#define REG(a) (*(volatile uint32_t *)(a))
#define TRIGGER_PIN 3u
void hal_init(void)
{
  REG(0x40000100) = 0; REG(0x40000000) = 1; while (!REG(0x40000100)) { }      /* start the 32 MHz crystal */
  REG(0x4001E540) = 1;                                                        /* NVMC: enable instruction cache */
  REG(0x50000000u + 0x700 + 4 * 6) = 1; REG(0x50000508) = 1u << 6;            /* P0.06 output, high */
  REG(0x50000000u + 0x700 + 4 * TRIGGER_PIN) = 1; REG(0x5000050C) = 1u << TRIGGER_PIN;
  REG(0x4000250C) = 6; REG(0x40002524) = 0x01D7E000; REG(0x40002500) = 4; REG(0x40002008) = 1;
  REG(0x4000D504) = 1; REG(0x4000D000) = 1;                                   /* RNG with bias correction */
  REG(0xE000EDFC) |= 1u << 24; REG(0xE0001004) = 0; REG(0xE0001000) |= 1;     /* DWT cycle counter */
  for (volatile uint32_t i = 0; i < 8000000; i++) { }                         /* let the serial link open */
}
void hal_puts(const char *s) { for (; *s; s++) { REG(0x4000211C) = 0; REG(0x4000251C) = (uint8_t)*s; while (!REG(0x4000211C)) { } } }
uint32_t hal_cycles(void) { return REG(0xE0001004); }
uint32_t hal_cycles_since(uint32_t t0) { return REG(0xE0001004) - t0; }
void hal_trigger(int on) { REG(on ? 0x50000508 : 0x5000050C) = 1u << TRIGGER_PIN; }
void hal_exit(void) { }
int randombytes(uint8_t *b, size_t n)
{ while (n--) { REG(0x4000D100) = 0; while (!REG(0x4000D100)) { } *b++ = (uint8_t)REG(0x4000D508); } return 0; }
