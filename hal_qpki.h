#ifndef HAL_QPKI_H
#define HAL_QPKI_H
#include <stdint.h>
#include <stddef.h>
#ifdef HAL_NRF52840
#define HAL_PLATFORM "nrf52840"
#define HAL_CLOCK_HZ 64000000u
#else
#define HAL_PLATFORM "qemu-not-a-measurement"
#define HAL_CLOCK_HZ 25000000u
#endif
void hal_init(void);
void hal_puts(const char *s);
uint32_t hal_cycles(void);
uint32_t hal_cycles_since(uint32_t t0);
void hal_trigger(int on);          /* GPIO high during each timed operation, for a power analyser */
void hal_exit(void);
int randombytes(uint8_t *buf, size_t len);
#endif
