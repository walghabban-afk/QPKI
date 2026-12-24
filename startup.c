#include <stdint.h>
extern uint32_t _sidata, _sdata, _edata, _sbss, _ebss, _estack;
int main(void);
void Reset_Handler(void)
{
  *(volatile uint32_t *)0xE000ED88 |= 0xFu << 20; __asm__ volatile("dsb\n isb");      /* FPU on */
  uint32_t *s = &_sidata, *d = &_sdata; while (d < &_edata) *d++ = *s++;
  for (d = &_sbss; d < &_ebss; d++) *d = 0;
  main(); for (;;) { }
}
void Hang_Handler(void) { for (;;) { } }
__attribute__((section(".vectors"), used)) void (*const vectors[64])(void) = {
  (void (*)(void))&_estack, Reset_Handler, [2 ... 63] = Hang_Handler };
