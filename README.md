# Cycle measurement on a real Cortex-M4 board

**Status: this firmware has not been run on a board. The package contains no hardware measurement.** Its logic was tested
under QEMU with the same memory layout (0 errors); the nRF52840 start-up, serial, random-number and timer code can only be
confirmed on the board.

It times ML-KEM-512/768/1024.Encaps, ML-DSA-65.Verify, ML-DSA-65.Sign (1,000 runs) and the complete device sequence of
Algorithm 1 with the unmodified pqm4 code and the DWT cycle counter. Target: Nordic nRF52840 (Cortex-M4F, 64 MHz, 256 KB
RAM, IEEE 802.15.4 radio). P0.03 is high during each timed operation, as a trigger for a power analyser.

## Option A: FIT IoT-LAB (remote testbed, no own board needed)
1. Register at https://www.iot-lab.info with an academic e-mail address (Gmail and similar are not accepted).
2. New experiment: site Saclay, board "Nordic nRF52840DK", 1 node, 20 minutes, firmware `firmware/qpki_bench_nrf52840.elf`.
3. Record the serial output on the Saclay front end and reset the node once while recording:
   `serial_aggregator -i <experiment id> | tee qpki.log`   and in a second terminal   `iotlab-node --reset`
4. Wait for the line `QPKI-BENCH,done,errors=0` (a few minutes).

## Option B: own nRF52840-DK
Copy `firmware/qpki_bench_nrf52840.hex` to the board's USB drive, open its serial port at 115200 baud, press reset, save the output.

## Evaluate
`python3 hardware/parse_log.py qpki.log` writes `results/hardware/measured_cycles.csv`. The parser refuses emulator logs,
incomplete logs and runs with functional errors.

This gives measured latency. Energy additionally needs a power analyser (for example a Nordic PPK2) on the board's current
measurement header; the IoT-LAB documentation describes consumption monitoring for its M3 nodes only.

Rebuild: `./build.sh <pqm4 checkout> <output directory>`.
