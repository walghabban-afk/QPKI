"""Regenerate every table and figure of the manuscript.  Usage:  python3 compute_all.py
The emulated Cortex-M4 run (experiments/run_qemu_m4.sh) needs an ARM toolchain, QEMU and a pqm4
checkout and is run separately; its logs are shipped in results/qemu_m4/ and only summarised here."""
import json, os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import config
from experiments import exp1_certificates, exp2_handshake, exp3_energy_latency, exp4_scheduler_lifetime, exp5_emulated_m4
import make_figures


def main():
    os.makedirs(config.RESULTS, exist_ok=True)
    exp1_certificates.main()
    exp2_handshake.main()
    exp3_energy_latency.main()
    exp4_scheduler_lifetime.main()
    exp5_emulated_m4.main()
    for fn in (make_figures.fig2_architecture, make_figures.fig3_handshake, make_figures.fig4_latency,
               make_figures.fig5_energy, make_figures.fig6_compression, make_figures.fig7_ram,
               make_figures.fig8_battery):
        fn()
    print("all results regenerated in", config.RESULTS)


if __name__ == "__main__":
    main()
