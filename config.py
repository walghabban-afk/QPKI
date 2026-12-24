"""Declared model constants of the QPKI-SmartHome reference package (single source of truth)."""
import os

ROOT = os.path.dirname(os.path.abspath(__file__))
DATA = os.path.join(ROOT, "data")
RESULTS = os.path.join(ROOT, "results")
FIGURES = os.path.join(ROOT, "figures")

# --- computation model -------------------------------------------------------------------------
PQM4_COMMIT = "3d30868dbd7a5f4d4cf44120684bd1fb1cad9bec"   # mupq/pqm4 checkout the csv was copied from
PQM4_CSV = os.path.join(DATA, "pqm4_benchmarks.csv")
F_CLK_HZ = 168e6          # STM32F429ZI maximum core clock
P_MCU_MW = 293.7          # STM32F429ZI run mode, 89 mA at 3.3 V (datasheet, all peripherals enabled, 168 MHz)
KEM_IMPL = "m4fspeed"
DSA_IMPL = "m4f"

# --- communication model -----------------------------------------------------------------------
BITRATE_BPS = 250_000     # IEEE 802.15.4 O-QPSK 2.4 GHz
FRAME_PAYLOAD_B = 81      # declared payload bytes carried per frame
FRAME_OVERHEAD_B = 9      # declared per-frame header bytes
RADIO_MW = (30.0, 45.0, 60.0)   # representative IEEE 802.15.4 transceiver active powers
NONCE_B = 16              # 128-bit nonces
MSG_TYPE_B = 1            # one message-type byte per handshake message
THETA_B = 1               # one byte carries the selected parameter set

# --- scheduler profile -------------------------------------------------------------------------
MIX = {"ML-KEM-512": 0.12, "ML-KEM-768": 0.83, "ML-KEM-1024": 0.05}   # declared operating mix
HANDSHAKES_PER_DAY = 100
BATTERY_MJ = 2_000_000.0  # 2.0 kJ declared battery
BATTERY_FLOOR = 0.20
BEACONS_PER_DAY = 48      # T_beacon = 30 min
THRESHOLDS = {"packet_rate_pps": 500, "destination_entropy_bits": 0.85, "payload_anomaly": 0.60}

# --- primitive sizes (FIPS 203 / FIPS 204) -----------------------------------------------------
KEM_SIZES = {"ML-KEM-512": (800, 768), "ML-KEM-768": (1184, 1088), "ML-KEM-1024": (1568, 1568)}  # (ek, ct)
DSA_SIZES = {"ML-DSA-44": (1312, 2420), "ML-DSA-65": (1952, 3309), "ML-DSA-87": (2592, 4627)}     # (pk, sig)
DSA_OID = {"ML-DSA-44": "2.16.840.1.101.3.4.3.17", "ML-DSA-65": "2.16.840.1.101.3.4.3.18",
           "ML-DSA-87": "2.16.840.1.101.3.4.3.19"}
SEED = 20261222
