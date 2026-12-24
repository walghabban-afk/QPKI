"""exp2: execute Algorithm 1 end to end with real ML-KEM and ML-DSA, record the wire bytes of every
message for the three parameter sets, and run negative (tamper / replay / downgrade) tests."""
import csv, hashlib, os, sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import config
from dilithium_py.ml_dsa import ML_DSA_65
from qpki import certs, delta
from qpki.handshake import Device, Gateway, HandshakeError, wire_bytes, THETA_CODE

N_HONEST = 20     # honest runs per parameter set
N_NEG = 20        # runs per negative test


def setup(profile="realistic"):
    ch = certs.issue_chain(profile)
    gpk, gsk = ML_DSA_65.keygen()
    dstream = delta.encode(ch["dev65"], ch["inter"], True)
    return ch, gpk, gsk, dstream


def fresh(ch, gpk, gsk, dstream, floor="ML-KEM-512"):
    return Device(ch["keys"]["dev65"][1], dstream, gpk), Gateway(gsk, gpk, ch["inter"], ch["root"], floor)


def run_honest(ch, gpk, gsk, dstream, battery, threat):
    d, g = fresh(ch, gpk, gsk, dstream)
    m1 = d.client_hello(battery, threat); m2 = g.server_hello(m1); m3 = d.key_exchange(m2); k = g.finish(m3)
    assert k == d.session_key
    return d.theta, len(m1), len(m2), len(m3)


def flip(b, i):
    return b[:i] + bytes([b[i] ^ 0x01]) + b[i + 1:]


def negative_tests(ch, gpk, gsk, dstream):
    tests = {}

    def t_downgrade():      # theta* rewritten in transit 768 -> 512
        d, g = fresh(ch, gpk, gsk, dstream); m1 = d.client_hello(1.0, 1)
        m1x = m1[:1] + bytes([THETA_CODE["ML-KEM-512"]]) + m1[2:]
        m2 = g.server_hello(m1x); d.key_exchange(m2)

    def t_floor():          # gateway policy floor ML-KEM-768, device offers ML-KEM-512
        d, g = fresh(ch, gpk, gsk, dstream, floor="ML-KEM-768"); m1 = d.client_hello(0.1, 0); g.server_hello(m1)

    def t_pk_subst():       # ephemeral key replaced by an adversary key
        from kyber_py.ml_kem import ML_KEM_768
        d, g = fresh(ch, gpk, gsk, dstream); m1 = d.client_hello(1.0, 1); m2 = g.server_hello(m1)
        ek2, _ = ML_KEM_768.keygen(); d.key_exchange(m2[:1] + ek2 + m2[1 + len(ek2):])

    def t_sig_forge():      # gateway signature produced with a non-pinned key
        d, g = fresh(ch, gpk, gsk, dstream); _, sk2 = ML_DSA_65.keygen(); g.sk = sk2
        m1 = d.client_hello(1.0, 1); m2 = g.server_hello(m1); d.key_exchange(m2)

    def t_replay_m2():      # ServerHello recorded in one session replayed into another
        d, g = fresh(ch, gpk, gsk, dstream); m1 = d.client_hello(1.0, 1); m2_old = g.server_hello(m1)
        d2, _ = fresh(ch, gpk, gsk, dstream); d2.client_hello(1.0, 1); d2.key_exchange(m2_old)

    def t_replay_m1():      # identical ClientHello (same nonce) presented twice to one gateway
        d, g = fresh(ch, gpk, gsk, dstream); m1 = d.client_hello(1.0, 1); g.server_hello(m1); g.server_hello(m1)

    def t_replay_m3():      # KeyExchange recorded in one session replayed into another
        d, g = fresh(ch, gpk, gsk, dstream); m1 = d.client_hello(1.0, 1); m2 = g.server_hello(m1); m3_old = d.key_exchange(m2)
        d2, g2 = fresh(ch, gpk, gsk, dstream); m1b = d2.client_hello(1.0, 1); g2.server_hello(m1b); g2.finish(m3_old)

    def t_ct_tamper():      # one ciphertext bit flipped
        d, g = fresh(ch, gpk, gsk, dstream); m1 = d.client_hello(1.0, 1); m2 = g.server_hello(m1); m3 = d.key_exchange(m2)
        g.finish(flip(m3, 10))

    def t_cert_tamper():    # one bit of the delta-encoded certificate flipped (public-key region)
        d, g = fresh(ch, gpk, gsk, dstream); m1 = d.client_hello(1.0, 1); g.server_hello(flip(m1, 600))

    def t_cert_forge():     # certificate signed by a key that is not the intermediate CA
        ch2 = certs.issue_chain("realistic", seed=b"rogue-chain")
        rogue = delta.encode(ch2["dev65"], ch["inter"], True)
        d = Device(ch2["keys"]["dev65"][1], rogue, gpk); g = Gateway(gsk, gpk, ch["inter"], ch["root"])
        g.server_hello(d.client_hello(1.0, 1))

    cases = [("theta* downgrade in transit (768 -> 512)", t_downgrade),
             ("theta* below gateway policy floor", t_floor),
             ("ephemeral ML-KEM key substitution", t_pk_subst),
             ("gateway signature under non-pinned key", t_sig_forge),
             ("replayed ServerHello", t_replay_m2),
             ("replayed ClientHello (nonce reuse)", t_replay_m1),
             ("replayed KeyExchange", t_replay_m3),
             ("ciphertext bit flip", t_ct_tamper),
             ("delta-certificate bit flip", t_cert_tamper),
             ("certificate from rogue issuer", t_cert_forge)]
    for name, fn in cases:
        rejected = 0
        n = N_NEG if fn is not t_cert_forge else 3
        for _ in range(n):
            try:
                fn()
            except HandshakeError:
                rejected += 1
        tests[name] = (n, rejected)
    return tests


def main():
    ch, gpk, gsk, dstream = setup("realistic")
    rows = []
    for battery, threat in ((0.1, 0), (1.0, 1), (1.0, 3)):
        ok = 0
        for _ in range(N_HONEST):
            theta, a, b, c = run_honest(ch, gpk, gsk, dstream, battery, threat); ok += 1
        assert (a, b, c) == wire_bytes(theta, len(dstream))
        rows.append([theta, battery, threat, N_HONEST, ok, a, b, c, a + b + c])
    with open(os.path.join(config.RESULTS, "handshake_wire.csv"), "w", newline="") as f:
        w = csv.writer(f); w.writerow(["theta", "battery_fraction", "threat_level", "runs", "keys_agree",
                                       "m1_ClientHello_B", "m2_ServerHello_B", "m3_KeyExchange_B", "total_B"]); w.writerows(rows)
    neg = negative_tests(ch, gpk, gsk, dstream)
    with open(os.path.join(config.RESULTS, "handshake_negative_tests.csv"), "w", newline="") as f:
        w = csv.writer(f); w.writerow(["manipulation", "runs", "rejected"])
        for k, (n, r) in neg.items():
            w.writerow([k, n, r])
    return rows, neg


if __name__ == "__main__":
    rows, neg = main()
    for r in rows: print(r)
    for k, v in neg.items(): print(k, v)
