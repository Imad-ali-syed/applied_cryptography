#!/usr/bin/env python3
"""Threshold ElGamal implementation (Python version).

Single entry-point with subcommands:

  - keygen          : trusted setup, generate global key + Shamir shares
  - encrypt         : hybrid ElGamal + AES encryption
  - decrypt-phase1  : compute one player's decryption share
  - decrypt-phase2  : combine shares and decrypt

This follows the project description:
  * Single ElGamal key A = g^a mod p
  * Secret key a is Shamir-shared among n players over Z_q
  * Any t+1 players can decrypt without reconstructing a
  * Ciphertext is (B, AES_k(m)) with k = H(A^b), B = g^b

Dependencies: Python 3.10+ and pycryptodome (for AES).
"""

import argparse
import base64
import hashlib
import json
import os
import secrets
import sys
from typing import List, Tuple

# ---------------------------------------------------------------------------
# Group parameters (from project description)
# ---------------------------------------------------------------------------

q = int("""11026408880183190330188901509983220738328453648785081128608908791016992770025343004946435721328990049034859294406235463311123387077285804111223160435036209""")
p = int("""67818253423406412716727605841141882914104578079408263352522635197764705370494037421370325722057593523417470533225054620199602484030233255350464212593071758312765951252080377221185351425049071348784044682935208393078539513650225382504876608060390540599874720581774531328678562808814977849599187475133130526464468217099974979828020098687302762863833206674556772307378279311901627327112972576072957666916643211521809379373755630003926216387932404380048401486873330470033207307493317393899551414606898780388332594870478382734461907393189235424371416887598239117191130024481871451232722582448614236888015658215653518386797411227987502156756823245900712170735838090620557349199656421492311388793867396406211359512578481593733861605557055289859999665320416700267970435740781732660528435317488200675606345405144299412712119056625731529558649542899711557659540651537673854600376783743100851162915398090089376157962331591920522902165093519209705003815414794646334554867596713334482951204089676974058537712010140294211627050013111643246264497164065710245935509883468375075631394859545602468441195078480905725442936600799691857813726493959249891472097939579022684416061300474261451229829939687719849073962403662785234025769704199316102158201949""")
g = int("""55874704823829347571185573672001737258130226431480899730770662325413821383890774976747140253167894448129220701438807211315041821949497663742785080368144389382952912880838539562289979100604490041423800100888731785769547263853463319028217894380917016456426960872421812549116516329227012304099534847047695981676092736300333742465593250886266225994012184763656989548481740367048849259361425465907625873751698682845118761565016283221021915305416180060288245286303957585626093812970876876458668216660367600853532848509350989047209454342233953923163186865900437233946070804597715435251268323100840699982575017543946096074306376128298037377579602329770226154398992990711703551015066980311422053816734228523450644861430713185281460792976234213688697178673510896532951310865753392653497263200911851928545960148693083024464430343936438669561871480349671296952690840010941292013563249901311064897924994599284250951484570854806694683014299622179805475803959381888654169448943260943208747935683891947889887735104918154903836497012151285371270345927376613823486414144501772246055236394620106990037316417933755412446361170248546129984924910937273755804314247964003839626798140193513018940352509168195779054821098802776178407839805980795252756532925""")

# ---------------------------------------------------------------------------
# Utility functions
# ---------------------------------------------------------------------------

def modinv(a: int, m: int) -> int:
    """Modular inverse using extended Euclidean algorithm.

    Returns x such that a*x ≡ 1 (mod m), assuming gcd(a, m) == 1.
    """
    a = a % m
    if a == 0:
        raise ValueError("No inverse for 0 mod m")
    # Extended Euclid
    t, new_t = 0, 1
    r, new_r = m, a
    while new_r != 0:
        q = r // new_r
        t, new_t = new_t, t - q * new_t
        r, new_r = new_r, r - q * new_r
    if r > 1:
        raise ValueError("a and m are not coprime")
    if t < 0:
        t += m
    return t

def int_to_bytes(x: int) -> bytes:
    if x == 0:
        return b"\x00"
    length = (x.bit_length() + 7) // 8
    return x.to_bytes(length, byteorder="big")

def b64e(b: bytes) -> str:
    return base64.b64encode(b).decode("ascii")

def b64d(s: str) -> bytes:
    return base64.b64decode(s.encode("ascii"))

# ---------------------------------------------------------------------------
# Shamir secret sharing over Z_q
# ---------------------------------------------------------------------------

def shamir_generate_shares(n: int, t: int, secret: int) -> Tuple[list, list]:
    """Generate Shamir shares for secret over Z_q.

    f(X) = secret + r1*X + r2*X^2 + ... + rt*X^t mod q

    Returns:
        shares: list of (i, a_i)
        coeffs: list of [secret, r1, ..., rt] for debug (not stored to disk)
    """
    if not (1 <= secret < q):
        raise ValueError("Secret must be in [1, q-1]")
    # random coefficients r1..rt
    coeffs = [secret]
    for _ in range(t):
        coeffs.append(secrets.randbelow(q))
    shares = []
    for i in range(1, n + 1):
        x = i
        fx = 0
        power = 1
        for c in coeffs:
            fx = (fx + c * power) % q
            power = (power * x) % q
        shares.append((i, fx))
    return shares, coeffs

def lagrange_coefficients_at_zero(indices: List[int]) -> List[int]:
    """Compute Lagrange interpolation coefficients at x=0.

    Given distinct indices p_0, ..., p_t in Z_q, returns w_k such that
    for any polynomial f of degree <= t,

        f(0) ≡ Σ_k w_k * f(p_k)   (mod q)

    This is equal to the first row of the inverse Vandermonde matrix.
    """
    ws = []
    for k, pk in enumerate(indices):
        num = 1
        den = 1
        for j, pj in enumerate(indices):
            if j == k:
                continue
            # (0 - pj)
            num = (num * (-pj % q)) % q
            den = (den * (pk - pj)) % q
        w_k = (num * modinv(den, q)) % q
        ws.append(w_k)
    return ws

# ---------------------------------------------------------------------------
# AES-256-GCM helpers (hybrid encryption part)
# ---------------------------------------------------------------------------

def derive_aes_key(shared_value: int) -> bytes:
    """Derive a 256-bit AES key from shared group element using SHA-256."""
    sv_bytes = int_to_bytes(shared_value)
    return hashlib.sha256(sv_bytes).digest()  # 32 bytes -> AES-256

def aes_gcm_encrypt(plaintext: bytes, key: bytes) -> dict:
    """Encrypt with AES-256-GCM using pycryptodome."""
    try:
        from Crypto.Cipher import AES
    except ImportError as e:
        print("[!] pycryptodome is required. Install with 'pip install pycryptodome'", file=sys.stderr)
        raise e
    nonce = secrets.token_bytes(12)  # recommended size for GCM
    cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
    ciphertext, tag = cipher.encrypt_and_digest(plaintext)
    return {
        "mode": "AES-256-GCM",
        "nonce": b64e(nonce),
        "ciphertext": b64e(ciphertext),
        "tag": b64e(tag),
    }

def aes_gcm_decrypt(enc: dict, key: bytes) -> bytes:
    try:
        from Crypto.Cipher import AES
    except ImportError as e:
        print("[!] pycryptodome is required. Install with 'pip install pycryptodome'", file=sys.stderr)
        raise e
    if enc.get("mode") != "AES-256-GCM":
        raise ValueError("Unsupported AES mode or missing 'mode' field")
    nonce = b64d(enc["nonce"])
    ciphertext = b64d(enc["ciphertext"])
    tag = b64d(enc["tag"])
    cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
    plaintext = cipher.decrypt_and_verify(ciphertext, tag)
    return plaintext

# ---------------------------------------------------------------------------
# File helpers
# ---------------------------------------------------------------------------

def load_json(path: str):
    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)

def save_json(path: str, obj) -> None:
    with open(path, "w", encoding="utf-8") as f:
        json.dump(obj, f, indent=2)

# ---------------------------------------------------------------------------
# Subcommand implementations
# ---------------------------------------------------------------------------

def cmd_keygen(args: argparse.Namespace) -> None:
    """Trusted setup: generate global key and Shamir shares."""
    out_dir = args.out_dir
    n = args.n
    t = args.t
    os.makedirs(out_dir, exist_ok=True)

    # Secret key a in Z_q
    a = secrets.randbelow(q)
    while a == 0:
        a = secrets.randbelow(q)

    print(f"[*] Generating secret key a in Z_q with n={n}, t={t}")
    shares, coeffs = shamir_generate_shares(n, t, a)

    # Global public key A = g^a mod p
    A = pow(g, a, p)

    # Per-player public keys A_i = g^{a_i}
    player_public = []
    for i, a_i in shares:
        A_i = pow(g, a_i, p)
        player_public.append({"player": i, "A_i": str(A_i)})

    # Save global public parameters
    public_params = {
        "p": str(p),
        "q": str(q),
        "g": str(g),
        "A": str(A),
        "n": n,
        "t": t,
    }
    save_json(os.path.join(out_dir, "public_params.json"), public_params)

    # Save per-player secrets
    for i, a_i in shares:
        secret_obj = {
            "player": i,
            "a_i": str(a_i),
        }
        save_json(os.path.join(out_dir, f"player_{i}_secret.json"), secret_obj)

    # Save per-player public keys (for verification / future ZKP)
    save_json(os.path.join(out_dir, "player_public.json"), player_public)

    # Optionally write debug coefficients (NOT required to submit, can delete)
    coeffs_obj = {"coeffs": [str(c) for c in coeffs]}
    save_json(os.path.join(out_dir, "_debug_poly_coeffs.json"), coeffs_obj)

    # Immediately "wipe" secret a from memory (best-effort)
    del a

    print(f"[+] Key generation complete. Files written to: {out_dir}")
    print("    - public_params.json (global public key)")
    print("    - player_i_secret.json (one per player)")
    print("    - player_public.json (public keys for each share)")
    print("    - _debug_poly_coeffs.json (optional; safe to delete)")

def cmd_encrypt(args: argparse.Namespace) -> None:
    """Hybrid ElGamal + AES encryption.

    Uses global public key A. Ciphertext file contains B and AES fields.
    """
    pub = load_json(args.public)
    A = int(pub["A"])

    # Load plaintext
    with open(args.infile, "rb") as f:
        plaintext = f.read()

    # Choose random b in Z_q
    b = secrets.randbelow(q)
    while b == 0:
        b = secrets.randbelow(q)

    B = pow(g, b, p)
    shared = pow(A, b, p)  # g^{ab}
    key = derive_aes_key(shared)

    aes_ct = aes_gcm_encrypt(plaintext, key)

    ciphertext_obj = {
        "B": str(B),
        "aes": aes_ct,
        "encoding": "binary",  # plaintext is treated as raw bytes
    }

    save_json(args.outfile, ciphertext_obj)
    print(f"[+] Ciphertext written to {args.outfile}")

def cmd_decrypt_phase1(args: argparse.Namespace) -> None:
    """Compute one player's decryption share S_k = B^{w_k * a_{p_k}} mod p.

    Inputs:
      - ciphertext (contains B)
      - public params (to get q, etc.)
      - list of participating players indices
      - this player's secret share file

    Output:
      JSON file with S_k and metadata.
    """
    pub = load_json(args.public)
    t = pub["t"]

    cipher = load_json(args.ciphertext)
    B = int(cipher["B"])

    # Players participating in THIS decryption
    indices = [int(x) for x in args.players.split(",") if x.strip()]
    if len(indices) < t + 1:
        raise SystemExit(f"Need at least t+1={t+1} players; got {len(indices)}")

    if args.player_index not in indices:
        raise SystemExit("This player's index is not in the --players list.")

    # Compute w_k coefficients for these indices
    ws = lagrange_coefficients_at_zero(indices)
    # Map index -> w_k
    index_to_w = {idx: w for idx, w in zip(indices, ws)}
    w_k = index_to_w[args.player_index]

    # Load this player's secret share a_{p_k}
    secret = load_json(args.share)
    if secret["player"] != args.player_index:
        raise SystemExit("Player index mismatch between --player-index and share file")
    a_pk = int(secret["a_i"])

    exponent = (w_k * a_pk) % q
    S_k = pow(B, exponent, p)

    out_obj = {
        "player": args.player_index,
        "B": str(B),
        "w_k": str(w_k),
        "S_k": str(S_k),
        "players_set": indices,
    }
    save_json(args.outfile, out_obj)
    print(f"[+] Decryption share for player {args.player_index} written to {args.outfile}")

def cmd_decrypt_phase2(args: argparse.Namespace) -> None:
    """Combine decryption shares to recover the plaintext.

    Inputs:
      - ciphertext (B, AES fields)
      - multiple share JSON files (each with S_k)

    Output:
      - plaintext written to args.outfile
    """
    cipher = load_json(args.ciphertext)
    B = int(cipher["B"])

    # Load shares
    share_files = args.shares
    if len(share_files) == 0:
        raise SystemExit("No share files provided")

    share_objs = [load_json(path) for path in share_files]

    # Multiply S_k = B^{w_k * a_{p_k}} to get B^a
    B_to_a = 1
    for sh in share_objs:
        S_k = int(sh["S_k"])
        B_to_a = (B_to_a * S_k) % p

    # Derive AES key and decrypt
    shared = B_to_a  # should be g^{ab}
    key = derive_aes_key(shared)
    plaintext = aes_gcm_decrypt(cipher["aes"], key)

    with open(args.outfile, "wb") as f:
        f.write(plaintext)

    print(f"[+] Plaintext written to {args.outfile}")

# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Threshold ElGamal (Python implementation)",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    # keygen
    p_keygen = sub.add_parser("keygen", help="trusted setup: generate keys and shares")
    p_keygen.add_argument("--out-dir", default="keys", help="output directory for keys (default: keys)")
    p_keygen.add_argument("--n", type=int, default=5, help="total number of players (default: 5)")
    p_keygen.add_argument("--t", type=int, default=2, help="threshold t (any t+1 players can decrypt; default: 2)")
    p_keygen.set_defaults(func=cmd_keygen)

    # encrypt
    p_enc = sub.add_parser("encrypt", help="encrypt a file with global public key")
    p_enc.add_argument("--public", default="keys/public_params.json", help="path to public_params.json")
    p_enc.add_argument("--infile", required=True, help="plaintext input file")
    p_enc.add_argument("--outfile", required=True, help="ciphertext output JSON file")
    p_enc.set_defaults(func=cmd_encrypt)

    # decrypt-phase1
    p_dec1 = sub.add_parser("decrypt-phase1", help="compute one player's decryption share")
    p_dec1.add_argument("--public", default="keys/public_params.json", help="path to public_params.json")
    p_dec1.add_argument("--ciphertext", required=True, help="ciphertext JSON file produced by encrypt")
    p_dec1.add_argument("--players", required=True, help="comma-separated list of participating player indices, e.g. '1,3,4'")
    p_dec1.add_argument("--player-index", type=int, required=True, help="index of THIS player among 1..n")
    p_dec1.add_argument("--share", required=True, help="this player's secret share JSON file (player_i_secret.json)")
    p_dec1.add_argument("--outfile", required=True, help="output JSON file for this player's decryption share")
    p_dec1.set_defaults(func=cmd_decrypt_phase1)

    # decrypt-phase2
    p_dec2 = sub.add_parser("decrypt-phase2", help="combine shares and decrypt")
    p_dec2.add_argument("--ciphertext", required=True, help="ciphertext JSON file")
    p_dec2.add_argument("--shares", nargs="+", required=True, help="list of share JSON files from phase1")
    p_dec2.add_argument("--outfile", required=True, help="output plaintext file")
    p_dec2.set_defaults(func=cmd_decrypt_phase2)

    return parser

def main(argv=None):
    parser = build_arg_parser()
    args = parser.parse_args(argv)
    args.func(args)

if __name__ == "__main__":
    main()
