# Threshold ElGamal Encryption

This project implements a **(t+1)-out-of-n Threshold ElGamal encryption scheme**.

The goal is to allow **distributed decryption**: a message can only be decrypted when enough participants cooperate, **without ever reconstructing the secret key** in memory.

---

## Objective

- Implement ElGamal public-key encryption
- Split the private key using **Shamir Secret Sharing**
- Allow decryption by **any t+1 out of n players**
- Ensure the secret key is **never reconstructed**
- Use **hybrid encryption** (ElGamal + AES)
- Demonstrate threshold decryption in two phases

---

## Cryptographic Design (Brief)

- Public key:  
  A = g^a mod p

- The secret key `a` is split using a degree-`t` polynomial  
  (Shamir Secret Sharing).

- Encryption:
  - Choose random `b`
  - Compute `B = g^b`
  - Derive AES key `k = SHA256(A^b)`
  - Ciphertext = `(B, AES_k(message))`

- Threshold Decryption:
  - Each player computes  
    `S_k = B^(w_k * a_k)`
  - Shares are multiplied to obtain `B^a`
  - AES key is derived from `B^a`
  - Message is decrypted

At no point is the full secret key `a` reconstructed.

---

## Requirements

- Python 3.10+
- Virtual environment recommended
- Dependency:
  pip install -r requirements.txt

---

## How to Run (Terminal)

### 0. Activate environment

cd elgamal_project
source venv/bin/activate

---

### 1. Key Generation (Trusted Setup)

python elgamal.py keygen --out-dir keys --n 5 --t 2

- 5 total players
- Any 3 players can decrypt

---

### 2. Create a message

echo Hello threshold ElGamal! > message.txt

---

### 3. Encrypt

python elgamal.py encrypt --public keys/public_params.json --infile message.txt --outfile ciphertext.json

---

### 4. Decryption Phase 1 (run by each player)

Example: players 1, 3, and 4 participate.

python elgamal.py decrypt-phase1 --public keys/public_params.json --ciphertext ciphertext.json --players 1,3,4 --player-index 1 --share keys/player_1_secret.json --outfile share_1.json

Repeat for players 3 and 4:

python elgamal.py decrypt-phase1 --public keys/public_params.json --ciphertext ciphertext.json --players 1,3,4 --player-index 3 --share keys/player_3_secret.json --outfile share_3.json
python elgamal.py decrypt-phase1 --public keys/public_params.json --ciphertext ciphertext.json --players 1,3,4 --player-index 4 --share keys/player_4_secret.json --outfile share_4.json

---

### 5. Decryption Phase 2 (combine shares)

python elgamal.py decrypt-phase2 --ciphertext ciphertext.json --shares share_1.json share_3.json share_4.json --outfile decrypted.txt

---

### 6. View decrypted message

cat decrypted.txt

Expected output:
Hello threshold ElGamal!

---

## GUI (Optional)

A simple desktop GUI is included:

python gui_app.py

The GUI supports:
- Key generation
- Encryption
- Decryption Phase 1
- Decryption Phase 2

---

## Notes

- AES-256-GCM is used for symmetric encryption
- SHA-256 is used for key derivation
- Zero-knowledge proofs are not implemented
- This implementation is for educational use

---

## Submission

tar -czf elgamal.tgz elgamal_project/

Submit `elgamal.tgz` as instructed.
