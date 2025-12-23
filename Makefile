PYTHON ?= python3

.PHONY: help demo clean

help:
	@echo "Available targets:"
	@echo "  make demo  - run a small end-to-end test (requires message.txt)"
	@echo "  make clean - remove __pycache__ folders"

demo:
	@if [ ! -f message.txt ]; then echo "Creating sample message.txt"; echo "Hello from threshold ElGamal!" > message.txt; fi
	$(PYTHON) elgamal.py keygen --out-dir keys --n 5 --t 2
	$(PYTHON) elgamal.py encrypt --public keys/public_params.json --infile message.txt --outfile ciphertext.json
	$(PYTHON) elgamal.py decrypt-phase1 --public keys/public_params.json --ciphertext ciphertext.json --players 1,3,4 --player-index 1 --share keys/player_1_secret.json --outfile share_1.json
	$(PYTHON) elgamal.py decrypt-phase1 --public keys/public_params.json --ciphertext ciphertext.json --players 1,3,4 --player-index 3 --share keys/player_3_secret.json --outfile share_3.json
	$(PYTHON) elgamal.py decrypt-phase1 --public keys/public_params.json --ciphertext ciphertext.json --players 1,3,4 --player-index 4 --share keys/player_4_secret.json --outfile share_4.json
	$(PYTHON) elgamal.py decrypt-phase2 --ciphertext ciphertext.json --shares share_1.json share_3.json share_4.json --outfile decrypted.txt
	@echo "Decrypted message:"
	@cat decrypted.txt

clean:
	find . -name "__pycache__" -type d -exec rm -rf {} +
