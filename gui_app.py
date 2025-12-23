#!/usr/bin/env python3
import tkinter as tk
from tkinter import ttk, filedialog, messagebox
import subprocess
import os
import json

# -----------------------------
# Helper: run python command
# -----------------------------
def run_command(cmd_list):
    try:
        result = subprocess.run(
            cmd_list,
            capture_output=True,
            text=True
        )
        if result.returncode != 0:
            raise Exception(result.stderr)
        return result.stdout
    except Exception as e:
        messagebox.showerror("Error", str(e))
        return None

# -----------------------------
# GUI App
# -----------------------------
class ElGamalGUI:
    def __init__(self, root):
        self.root = root
        self.root.title("Threshold ElGamal GUI")
        self.root.geometry("650x500")

        notebook = ttk.Notebook(root)
        notebook.pack(fill="both", expand=True)

        # Create tabs
        self.tab_keygen = ttk.Frame(notebook)
        self.tab_encrypt = ttk.Frame(notebook)
        self.tab_phase1 = ttk.Frame(notebook)
        self.tab_phase2 = ttk.Frame(notebook)

        notebook.add(self.tab_keygen, text="Key Generation")
        notebook.add(self.tab_encrypt, text="Encrypt")
        notebook.add(self.tab_phase1, text="Decrypt Phase 1")
        notebook.add(self.tab_phase2, text="Decrypt Phase 2")

        self.build_keygen_tab()
        self.build_encrypt_tab()
        self.build_phase1_tab()
        self.build_phase2_tab()

    # -----------------------------
    # TAB 1 - KEY GENERATION
    # -----------------------------
    def build_keygen_tab(self):
        frame = self.tab_keygen

        ttk.Label(frame, text="Number of players (n):").pack(pady=5)
        self.n_var = tk.StringVar(value="5")
        ttk.Entry(frame, textvariable=self.n_var).pack()

        ttk.Label(frame, text="Threshold (t):").pack(pady=5)
        self.t_var = tk.StringVar(value="2")
        ttk.Entry(frame, textvariable=self.t_var).pack()

        ttk.Label(frame, text="Output directory:").pack(pady=5)
        self.keygen_outdir_var = tk.StringVar()
        ttk.Entry(frame, textvariable=self.keygen_outdir_var, width=40).pack(side="left", padx=10)
        ttk.Button(frame, text="Browse", command=self.browse_keygen_outdir).pack(side="left")

        ttk.Button(frame, text="Generate Keys", command=self.run_keygen).pack(pady=20)

    def browse_keygen_outdir(self):
        directory = filedialog.askdirectory()
        if directory:
            self.keygen_outdir_var.set(directory)

    def run_keygen(self):
        outdir = self.keygen_outdir_var.get().strip()
        if not outdir:
            messagebox.showerror("Error", "Please choose an output directory.")
            return

        cmd = [
            "python", "elgamal.py", "keygen",
            "--out-dir", outdir,
            "--n", self.n_var.get(),
            "--t", self.t_var.get(),
        ]

        output = run_command(cmd)
        if output:
            messagebox.showinfo("Success", "Key generation completed successfully.")

    # -----------------------------
    # TAB 2 - ENCRYPTION
    # -----------------------------
    def build_encrypt_tab(self):
        frame = self.tab_encrypt

        ttk.Label(frame, text="Public params file:").pack(pady=5)
        self.enc_public_var = tk.StringVar()
        ttk.Entry(frame, textvariable=self.enc_public_var, width=50).pack()
        ttk.Button(frame, text="Browse", command=self.browse_enc_public).pack()

        ttk.Label(frame, text="Input plaintext file:").pack(pady=5)
        self.enc_infile_var = tk.StringVar()
        ttk.Entry(frame, textvariable=self.enc_infile_var, width=50).pack()
        ttk.Button(frame, text="Browse", command=self.browse_enc_infile).pack()

        ttk.Label(frame, text="Output ciphertext JSON:").pack(pady=5)
        self.enc_outfile_var = tk.StringVar()
        ttk.Entry(frame, textvariable=self.enc_outfile_var, width=50).pack()
        ttk.Button(frame, text="Save As", command=self.browse_enc_outfile).pack()

        ttk.Button(frame, text="Encrypt", command=self.run_encrypt).pack(pady=20)

    def browse_enc_public(self):
        f = filedialog.askopenfilename()
        if f:
            self.enc_public_var.set(f)

    def browse_enc_infile(self):
        f = filedialog.askopenfilename()
        if f:
            self.enc_infile_var.set(f)

    def browse_enc_outfile(self):
        f = filedialog.asksaveasfilename(defaultextension=".json")
        if f:
            self.enc_outfile_var.set(f)

    def run_encrypt(self):
        cmd = [
            "python", "elgamal.py", "encrypt",
            "--public", self.enc_public_var.get(),
            "--infile", self.enc_infile_var.get(),
            "--outfile", self.enc_outfile_var.get(),
        ]
        output = run_command(cmd)
        if output:
            messagebox.showinfo("Success", "Encryption completed successfully.")

    # -----------------------------
    # TAB 3 - DECRYPT PHASE 1
    # -----------------------------
    def build_phase1_tab(self):
        frame = self.tab_phase1

        ttk.Label(frame, text="Public params file:").pack(pady=5)
        self.p1_public_var = tk.StringVar()
        ttk.Entry(frame, textvariable=self.p1_public_var, width=50).pack()
        ttk.Button(frame, text="Browse", command=self.browse_p1_public).pack()

        ttk.Label(frame, text="Ciphertext JSON:").pack(pady=5)
        self.p1_cipher_var = tk.StringVar()
        ttk.Entry(frame, textvariable=self.p1_cipher_var, width=50).pack()
        ttk.Button(frame, text="Browse", command=self.browse_p1_cipher).pack()

        ttk.Label(frame, text="Players involved (comma separated):").pack(pady=5)
        self.p1_players_var = tk.StringVar()
        ttk.Entry(frame, textvariable=self.p1_players_var).pack()

        ttk.Label(frame, text="This player's index:").pack(pady=5)
        self.p1_index_var = tk.StringVar()
        ttk.Entry(frame, textvariable=self.p1_index_var).pack()

        ttk.Label(frame, text="Player secret share file:").pack(pady=5)
        self.p1_share_var = tk.StringVar()
        ttk.Entry(frame, textvariable=self.p1_share_var, width=50).pack()
        ttk.Button(frame, text="Browse", command=self.browse_p1_share).pack()

        ttk.Label(frame, text="Output share JSON:").pack(pady=5)
        self.p1_outfile_var = tk.StringVar()
        ttk.Entry(frame, textvariable=self.p1_outfile_var, width=50).pack()
        ttk.Button(frame, text="Save As", command=self.browse_p1_outfile).pack()

        ttk.Button(frame, text="Generate Player Share", command=self.run_phase1).pack(pady=20)

    def browse_p1_public(self):
        f = filedialog.askopenfilename()
        if f:
            self.p1_public_var.set(f)

    def browse_p1_cipher(self):
        f = filedialog.askopenfilename()
        if f:
            self.p1_cipher_var.set(f)

    def browse_p1_share(self):
        f = filedialog.askopenfilename()
        if f:
            self.p1_share_var.set(f)

    def browse_p1_outfile(self):
        f = filedialog.asksaveasfilename(defaultextension=".json")
        if f:
            self.p1_outfile_var.set(f)

    def run_phase1(self):
        cmd = [
            "python", "elgamal.py", "decrypt-phase1",
            "--public", self.p1_public_var.get(),
            "--ciphertext", self.p1_cipher_var.get(),
            "--players", self.p1_players_var.get(),
            "--player-index", self.p1_index_var.get(),
            "--share", self.p1_share_var.get(),
            "--outfile", self.p1_outfile_var.get(),
        ]
        output = run_command(cmd)
        if output:
            messagebox.showinfo("Success", "Phase 1 share generated.")

    # -----------------------------
    # TAB 4 - DECRYPT PHASE 2
    # -----------------------------
    def build_phase2_tab(self):
        frame = self.tab_phase2

        ttk.Label(frame, text="Ciphertext JSON:").pack(pady=5)
        self.p2_cipher_var = tk.StringVar()
        ttk.Entry(frame, textvariable=self.p2_cipher_var, width=50).pack()
        ttk.Button(frame, text="Browse", command=self.browse_p2_cipher).pack()

        ttk.Label(frame, text="Decryption share files:").pack(pady=5)
        self.p2_shares = []

        self.share_listbox = tk.Listbox(frame, height=5)
        self.share_listbox.pack()
        ttk.Button(frame, text="Add Share", command=self.add_p2_share).pack()

        ttk.Label(frame, text="Output plaintext file:").pack(pady=10)
        self.p2_outfile_var = tk.StringVar()
        ttk.Entry(frame, textvariable=self.p2_outfile_var, width=50).pack()
        ttk.Button(frame, text="Save As", command=self.browse_p2_outfile).pack()

        ttk.Button(frame, text="Decrypt", command=self.run_phase2).pack(pady=20)

    def browse_p2_cipher(self):
        f = filedialog.askopenfilename()
        if f:
            self.p2_cipher_var.set(f)

    def add_p2_share(self):
        f = filedialog.askopenfilename()
        if f:
            self.share_listbox.insert(tk.END, f)

    def browse_p2_outfile(self):
        f = filedialog.asksaveasfilename()
        if f:
            self.p2_outfile_var.set(f)

    def run_phase2(self):
        shares = list(self.share_listbox.get(0, tk.END))
        if not shares:
            messagebox.showerror("Error", "No share files selected.")
            return

        cmd = [
            "python", "elgamal.py", "decrypt-phase2",
            "--ciphertext", self.p2_cipher_var.get(),
            "--shares", *shares,
            "--outfile", self.p2_outfile_var.get(),
        ]
        output = run_command(cmd)
        if output:
            messagebox.showinfo("Success", "Decryption completed successfully.")


# -----------------------------
# MAIN
# -----------------------------
if __name__ == "__main__":
    root = tk.Tk()
    app = ElGamalGUI(root)
    root.mainloop()
