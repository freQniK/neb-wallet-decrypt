# NebKey

Recover the secret key from an encrypted **NEB (Neural Engine Byte)** wallet file.

`neb-wallet new` prints only the wallet address, not the key. This script opens the
encrypted `wallet.txt` and prints the **64-hex Ed25519 secret** (the 32-byte RFC 8032
seed) that `neb-wallet import SECRET` expects, plus the derived `neb1...` address so you
can confirm it matches the address you were shown.

## NEB

- Website: <https://neuralenginebyte.org>
- Source: <https://github.com/SilasEigen/neb>

## Usage

```bash
python3 -m venv .venv
.venv/bin/pip install argon2-cffi pynacl blake3

# prompts for the password
.venv/bin/python decrypt_neb_wallet.py /path/to/wallet.txt

# only the secret, ready to paste into `neb-wallet import`
.venv/bin/python decrypt_neb_wallet.py --raw /path/to/wallet.txt
```

The password is read from the prompt, or from the `NEB_WALLET_PASSWORD` environment
variable (the same variable `neb-wallet` uses). Then import the key:

```bash
neb-wallet import <secret>
```

## How it works

The encrypted key file is UTF-8 text:

```
# neb wallet, encrypted with a password
neb-wallet-encrypted 1
salt <32 hex>
nonce <48 hex>
data <hex>
```

`data` is the plain key file sealed with **XChaCha20-Poly1305**. The 32-byte key comes
from the password with **Argon2id** (64 MiB, 3 passes, 1 lane) and the 16-byte salt; the
nonce is 24 bytes; the associated data is `"neb-wallet-encrypted 1" || salt || nonce`.

This reproduces `node/crates/neb-wallet/src/encryption.rs` byte for byte, and was
cross-checked against the same Rust crates (`argon2 0.6`, `chacha20poly1305 0.11`).

## Requirements

- Python 3.10+
- `argon2-cffi` and `pynacl` (required), `blake3` (optional, for the address)

## Warning

`wallet.txt` is your private key material. Never commit it or share it. Run this offline.
