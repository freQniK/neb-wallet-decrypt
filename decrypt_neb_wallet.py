#!/usr/bin/env python3
"""Decrypt a NEB (Neural Engine Byte) encrypted wallet file and print the secret key(s).

This reproduces, byte for byte, the scheme of the NEB wallet crate
(``node/crates/neb-wallet/src/encryption.rs`` in github.com/SilasEigen/neb).

An encrypted key file is UTF-8 text::

    # neb wallet, encrypted with a password
    neb-wallet-encrypted 1
    salt <32 hex>
    nonce <48 hex>
    data <hex>

``data`` is the plain key file sealed with XChaCha20-Poly1305.  The 32-byte key
comes from the password with Argon2id (64 MiB, 3 passes, 1 lane) and the 16-byte
salt.  The nonce is 24 random bytes.  The associated data authenticated with the
ciphertext is ``"neb-wallet-encrypted 1" || salt || nonce``.

The plain key file is UTF-8 text with one Ed25519 secret per line, 64 hex
characters (the 32-byte RFC 8032 seed).  That 64-hex value is exactly what
``neb-wallet import SECRET`` expects.

Note: the "secret key" is 64 hexadecimal characters (32 bytes), not 64 bytes.

Requires: argon2-cffi and PyNaCl (``pip install argon2-cffi pynacl``).
Optional: blake3 (``pip install blake3``) to also print the ``neb1...`` address.
"""

from __future__ import annotations

import argparse
import getpass
import os
import sys

MAGIC = b"neb-wallet-encrypted 1"

# Argon2id parameters, from encryption.rs.
KDF_MEMORY_KIB = 64 * 1024  # 64 MiB
KDF_PASSES = 3
KDF_LANES = 1
KDF_OUTPUT = 32
KDF_VERSION = 19  # Argon2 version 0x13

SALT_LEN = 16
NONCE_LEN = 24

PASSWORD_ENV = "NEB_WALLET_PASSWORD"


class WalletFormatError(Exception):
    """The file is not an encrypted key file of this version."""


class WalletPasswordError(Exception):
    """The password is wrong or the file was modified."""


def unhex(text: str, what: str) -> bytes:
    if len(text) % 2 != 0:
        raise WalletFormatError(f"{what} is not hex")
    try:
        return bytes.fromhex(text)
    except ValueError:
        raise WalletFormatError(f"{what} is not hex")


def parse_field(text: str, name: str) -> str | None:
    """First value of a ``<name> <value>`` line, matching the Rust reader."""
    prefix = name + " "
    for line in text.splitlines():
        line = line.strip()
        if line.startswith(prefix):
            return line[len(prefix):]
    return None


def is_encrypted(text: str) -> bool:
    return any(line.strip() == MAGIC.decode() for line in text.splitlines())


def derive_key(password: str, salt: bytes) -> bytes:
    """Argon2id(password, salt) -> 32-byte key, as in encryption.rs."""
    from argon2.low_level import Type, hash_secret_raw

    return hash_secret_raw(
        secret=password.encode("utf-8"),
        salt=salt,
        time_cost=KDF_PASSES,
        memory_cost=KDF_MEMORY_KIB,
        parallelism=KDF_LANES,
        hash_len=KDF_OUTPUT,
        type=Type.ID,
        version=KDF_VERSION,
    )


def decrypt(sealed: str, password: str) -> str:
    """Open an encrypted key file and return the plain key file text."""
    if not is_encrypted(sealed):
        raise WalletFormatError('no "neb-wallet-encrypted 1" line')

    salt_hex = parse_field(sealed, "salt")
    nonce_hex = parse_field(sealed, "nonce")
    data_hex = parse_field(sealed, "data")
    if salt_hex is None:
        raise WalletFormatError("no salt line")
    if nonce_hex is None:
        raise WalletFormatError("no nonce line")
    if data_hex is None:
        raise WalletFormatError("no data line")

    salt = unhex(salt_hex, "salt")
    nonce = unhex(nonce_hex, "nonce")
    data = unhex(data_hex, "data")
    if len(salt) != SALT_LEN or len(nonce) != NONCE_LEN:
        raise WalletFormatError("the salt is 16 bytes and the nonce 24")

    key = derive_key(password, salt)
    aad = MAGIC + salt + nonce

    from nacl.bindings import crypto_aead_xchacha20poly1305_ietf_decrypt

    try:
        plain = crypto_aead_xchacha20poly1305_ietf_decrypt(data, aad, nonce, key)
    except Exception:
        raise WalletPasswordError("wrong password, or the wallet file was modified")
    try:
        return plain.decode("utf-8")
    except UnicodeDecodeError:
        raise WalletPasswordError("wrong password, or the wallet file was modified")


def secrets_from_plain(plain: str) -> list[str]:
    """One 64-hex secret per line; blank lines and ``#`` comments are skipped."""
    secrets = []
    for line in plain.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        secrets.append(line)
    return secrets


# ---------------------------------------------------------------------------
# Optional: derive the neb1... address of a secret, to confirm the decryption.
# Mirrors node/crates/neb-wallet/src/address.rs: lock_data = BLAKE3(public key),
# encoded with bech32m under the "neb" prefix.
# ---------------------------------------------------------------------------

ADDRESS_PREFIX = "neb"
_CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
_BECH32M_CONST = 0x2BC830A3
_GENERATOR = (0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3)


def _polymod(values: list[int]) -> int:
    chk = 1
    for value in values:
        top = chk >> 25
        chk = ((chk & 0x01FFFFFF) << 5) ^ value
        for i, generator in enumerate(_GENERATOR):
            if (top >> i) & 1:
                chk ^= generator
    return chk


def _hrp_expand(hrp: str) -> list[int]:
    return [ord(c) >> 5 for c in hrp] + [0] + [ord(c) & 31 for c in hrp]


def _convert_bits(data: bytes, from_bits: int, to_bits: int, pad: bool) -> list[int]:
    acc = 0
    bits = 0
    out: list[int] = []
    max_out = (1 << to_bits) - 1
    for value in data:
        acc = (acc << from_bits) | value
        bits += from_bits
        while bits >= to_bits:
            bits -= to_bits
            out.append((acc >> bits) & max_out)
    if pad and bits:
        out.append((acc << (to_bits - bits)) & max_out)
    return out


def encode_address(prefix: str, lock_data: bytes) -> str:
    data = _convert_bits(lock_data, 8, 5, True)
    values = _hrp_expand(prefix) + data + [0] * 6
    polymod = _polymod(values) ^ _BECH32M_CONST
    checksum = [(polymod >> (5 * (5 - i))) & 31 for i in range(6)]
    return prefix + "1" + "".join(_CHARSET[v] for v in data + checksum)


def address_for_secret(secret_hex: str) -> str:
    """The neb1... address of a 64-hex Ed25519 secret (needs blake3 + pynacl)."""
    import blake3
    from nacl.signing import SigningKey

    seed = bytes.fromhex(secret_hex)
    public = bytes(SigningKey(seed).verify_key)
    lock_data = blake3.blake3(public).digest()
    return encode_address(ADDRESS_PREFIX, lock_data)


def read_password() -> str:
    password = os.environ.get(PASSWORD_ENV)
    if password is not None:
        return password
    return getpass.getpass("wallet password: ")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Decrypt a NEB encrypted wallet file and print its secret key(s).",
    )
    parser.add_argument(
        "wallet",
        nargs="?",
        default="wallet.txt",
        help="the encrypted wallet file (default: wallet.txt)",
    )
    parser.add_argument(
        "--password",
        help=f"the wallet password (default: ${PASSWORD_ENV}, else prompt)",
    )
    parser.add_argument(
        "--no-address",
        action="store_true",
        help="do not try to print the neb1... address of each secret",
    )
    parser.add_argument(
        "--raw",
        action="store_true",
        help="print only the 64-hex secret(s), one per line, and nothing else",
    )
    args = parser.parse_args(argv)

    try:
        with open(args.wallet, "r", encoding="utf-8") as handle:
            sealed = handle.read()
    except OSError as error:
        print(f"decrypt_neb_wallet: cannot read {args.wallet}: {error}", file=sys.stderr)
        return 1

    if not is_encrypted(sealed):
        # A plain key file already holds the secrets in the clear.
        secrets = secrets_from_plain(sealed)
        if not secrets:
            print(
                f"decrypt_neb_wallet: {args.wallet} is not an encrypted wallet and has no secrets",
                file=sys.stderr,
            )
            return 1
        if not args.raw:
            print(
                f"{args.wallet} is not encrypted; its secrets are already in the clear.",
                file=sys.stderr,
            )
    else:
        password = args.password if args.password is not None else read_password()
        try:
            plain = decrypt(sealed, password)
        except WalletPasswordError as error:
            print(f"decrypt_neb_wallet: {error}", file=sys.stderr)
            return 1
        except WalletFormatError as error:
            print(f"decrypt_neb_wallet: encrypted wallet file: {error}", file=sys.stderr)
            return 1
        secrets = secrets_from_plain(plain)
        if not secrets:
            print("decrypt_neb_wallet: the wallet has no keys", file=sys.stderr)
            return 1

    for secret in secrets:
        if args.raw:
            print(secret)
            continue
        print(f"secret   {secret}")
        if not args.no_address:
            try:
                print(f"address  {address_for_secret(secret)}")
            except ImportError:
                print("address  (install blake3 and pynacl to derive the address)")
            except Exception as error:  # noqa: BLE001 - report and continue
                print(f"address  (could not derive: {error})")
    if not args.raw:
        print()
        print("Import it with:  neb-wallet import <secret>")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
