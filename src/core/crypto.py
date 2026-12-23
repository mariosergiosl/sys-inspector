# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: src/core/crypto.py
# DESCRIPTION: Core Cryptography Module for Sys-Inspector v0.70
#              Implements Hybrid Encryption (RSA + AES-GCM).
#
# CONCEPTS:
#   1. Session Key: Random AES-256 key generated per snapshot.
#   2. Data Encryption: Data is encrypted with Session Key (AES-GCM).
#   3. Key Envelope: Session Key is encrypted with Analyst's Public Key (RSA).
#   4. Storage: DB stores [Encrypted Session Key] + [Encrypted Data] + [IV/Tag].
#
# DEPENDENCIES: pip install cryptography
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import os
import json
import zlib
import base64
import hashlib
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.backends import default_backend


# ------------------------------------------------------------------------------
# AGENT IDENTITY AND SIGNING
# ------------------------------------------------------------------------------
# Encryption uses the analyst PUBLIC key: the agent can protect the data,
# but cannot sign with a key it does not have. To attest the origin
# of the capture the agent needs an identity of its own, which is this key pair,
# separate from the pair used for confidentiality.

# Possible results of ensure_agent_identity. They are custody data, not
# log messages: each one answers WHY the key that signed this capture is
# the one it is.
IDENTITY_EXISTING = "existing"    # the pair was already in place
IDENTITY_MIGRATED = "migrated"    # came from an old path, same key
IDENTITY_CREATED = "created"      # NEW pair, and the chain changes key here


# Signature algorithms of the custody record. The record says which one was
# used, and the check requires it to be the one of the enrolled key.
ALG_RSA = "rsa-pss-sha256"
ALG_ECDSA = "ecdsa-p256-sha256"


def carregar_publica(pem):
    """Public key object of a PEM (text or bytes)."""
    return serialization.load_pem_public_key(
        pem.encode("ascii") if isinstance(pem, str) else pem, backend=default_backend())


def impressao_da_publica(publica):
    """'sha256:<hex>' of the SubjectPublicKeyInfo of a public key object."""
    der = publica.public_bytes(encoding=serialization.Encoding.DER,
                               format=serialization.PublicFormat.SubjectPublicKeyInfo)
    return "sha256:" + hashlib.sha256(der).hexdigest()


def algoritmo_da_chave(publica):
    """Signature algorithm of a public key object, or None when it is not accepted."""
    if isinstance(publica, rsa.RSAPublicKey):
        return ALG_RSA
    if isinstance(publica, ec.EllipticCurvePublicKey) and publica.curve.name == "secp256r1":
        return ALG_ECDSA
    return None


def agent_key_fingerprint(public_path):
    """
    Fingerprint of the agent public key: sha256 of the SubjectPublicKeyInfo.

    It goes in the custody record of EVERY capture. Without it, a key change only
    shows to whoever compares signatures of different captures, which is
    exactly the work the opposing party does and we do not. With it, the change
    is visible in the piece itself.

    PARAMETER public_path: path of the PEM of the agent public key.
    Returns None when the key cannot be read: it is a missing field, not an error.
    """
    try:
        with open(public_path, "rb") as handle:
            return impressao_da_publica(carregar_publica(handle.read()))
    except Exception:
        return None


def ensure_agent_identity(private_path, public_path, legacy_paths=None):
    """
    Ensures the agent identity key pair, creating it on the first
    run. The private key is readable only by the owner (0600).

    [C-158] Returns WHICH of the three cases happened, and accepts an old path
    from which to inherit the pair. Both things exist for the same reason.

    The defect observed on 2026-08-20: the key lived inside the deployment
    folder and vanished with it. On a simple folder change the agent of
    161 started signing with another key, from `13e2eb55...` to `dcab6e89...`,
    silently. The UUID survives, because it sits next to the database; the key did not
    survive. Whoever checked the chain would see the SAME agent signing with
    TWO different keys, with nothing explaining it, which is precisely the signal
    the opposing party looks for, and produced by us.

    The asymmetry was the defect: the identity number lasted longer than the
    identity. Inheriting from the old path fixes that without demanding anything from the
    operator, and when a new key is born anyway, the caller RECORDS the event
    in the chain instead of changing silently.

    PARAMETER private_path: destination of the private key.
    PARAMETER public_path: destination of the public key.
    PARAMETER legacy_paths: (private, public) pair of an earlier location, from which
              to inherit the pair when the destination does not exist yet.
    """
    if os.path.exists(private_path) and os.path.exists(public_path):
        return IDENTITY_EXISTING

    for path in (private_path, public_path):
        directory = os.path.dirname(path)
        if directory and not os.path.exists(directory):
            os.makedirs(directory, exist_ok=True)

    # Inheritance before generation: generating when there was something to inherit would create the
    # discontinuity this item exists to avoid.
    if legacy_paths:
        velha_priv, velha_pub = legacy_paths
        if (velha_priv and velha_pub
                and os.path.abspath(velha_priv) != os.path.abspath(private_path)
                and os.path.exists(velha_priv) and os.path.exists(velha_pub)):
            try:
                with open(velha_priv, "rb") as origem:
                    conteudo = origem.read()
                grava_privado(private_path, conteudo)
                with open(velha_pub, "rb") as origem:
                    conteudo = origem.read()
                with open(public_path, "wb") as destino:
                    destino.write(conteudo)
                # A COPY, not a move: an old process still
                # pointed at the old path keeps signing with the SAME
                # key, instead of generating another for finding nothing.
                return IDENTITY_MIGRATED
            except Exception:
                # Inheritance failed: go on to generation, and the caller records
                # that a new key was born. Failing silently here would repeat the
                # defect.
                pass

    key = rsa.generate_private_key(public_exponent=65537, key_size=3072,
                                   backend=default_backend())

    grava_privado(private_path, key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption()))

    with open(public_path, "wb") as handle:
        handle.write(key.public_key().public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo))

    return IDENTITY_CREATED


def grava_privado(caminho, dados):
    """
    Writes secret material already with mode 0600.

    open() followed by chmod left the key readable per the umask (0644 in general)
    between creation and chmod; os.open with the mode creates the file restricted from
    the first byte, and fchmod covers a file that already existed with a wide mode.
    """
    fd = os.open(caminho, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        try:
            os.fchmod(fd, 0o600)
        except (AttributeError, OSError):
            pass
        os.write(fd, dados)
    finally:
        os.close(fd)


def sign_bytes(data, private_key):
    """
    Signs bytes with RSA-PSS/SHA-256, the recommended scheme for new RSA
    signatures. Returns the signature in bytes.
    """
    return private_key.sign(
        data,
        padding.PSS(mgf=padding.MGF1(hashes.SHA256()),
                    salt_length=padding.PSS.MAX_LENGTH),
        hashes.SHA256())


def verify_bytes(data, signature, public_key):
    """
    Checks the signature. Returns True if valid, False otherwise, without
    raising: an invalid signature is a result, not an error.

    RSA-PSS/SHA-256 for an RSA key and ECDSA/SHA-256 for a P-256 one (key in
    the TPM of the agent). Any other key does not verify.
    """
    try:
        if algoritmo_da_chave(public_key) == ALG_ECDSA:
            public_key.verify(signature, data, ec.ECDSA(hashes.SHA256()))
            return True
        public_key.verify(
            signature, data,
            padding.PSS(mgf=padding.MGF1(hashes.SHA256()),
                        salt_length=padding.PSS.MAX_LENGTH),
            hashes.SHA256())
        return True
    except Exception:
        return False


# ------------------------------------------------------------------------------
# KEY MANAGEMENT
# ------------------------------------------------------------------------------
def generate_key_pair(private_key_path="private_key.pem", public_key_path="public_key.pem"):
    """Generates a new RSA 4096-bit key pair with strict FHS permissions."""
    print(f"[*] Generating RSA-4096 Key Pair...")
    private_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=4096,
        backend=default_backend()
    )

    # Save Private Key with restricted permissions (0600)
    grava_privado(private_key_path, private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption()
    ))

    # Save Public Key (0644)
    public_key = private_key.public_key()
    with open(public_key_path, "wb") as f:
        f.write(public_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo
        ))
    os.chmod(public_key_path, 0o644)

    print(f"[+] Keys generated: {private_key_path}, {public_key_path}")


def ensure_crypto_environment(public_key_path, private_key_path):
    """
    Ensures there is a public key to encrypt the captures.

    Only provisions when the PUBLIC key is missing. An agent that has only the
    analyst public key is the correct deployment in use: it encrypts and
    cannot reopen what it collected (zero-knowledge). Treating the absence of the private
    key as "keys missing" would make the agent generate a pair of its own and
    OVERWRITE the analyst key, and every following capture would become
    unreadable to whoever should analyze them, without any warning.
    """
    if not os.path.exists(public_key_path):
        print("[!] Public key not found. Auto-provisioning identity...")

        # Ensure directory exists with secure permissions
        config_dir = os.path.dirname(public_key_path)
        if config_dir and not os.path.exists(config_dir):
            os.makedirs(config_dir, mode=0o750, exist_ok=True)

        generate_key_pair(private_key_path, public_key_path)


def load_public_key(path):
    """Loads the Public Key from config/file to encrypt Session Keys."""
    with open(path, "rb") as key_file:
        return serialization.load_pem_public_key(
            key_file.read(),
            backend=default_backend()
        )


def load_private_key(path):
    """Loads the Private Key (Server-Side Decryption mode)."""
    with open(path, "rb") as key_file:
        return serialization.load_pem_private_key(
            key_file.read(),
            password=None,
            backend=default_backend()
        )


# ------------------------------------------------------------------------------
# HYBRID ENCRYPTION (AES-GCM + RSA)
# ------------------------------------------------------------------------------
# Marker that tells a compressed payload from an old plain-text payload.
# Chosen to never collide with the start of a JSON.
MAGIC_COMPRESSED = b"SIZ1"

# Level 6 is the knee of the curve: practically the same size as level 9 at a
# fraction of the CPU cost, which here is spent on the host under investigation.
COMPRESSION_LEVEL = 6


def encrypt_data(data_dict, public_key, compress=True):
    """
    Encrypts a dictionary object using Hybrid Encryption.

    Args:
        data_dict (dict): The forensic data to encrypt.
        public_key: The RSA Public Key object.

    Returns:
        dict: {
            'enc_session_key': base64_string,  # AES key encrypted with RSA
            'iv': base64_string,               # Initialization Vector
            'ciphertext': base64_string,       # The data encrypted with AES
            'tag': base64_string               # GCM Auth Tag
        }
    """
    # 1. Prepare Data
    #
    # COMPRESS BEFORE ENCRYPTING. The order is not a matter of style: encrypted data is
    # indistinguishable from random and does not compress at all, so the only point
    # where compression pays off is this one. The gain measured on a capture is 13x
    # (180 KB -> 14 KB), and the capture is 93% process tree, a text with
    # huge repetition of paths and names.
    #
    # SECURITY CAVEAT: compressing before encrypting exposes, in theory, the
    # CRIME/BREACH attack class, in which whoever observes the SIZE of the result and
    # can inject chosen text several times infers the content. Here that
    # does not apply: there is no adaptive oracle, the attacker neither chooses what
    # goes into the capture nor observes the size of each attempt, and the capture is
    # encrypted a single time. It is recorded because the premise may change, and
    # `compress=False` turns it off without touching anything else.
    json_data = json.dumps(data_dict).encode('utf-8')
    if compress:
        comprimido = zlib.compress(json_data, COMPRESSION_LEVEL)
        # Only worth it if it actually shrinks: a tiny payload can grow with the
        # zlib header.
        if len(comprimido) < len(json_data):
            json_data = MAGIC_COMPRESSED + comprimido

    # 2. Generate Ephemeral Session Key (AES-256)
    session_key = os.urandom(32)  # 256 bits
    iv = os.urandom(12)          # GCM standard IV size

    # 3. Encrypt Data with AES-GCM
    cipher = Cipher(algorithms.AES(session_key), modes.GCM(iv), backend=default_backend())
    encryptor = cipher.encryptor()
    ciphertext = encryptor.update(json_data) + encryptor.finalize()

    # 4. Encrypt Session Key with RSA Public Key
    encrypted_session_key = public_key.encrypt(
        session_key,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None
        )
    )

    # 5. Return Bundle (All encoded as Base64 for safe storage/JSON)
    return {
        'enc_session_key': base64.b64encode(encrypted_session_key).decode('utf-8'),
        'iv': base64.b64encode(iv).decode('utf-8'),
        'ciphertext': base64.b64encode(ciphertext).decode('utf-8'),
        'tag': base64.b64encode(encryptor.tag).decode('utf-8')
    }


# Ceiling of the decompressed content of a capture. The package is authenticated (GCM),
# but the public key that encrypts is on every agent: a compromised agent
# could send a few KB that become gigabytes in the server zlib.decompress.
MAX_DESCOMPRIMIDO = 512 * 1024 * 1024


def descomprime_com_teto(dados, teto=MAX_DESCOMPRIMIDO):
    """
    Decompresses zlib without exceeding teto bytes; raises ValueError if it does.
    """
    d = zlib.decompressobj()
    saida = d.decompress(dados, teto)
    if d.unconsumed_tail or len(saida) >= teto and not d.eof:
        raise ValueError("decompressed capture exceeds %d bytes" % teto)
    return saida + d.flush()


def decrypt_data(encrypted_bundle, private_key):
    """
    Decrypts the bundle using the Private Key.
    Used in Server-Side Decryption mode or by the HTML Generator.
    """
    try:
        # 1. Decode Base64 components
        enc_session_key = base64.b64decode(encrypted_bundle['enc_session_key'])
        iv = base64.b64decode(encrypted_bundle['iv'])
        ciphertext = base64.b64decode(encrypted_bundle['ciphertext'])
        tag = base64.b64decode(encrypted_bundle['tag'])

        # 2. Decrypt Session Key using RSA Private Key
        session_key = private_key.decrypt(
            enc_session_key,
            padding.OAEP(
                mgf=padding.MGF1(algorithm=hashes.SHA256()),
                algorithm=hashes.SHA256(),
                label=None
            )
        )

        # 3. Decrypt Data using AES-GCM
        cipher = Cipher(algorithms.AES(session_key), modes.GCM(iv, tag), backend=default_backend())
        decryptor = cipher.decryptor()
        json_data = decryptor.update(ciphertext) + decryptor.finalize()

        # Captures before v0.92 are not compressed and have no marker.
        # Detection by the prefix keeps both readable through the same path:
        # old forensic material must keep opening, always.
        if json_data.startswith(MAGIC_COMPRESSED):
            json_data = descomprime_com_teto(json_data[len(MAGIC_COMPRESSED):])

        return json.loads(json_data.decode('utf-8'))

    except Exception as e:
        print(f"[!] Decryption Failed: {e}")
        return None


# ------------------------------------------------------------------------------
# SELF-TEST (Run this file directly to verify)
# ------------------------------------------------------------------------------
if __name__ == "__main__":
    print("--- Running Crypto Module Self-Test ---")

    # 1. Setup Keys (Simulation)
    generate_key_pair("test_priv.pem", "test_pub.pem")

    # 2. Simulate Config Load
    pub_k = load_public_key("test_pub.pem")
    priv_k = load_private_key("test_priv.pem")

    # 3. Dummy Data
    secret_data = {
        "hostname": "critical-server",
        "processes": [{"pid": 1, "name": "systemd"}, {"pid": 666, "name": "malware"}]
    }
    print(f"\n[1] Original Data: {secret_data}")

    # 4. Encrypt
    bundle = encrypt_data(secret_data, pub_k)
    print(f"\n[2] Encrypted Bundle (What goes to DB):")
    print(f"    - AES Key (Enveloped): {bundle['enc_session_key'][:30]}...")
    print(f"    - Ciphertext: {bundle['ciphertext'][:30]}...")

    # 5. Decrypt
    restored_data = decrypt_data(bundle, priv_k)
    print(f"\n[3] Decrypted Data: {restored_data}")

    # 6. Validate
    assert secret_data == restored_data
    print("\n[SUCCESS] Integrity Check Passed.")

    # Cleanup
    os.remove("test_priv.pem")
    os.remove("test_pub.pem")
