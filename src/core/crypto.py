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
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.backends import default_backend


# ------------------------------------------------------------------------------
# AGENT IDENTITY AND SIGNING
# ------------------------------------------------------------------------------
# A cifra usa a chave PUBLICA do analista: o agente consegue proteger o dado,
# mas nao consegue assinar com uma chave que nao possui. Para atestar a origem
# da captura o agente precisa de identidade propria, que e este par de chaves,
# separado do par usado para confidencialidade.

# Resultados possiveis de ensure_agent_identity. Sao dados de custodia, nao
# mensagens de log: cada um responde POR QUE a chave que assinou esta captura e
# a que esta.
IDENTITY_EXISTING = "existing"    # o par ja estava no lugar
IDENTITY_MIGRATED = "migrated"    # veio de um caminho antigo, mesma chave
IDENTITY_CREATED = "created"      # par NOVO, e a cadeia muda de chave aqui


def agent_key_fingerprint(public_path):
    """
    Impressao digital da chave publica do agente: sha256 do SubjectPublicKeyInfo.

    Vai no registro de custodia de TODA captura. Sem ela, uma troca de chave so
    aparece para quem comparar assinaturas de capturas distintas, que e
    exatamente o trabalho que a parte contraria faz e nos nao. Com ela, a troca
    fica visivel na propria peca.

    PARAMETER public_path: caminho do PEM da chave publica do agente.
    Devolve None quando a chave nao pode ser lida: e campo ausente, nao erro.
    """
    try:
        with open(public_path, "rb") as handle:
            pub = serialization.load_pem_public_key(handle.read(),
                                                    backend=default_backend())
        der = pub.public_bytes(
            encoding=serialization.Encoding.DER,
            format=serialization.PublicFormat.SubjectPublicKeyInfo)
        return "sha256:" + hashlib.sha256(der).hexdigest()
    except Exception:
        return None


def ensure_agent_identity(private_path, public_path, legacy_paths=None):
    """
    Garante o par de chaves de identidade do agente, criando na primeira
    execucao. A chave privada fica legivel apenas pelo dono (0600).

    [C-158] Devolve QUAL dos tres casos ocorreu, e aceita um caminho antigo de
    onde herdar o par. As duas coisas existem pelo mesmo motivo.

    O defeito observado em 2026-08-20: a chave morava dentro do diretorio de
    implantacao e sumia com ele. Numa simples troca de diretorio o agente da
    161 passou a assinar com outra chave, de `13e2eb55...` para `dcab6e89...`,
    em silencio. O UUID sobrevive, porque fica ao lado do banco; a chave nao
    sobrevivia. Quem fosse verificar a cadeia veria o MESMO agente assinando com
    DUAS chaves diferentes, sem nada explicando, que e precisamente o sinal que
    a parte contraria procura, e produzido por nos.

    A assimetria era o defeito: o numero da identidade durava mais que a
    identidade. Herdar do caminho antigo corrige isso sem exigir nada de quem
    opera, e quando ainda assim nascer chave nova, o chamador REGISTRA o evento
    na cadeia em vez de trocar calado.

    PARAMETER private_path: destino da chave privada.
    PARAMETER public_path: destino da chave publica.
    PARAMETER legacy_paths: par (privada, publica) de um local anterior, de onde
              herdar o par quando o destino ainda nao existe.
    """
    if os.path.exists(private_path) and os.path.exists(public_path):
        return IDENTITY_EXISTING

    for path in (private_path, public_path):
        directory = os.path.dirname(path)
        if directory and not os.path.exists(directory):
            os.makedirs(directory, exist_ok=True)

    # Heranca antes de geracao: gerar quando havia o que herdar seria criar a
    # descontinuidade que este item existe para evitar.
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
                # COPIA, e nao mudanca de lugar: um processo antigo ainda
                # apontado para o caminho velho continua assinando com a MESMA
                # chave, em vez de gerar outra por nao encontrar nada.
                return IDENTITY_MIGRATED
            except Exception:
                # Heranca falhou: segue para a geracao, e o chamador registra
                # que nasceu chave nova. Falhar calado aqui seria repetir o
                # defeito.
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
    Grava material secreto ja com modo 0600.

    open() seguido de chmod deixava a chave legivel pelo umask (0644 em geral)
    entre a criacao e o chmod; os.open com o modo cria o arquivo restrito desde
    o primeiro byte, e o fchmod cobre o arquivo que ja existia com modo largo.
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
    Assina bytes com RSA-PSS/SHA-256, o esquema recomendado para assinaturas
    RSA novas. Devolve a assinatura em bytes.
    """
    return private_key.sign(
        data,
        padding.PSS(mgf=padding.MGF1(hashes.SHA256()),
                    salt_length=padding.PSS.MAX_LENGTH),
        hashes.SHA256())


def verify_bytes(data, signature, public_key):
    """
    Confere a assinatura. Retorna True se valida, False caso contrario, sem
    levantar excecao: uma assinatura invalida e um resultado, nao um erro.
    """
    try:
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
    Garante que exista uma chave publica para cifrar as capturas.

    So provisiona quando a chave PUBLICA falta. Um agente que tem apenas a
    chave publica do analista e a implantacao correta em uso: ele cifra e nao
    consegue reabrir o que coletou (zero-knowledge). Tratar a ausencia da chave
    privada como "faltam chaves" faria o agente gerar um par proprio e
    SOBRESCREVER a chave do analista, e todas as capturas seguintes ficariam
    ilegiveis para quem deveria analisa-las, sem nenhum aviso.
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
# Marcador que distingue payload comprimido de payload antigo em texto puro.
# Escolhido para nunca colidir com o inicio de um JSON.
MAGIC_COMPRESSED = b"SIZ1"

# Nivel 6 e o joelho da curva: praticamente o mesmo tamanho do nivel 9 com uma
# fracao do custo de CPU, que aqui e gasto no host sob investigacao.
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
    # COMPRIME ANTES DE CIFRAR. A ordem nao e escolha de estilo: dado cifrado e
    # indistinguivel de aleatorio e nao comprime nada, entao o unico ponto em
    # que a compressao rende e este. O ganho medido em captura medida e de 13x
    # (180 KB -> 14 KB), e a captura e 93% arvore de processos, um texto com
    # enorme repeticao de caminhos e nomes.
    #
    # RESSALVA DE SEGURANCA: comprimir antes de cifrar expoe, em tese, a classe
    # de ataque CRIME/BREACH, na qual quem observa o TAMANHO do resultado e
    # consegue injetar texto escolhido varias vezes deduz o conteudo. Aqui isso
    # nao se aplica: nao ha oraculo adaptativo, o atacante nao escolhe o que
    # entra na captura nem observa o tamanho de cada tentativa, e a captura e
    # cifrada uma unica vez. Fica registrado porque a premissa pode mudar, e
    # `compress=False` desliga sem tocar em mais nada.
    json_data = json.dumps(data_dict).encode('utf-8')
    if compress:
        comprimido = zlib.compress(json_data, COMPRESSION_LEVEL)
        # So vale se de fato encolher: payload minusculo pode crescer com o
        # cabecalho do zlib.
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


# Teto do conteudo descomprimido de uma captura. O pacote e autenticado (GCM),
# mas a chave publica que cifra esta em todo agente: um agente comprometido
# podia mandar poucos KB que viram gigabytes no zlib.decompress do servidor.
MAX_DESCOMPRIMIDO = 512 * 1024 * 1024


def descomprime_com_teto(dados, teto=MAX_DESCOMPRIMIDO):
    """
    Descomprime zlib sem passar de teto bytes; levanta ValueError se passar.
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

        # Capturas anteriores a v0.92 nao sao comprimidas e nao tem o marcador.
        # A deteccao pelo prefixo mantem as duas legiveis pelo mesmo caminho:
        # material forense antigo precisa continuar abrindo, sempre.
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
