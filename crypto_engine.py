import os
import json
import base64
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

# -------------------------------------------------
# KEY MANAGEMENT
# -------------------------------------------------

def generate_key_pair():
    """
    Generates a Public/Private RSA key pair (2048 bits)
    """
    private_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=2048
    )
    public_key = private_key.public_key()
    return private_key, public_key

# -------------------------------------------------
# HYBRID ENCRYPTION (RSA + AES-GCM)
# -------------------------------------------------

def encrypt_message(plaintext: str, receiver_public_key):
    """
    Encrypts message using AES-GCM.
    AES key is encrypted using receiver's RSA public key.
    """
    # Generate symmetric key
    aes_key = AESGCM.generate_key(bit_length=256)
    aesgcm = AESGCM(aes_key)
    nonce = os.urandom(12)

    ciphertext = aesgcm.encrypt(
        nonce,
        plaintext.encode("utf-8"),
        None
    )

    encrypted_key = receiver_public_key.encrypt(
        aes_key,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None
        )
    )

    return {
        "key": base64.b64encode(encrypted_key).decode("utf-8"),
        "nonce": base64.b64encode(nonce).decode("utf-8"),
        "data": base64.b64encode(ciphertext).decode("utf-8")
    }

def decrypt_message(payload: dict, receiver_private_key):
    """
    Decrypts AES key using RSA private key,
    then decrypts message using AES-GCM.
    """
    aes_key = receiver_private_key.decrypt(
        base64.b64decode(payload["key"]),
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None
        )
    )

    aesgcm = AESGCM(aes_key)

    plaintext = aesgcm.decrypt(
        base64.b64decode(payload["nonce"]),
        base64.b64decode(payload["data"]),
        None
    )

    return plaintext.decode("utf-8")

# -------------------------------------------------
# SIGNATURES (NO IDENTITY LEAKAGE)
# -------------------------------------------------

def sign_ciphertext(payload: dict, sender_private_key):
    """
    Signs ONLY the hash of encrypted data.
    Prevents identity leakage via plaintext signatures.
    """
    digest = hashes.Hash(hashes.SHA256())
    digest.update(payload["data"].encode("utf-8"))
    message_hash = digest.finalize()

    signature = sender_private_key.sign(
        message_hash,
        padding.PSS(
            mgf=padding.MGF1(hashes.SHA256()),
            salt_length=padding.PSS.MAX_LENGTH
        ),
        hashes.SHA256()
    )

    return base64.b64encode(signature).decode("utf-8")

def verify_ciphertext(payload: dict, signature_b64: str, sender_public_key):
    """
    Verifies signature against hash of encrypted data.
    """
    digest = hashes.Hash(hashes.SHA256())
    digest.update(payload["data"].encode("utf-8"))
    message_hash = digest.finalize()

    try:
        sender_public_key.verify(
            base64.b64decode(signature_b64),
            message_hash,
            padding.PSS(
                mgf=padding.MGF1(hashes.SHA256()),
                salt_length=padding.PSS.MAX_LENGTH
            ),
            hashes.SHA256()
        )
        return True
    except Exception:
        return False
