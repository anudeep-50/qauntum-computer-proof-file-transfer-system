import hashlib
from Crypto.Cipher import AES
from Crypto.Random import get_random_bytes
from kyber_py.ml_kem import ML_KEM_512

def generate_kyber_keys():
    return ML_KEM_512.keygen()

def aes_encrypt(data, key):
    cipher = AES.new(key, AES.MODE_GCM)
    ciphertext, tag = cipher.encrypt_and_digest(data)
    return cipher.nonce, ciphertext, tag

def aes_decrypt(nonce, ciphertext, tag, key):
    cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
    return cipher.decrypt_and_verify(ciphertext, tag)

def encrypt_file(file_bytes, kyber_public_key):
    shared_secret, kem_ciphertext = ML_KEM_512.encaps(kyber_public_key)
    aes_key = hashlib.sha256(shared_secret).digest()
    nonce, ciphertext, tag = aes_encrypt(file_bytes, aes_key)
    return nonce, ciphertext, tag, kem_ciphertext

def decrypt_file(nonce, ciphertext, tag, kem_ciphertext, kyber_private_key):
    shared_secret = ML_KEM_512.decaps(kyber_private_key, kem_ciphertext)
    aes_key = hashlib.sha256(shared_secret).digest()
    return aes_decrypt(nonce, ciphertext, tag, aes_key)
