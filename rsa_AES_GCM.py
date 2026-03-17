import os
import struct
from Crypto.PublicKey import RSA
from Crypto.Cipher import AES, PKCS1_OAEP
from Crypto.Hash import SHA256
from generar_claves import generar_par_claves


def encrypt_document(document: bytes, recipient_public_key_pem: bytes) -> bytes:
    # a. Generar clave AES aleatoria de 256 bits (32 bytes)
    aes_key = os.urandom(32)
 
    # b. Cifrar el documento con AES-256-GCM
    cipher_aes = AES.new(aes_key, AES.MODE_GCM)
    ciphertext, tag = cipher_aes.encrypt_and_digest(document)
    nonce = cipher_aes.nonce
 
    # c. Cifrar la clave AES con la clave pública RSA usando PKCS1_OAEP
    public_key = RSA.import_key(recipient_public_key_pem)
    cipher_rsa = PKCS1_OAEP.new(public_key, hashAlgo=SHA256)
    encrypted_aes_key = cipher_rsa.encrypt(aes_key)
 
    # [4 bytes: tamaño de encrypted_aes_key] + [encrypted_aes_key] + [nonce] + [tag] + [ciphertext]
    key_size = struct.pack(">I", len(encrypted_aes_key))
    pkg = key_size + encrypted_aes_key + nonce + tag + ciphertext
 
    return pkg

def decrypt_document(pkg: bytes, recipient_private_key_pem: bytes) -> bytes:
    key_size = struct.unpack(">I", pkg[:4])[0]
    offset = 4
 
    encrypted_aes_key = pkg[offset : offset + key_size]
    offset += key_size
 
    nonce      = pkg[offset      : offset + 16]
    tag        = pkg[offset + 16 : offset + 32]
    ciphertext = pkg[offset + 32 :]
 
    # Descifrar la clave AES con la clave privada RSA
    private_key = RSA.import_key(recipient_private_key_pem, passphrase="lab04uvg")
    cipher_rsa  = PKCS1_OAEP.new(private_key, hashAlgo=SHA256)
    aes_key     = cipher_rsa.decrypt(encrypted_aes_key)
 
    # Descifrar el documento con AES-256-GCM (verifica autenticidad con el tag)
    cipher_aes = AES.new(aes_key, AES.MODE_GCM, nonce=nonce)
    document   = cipher_aes.decrypt_and_verify(ciphertext, tag)
 
    return document

if __name__ == '__main__':
    generar_par_claves(2048)

    with open("public_key.pem", "rb") as f: pub = f.read()
    with open("private_key.pem", "rb") as f: priv = f.read()

    # Generen un cifrado de un texto
    doc = b"Contrato de confidencialidad No. 2025-GT-001"
    pkg = encrypt_document(doc, pub)
    resultado = decrypt_document(pkg, priv)
    print(f"Cifrado   : {pkg.hex()[:64]}...")
    print(f"Descifrado: {resultado}")            

    # Prueba con archivo de 1 MB (simula un contrato real)
    doc_grande = os.urandom(1024 * 1024)
    pkg2 = encrypt_document(doc_grande, pub)
    assert decrypt_document(pkg2, priv) == doc_grande
    print("Archivo 1 MB: OK")