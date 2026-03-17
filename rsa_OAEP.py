from Crypto.PublicKey import RSA
from Crypto.Cipher import PKCS1_OAEP
from Crypto.Hash import SHA256
 
def cifrar_con_rsa(mensaje: bytes, public_key_pem: bytes) -> bytes:
    public_key = RSA.import_key(public_key_pem)
    cipher = PKCS1_OAEP.new(public_key, hashAlgo=SHA256)
    return cipher.encrypt(mensaje)
 
def descifrar_con_rsa(cifrado: bytes, private_key_pem: bytes) -> bytes:
    private_key = RSA.import_key(private_key_pem, passphrase="lab04uvg")
    cipher = PKCS1_OAEP.new(private_key, hashAlgo=SHA256)
    return cipher.decrypt(cifrado)
 
if __name__ == '__main__':
    # Cargar claves generadas en el ejercicio anterior
    with open("public_key.pem", "rb") as f:
        pub = f.read()
    with open("private_key.pem", "rb") as f:
        priv = f.read()
 
    mensaje_original = b"El mensaje sera la clave secreta de AES"
    cifrado   = cifrar_con_rsa(mensaje_original, pub)
    descifrado = descifrar_con_rsa(cifrado, priv)
 
    print(f"Original  : {mensaje_original}")
    print(f"Cifrado   : {cifrado.hex()[:64]}...")  # primeros 64 chars hex
    print(f"Descifrado: {descifrado}")
 
    # Pregunta: ¿Por qué cifrar el mismo mensaje dos veces produce
    # resultados distintos? Demuéstralo y explica qué propiedad de OAEP lo causa.
    print("\nDEMOSTRACIÓN: Propiedad probabilística de OAEP")

    c1 = cifrar_con_rsa(mensaje_original, pub)
    c2 = cifrar_con_rsa(mensaje_original, pub)
 
    print(f"\nMensaje     : {mensaje_original}")
    print(f"\nc1 (hex)    : {c1.hex()[:64]}...")
    print(f"c2 (hex)    : {c2.hex()[:64]}...")
    print(f"\n¿c1 == c2?  : {c1 == c2}")
 
    # Verificar que ambos descifran al mismo mensaje original
    d1 = descifrar_con_rsa(c1, priv)
    d2 = descifrar_con_rsa(c2, priv)
    print(f"\nDescifrado c1: {d1}")
    print(f"Descifrado c2: {d2}")
    print(f"¿Ambos descifran igual? : {d1 == d2}")

 