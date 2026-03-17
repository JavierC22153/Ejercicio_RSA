from Crypto.PublicKey import RSA

def generar_par_claves(bits: int = 3072):
    # Generar par de claves RSA con el número de bits especificado
    # Mínimo 2048 bits; recomendado 3072 para nuevo software
    key = RSA.generate(bits)

    private_key = key.export_key(
        passphrase="lab04uvg",
        pkcs=8,
        protection="scryptAndAES128-CBC"
    )
    public_key = key.publickey().export_key()

    with open("private_key.pem", "wb") as f:
        f.write(private_key)

    with open("public_key.pem", "wb") as f:
        f.write(public_key)

if __name__ == '__main__':
    generar_par_claves(3072)
    print("Claves generadas: private_key.pem y public_key.pem")