# Ejercicio RSA

## Descripción del Proyecto

Implementación de un sistema de cifrado para la transferencia segura de documentos confidenciales entre las oficinas de una firma de abogados en Guatemala City, Miami y Madrid.

El sistema utiliza **cifrado híbrido RSA-OAEP + AES-256-GCM**: RSA protege el intercambio de la clave AES, y AES cifra el documento real. Esto garantiza que solo el destinatario pueda leer el documento.

---

## Estructura del Proyecto

```
├── generar_claves.py   # Genera el par de claves RSA (pública y privada)
├── rsa_OAEP.py         # Cifrado y descifrado directo con RSA-OAEP
├── rsa_AES_GCM.py      # Cifrado híbrido RSA-OAEP + AES-256-GCM
├── requirements.txt    # Dependencias del proyecto
└── README.md
```

> **Nota:** Los archivos `private_key.pem` y `public_key.pem` no están incluidos en el repositorio. Se generan localmente al ejecutar `generar_claves.py`.

---

## Instalación

**Requisitos:** Python 3.8 o superior.

```bash
pip install -r requirements.txt
```

---

## Instrucciones de Uso

### 1. Generar las claves RSA

Debe ejecutarse primero. Genera `private_key.pem` y `public_key.pem` en el directorio actual.

```bash
python generar_claves.py
```

### 2. Cifrado y descifrado directo con RSA-OAEP

```bash
python rsa_OAEP.py
```

### 3. Cifrado híbrido RSA-OAEP + AES-256-GCM

```bash
python rsa_AES_GCM.py
```

---

## Ejemplos de Ejecución

### `generar_claves.py`
```
Claves generadas: private_key.pem y public_key.pem
```

### `rsa_OAEP.py`
```
Original  : b'El mensaje sera la clave secreta de AES'
Cifrado   : 99d539b63b5ec348187dd24aa5b15951ef7a34dd504d7bc3dbc6ddfd7f8fe973...
Descifrado: b'El mensaje sera la clave secreta de AES'

DEMOSTRACIÓN: Propiedad probabilística de OAEP

Mensaje     : b'El mensaje sera la clave secreta de AES'

c1 (hex)    : 3791d2a91fd7d90b6467735c8a1551665b35f2dd225a7a30c0bc4939037688c4...
c2 (hex)    : 2c477fcf78cd8dbb53c19aec9be922b0453c68045a1e7e8a26b1fd01e83977fd...

¿c1 == c2?  : False

Descifrado c1: b'El mensaje sera la clave secreta de AES'
Descifrado c2: b'El mensaje sera la clave secreta de AES'
¿Ambos descifran igual? : True
```

### `rsa_AES_GCM.py`
```
Cifrado   : 00000100846946ec3795ff93e1650e894405d14fe7dd10fb7a7cbe05a22a3592...
Descifrado: b'Contrato de confidencialidad No. 2025-GT-001'
Archivo 1 MB: OK
```

---

## Respuestas a las Preguntas de Análisis

### Problema 1 — ¿Por qué no cifrar el documento directamente con RSA?

No es recomendable cifrar el documento directamente con RSA porque este algoritmo es ineficiente para grandes volúmenes de datos y está diseñado principalmente para cifrar información pequeña, como claves.

---

### Problema 2 — ¿Qué información contiene un archivo `.pem`?

Un archivo `.pem` es un archivo de texto que guarda información criptográfica en formato Base64. El archivo `public_key.pem` contiene la clave pública RSA y su estructura es la siguiente:

```
-----BEGIN PUBLIC KEY-----
MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA...
(bloque de texto en Base64 que representa la clave)
-----END PUBLIC KEY-----
```

### Problema 3 — ¿Por qué cifrar el mismo mensaje dos veces produce resultados distintos?

Cifrar el mismo mensaje dos veces con RSA-OAEP produce resultados distintos porque el algoritmo introduce un valor aleatorio (`seed`) en cada operación de cifrado. 

Como se puede ver en la demostración, `c1` y `c2` son completamente distintos (`¿c1 == c2? : False`), pero ambos descifran correctamente al mensaje original (`¿Ambos descifran igual? : True`). Esta propiedad se llama **cifrado probabilístico** y es lo que hace a OAEP seguro frente a ataques donde un atacante compara cifrados para deducir el contenido.
