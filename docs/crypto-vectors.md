# Vectores criptográficos

Este documento reúne los vectores que usan las pruebas de `security::des` y
`security::mac`. Todos los datos son sintéticos y sirven para un simulador
educativo, no para proteger transacciones reales.

Cada vector indica su fuente, el algoritmo, la llave, el IV cuando aplica, el
mensaje, el relleno y el resultado esperado. Las pruebas de Rust son la
referencia ejecutable; este documento explica de dónde sale cada valor.

## Cómo reproducirlos

Los vectores se comprobaron con OpenSSL 3. El DES simple requiere el proveedor
`legacy`:

```sh
ALGO="-provider legacy -provider default"
```

En los comandos siguientes se omite por brevedad, pero hay que pasarlo siempre.

## DES (FIPS 46)

### Vectores ECB de FIPS 81

Fuente: FIPS 81, ejemplo ECB con la llave `0123456789ABCDEF`.
Relleno: no aplica; cada bloque se cifra por separado.

| Bloque | ASCII | Cifrado esperado |
|---|---|---|
| `4E6F772069732074` | `Now is t` | `3FA40E8A984D4815` |
| `68652074696D6520` | `he time ` | `6A271787AB8883F9` |
| `666F7220616C6C20` | `for all ` | `893D51EC4B563B53` |

```sh
printf '\x4e\x6f\x77\x20\x69\x73\x20\x74' \
  | openssl enc -des-ecb -K 0123456789ABCDEF -nopad $ALGO | xxd -p
```

### Vectores conocidos con bloques uniformes

Fuente: vectores conocidos de DES (known-answer tests), reproducidos con
OpenSSL 3 en modo ECB sin relleno.

| Llave | Bloque | Cifrado esperado |
|---|---|---|
| `0000000000000000` | `0000000000000000` | `8CA64DE9C1B123A7` |
| `FFFFFFFFFFFFFFFF` | `FFFFFFFFFFFFFFFF` | `7359B2163E4EDC58` |
| `0123456789ABCDEF` | `0000000000000000` | `D5D44FF720683D0D` |
| `0123456789ABCDEF` | `FFFFFFFFFFFFFFFF` | `59732356F36FDE06` |

También se conserva el vector con salida cero:

| Llave | Bloque | Cifrado esperado |
|---|---|---|
| `0E329232EA6D0D73` | `8787878787878787` | `0000000000000000` |

```sh
printf '\x00\x00\x00\x00\x00\x00\x00\x00' \
  | openssl enc -des-ecb -K 0000000000000000 -nopad $ALGO | xxd -p
```

### Paridad de la llave

DES usa 56 bits efectivos e ignora el bit de paridad de cada octeto. La llave
`0123456789ABCDEF` y la misma llave con el bit de paridad invertido en cada
byte, `0022446688AACCEE`, producen exactamente el mismo cifrado para cualquier
bloque.

## CBC de DES (FIPS 81)

Fuente: FIPS 81, ejemplo CBC con la llave `0123456789ABCDEF` y el IV
`1234567890ABCDEF`.
Mensaje: `Now is the time for all `, 24 bytes, sin relleno (ya está alineado).

- Hex del mensaje: `4E6F77206973207468652074696D6520666F7220616C6C20`
- Cifrado completo: `E5C7CDDE872BF27C43E934008C389C0F683788499A7C05F6`

| Bloque cifrado | Valor |
|---|---|
| 1 | `E5C7CDDE872BF27C` |
| 2 | `43E934008C389C0F` |
| 3 | `683788499A7C05F6` |

```sh
printf 'Now is the time for all ' \
  | openssl enc -des-cbc -K 0123456789ABCDEF -iv 1234567890ABCDEF -nopad $ALGO \
  | xxd -p -c 256
```

## ANSI X9.9 con IV = 0

ANSI X9.9 usa un CBC-MAC de DES con IV cero. El mensaje se parte en bloques de
8 bytes, el último se rellena con ceros a la derecha y el MAC es el último
bloque cifrado, de 64 bits.

### Mensaje alineado

Fuente: el mismo ejemplo CBC de FIPS 81, pero con IV cero; el bloque final
coincide con la mitad izquierda del vector publicado de ISO 9797-1.

- Llave: `0123456789ABCDEF`
- IV: `0000000000000000`
- Mensaje: `Now is the time for all ` (24 bytes, alineado)
- Relleno: no hace falta
- CBC completo: `3FA40E8A984D48150B2E73F88DC5856A70A30640CC76DD8B`
- MAC esperado: `70A30640CC76DD8B`

```sh
printf 'Now is the time for all ' \
  | openssl enc -des-cbc -K 0123456789ABCDEF -iv 0000000000000000 -nopad $ALGO \
  | xxd -p -c 256
```

### Mensaje con relleno

- Llave: `0123456789ABCDEF`
- IV: `0000000000000000`
- Mensaje: `1234567890` (10 bytes)
- Relleno: 6 ceros a la derecha hasta completar 16 bytes
- Entrada equivalente: `31323334353637383930000000000000`
- CBC completo: `BD0B1A49070AC376EFEE296AA6269548`
- MAC esperado: `EFEE296AA6269548`

```sh
printf '1234567890\0\0\0\0\0\0' \
  | openssl enc -des-cbc -K 0123456789ABCDEF -iv 0000000000000000 -nopad $ALGO \
  | xxd -p -c 256
```

### Mensaje vacío y un bloque de ceros

Convención del proyecto: un mensaje vacío se trata como un bloque de ocho
ceros. Por eso `""` y ocho bytes `00` producen el mismo MAC:

- Llave: `0123456789ABCDEF`
- IV: `0000000000000000`
- Mensaje: vacío o `0000000000000000`
- MAC esperado: `D5D44FF720683D0D`

Ese valor es exactamente `DES(0000000000000000)` con la llave indicada. No es
un error: es la convención de relleno elegida. Dos bloques de ceros
(`00000000000000000000000000000000`) sí producen un MAC distinto.

## Vector CBC interno con IV distinto de cero

Estos vectores **no** forman parte del contrato ANSI X9.9. Solo prueban el
mecanismo CBC subyacente con una implementación de referencia independiente.

- Llave: `0123456789ABCDEF`
- IV: `1234567890ABCDEF`

| Mensaje | Relleno | MAC esperado |
|---|---|---|
| `Now is the time for all ` (24 B) | ninguno | `683788499A7C05F6` |
| `1234567890` (10 B) | 6 ceros | `5AA6FC549D73BAAB` |

El primer valor es el último bloque del ejemplo CBC de FIPS 81. El segundo se
obtiene cifrando `1234567890\0\0\0\0\0\0` con el mismo IV; el MAC es el último
de los dos bloques CBC.

```sh
printf '1234567890\0\0\0\0\0\0' \
  | openssl enc -des-cbc -K 0123456789ABCDEF -iv 1234567890ABCDEF -nopad $ALGO \
  | xxd -p -c 256
```

## Alcance

Estos vectores validan la implementación didáctica de DES y el encadenamiento
CBC. No convierten el simulador en criptografía de producción: DES tiene una
llave efectiva de 56 bits, las llaves del proyecto son fijas y la cobertura del
mensaje no es una normalización bancaria completa.
