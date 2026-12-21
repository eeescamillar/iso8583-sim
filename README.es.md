# iso8583-sim

[English README](README.md)

Simulador educativo de mensajería **ISO 8583** en Rust: codec, switch TCP,
POS de prueba y validaciones semánticas de perfil. No es un switch de
producción ni procesa pagos reales; está pensado para aprender y probar
integraciones con datos **sintéticos**. DES y las llaves compartidas son sólo de
prueba.

- Perfil único de simulación con bitmap primario y secundario.
- `Profile` configurable para describir campos propios y codificar con ellos;
  `with_field` valida la especificación y devuelve `ProfileError` si no cabe en
  el bitmap o en el prefijo de longitud.
- MTI de 4 dígitos ASCII, campos ASCII y prefijos de longitud `LL`/`LLL`.
- Enmascarado seguro de track 2, PIN block y MAC en `Debug`/`Display`.
- HSM simulado con llaves fijas de prueba y MAC CBC de DES conforme a ANSI
  X9.9 (64 bits), con verificación por recálculo.
- Switch TCP con framing `[u16 big-endian][mensaje]`, pool de workers y cola
  acotada (`DEFAULT_QUEUE_CAPACITY = 16`), configurables con `--workers`,
  `--queue-capacity`, `--read-timeout-ms`, `--write-timeout-ms` y
  `--admin-mac-policy`. El modo financiero SQLite es opcional y se activa con
  `--db <ruta>`.
- `Server::spawn(listener, config)` arranca el switch en segundo plano y
  `shutdown` lo para de forma ordenada. `ServerConfig::state_file` y
  `switch --state <ruta>` persisten el estado de rotación entre ejecuciones.
- POS síncrono con `--amount`, `--stan`, `--addr`, `--rotate` y `--slot`.
- Base financiera SQLite con migraciones automáticas e inicialización sintética
  explícita; el switch nunca ejecuta el seed por su cuenta.
- Reglas semánticas para los campos 48, 53, 123 y 125 del perfil de simulación
  (no son reglas universales de ISO 8583). El campo 123 se interpreta siempre
  como CSM de Network Management.
- Pruebas de propiedad con `proptest`: codec, framing, masking y robustez del
  decoder ante bytes arbitrarios.

## Inicio rápido

Requiere Rust 1.85 o posterior y Cargo.

Estos comandos usan el modo legado, sin `--db`. En ese modo la compra simulada
aprueba hasta 50.000 centavos y no consulta el catálogo financiero.

```sh
# 1) terminal: switch escuchando en 127.0.0.1:8583
cargo run --quiet --bin switch

# 2) otra terminal: compra aprobada
cargo run --quiet --bin pos -- --amount 10000 --stan 1

# compra por encima del límite (50.000 centavos)
cargo run --quiet --bin pos -- --amount 60000 --stan 2

# rotación MAC completa (161 -> 162 -> 164) y compra con la llave nueva
cargo run --quiet --bin pos -- --amount 10000 --stan 3 --rotate

# rotar sólo outbound (0101) o sólo inbound (0102); sin --slot rota ambas
cargo run --quiet --bin pos -- --amount 10000 --stan 4 --rotate --slot 0101
cargo run --quiet --bin pos -- --amount 10000 --stan 5 --rotate --slot 0102
```

Ambos binarios aceptan `--addr` para usar otro puerto:

```sh
cargo run --quiet --bin switch -- --addr 127.0.0.1:9000
cargo run --quiet --bin pos -- --amount 10000 --stan 1 --addr 127.0.0.1:9000
```

Para conservar las rotaciones entre reinicios, el switch acepta `--state`:

```sh
cargo run --quiet --bin switch -- --state switch-state.txt
# tras un 161 -> 162 -> 164, la siguiente ejecución carga la generación guardada
# y también la confirmación pendiente si la respuesta del 164 se perdió
cargo run --quiet --bin switch -- --state switch-state.txt
```

Sin `--state` el switch no escribe nada en disco.

## Modo financiero SQLite

El modo financiero es optativo e independiente de `--state`. Al iniciar con
`--db <ruta>`, el switch abre la base y aplica las migraciones, pero **no carga
datos sintéticos automáticamente**. Una base vacía no puede aprobar compras.

Para poblar una base de demostración, llama explícitamente al seed desde una
aplicación que use la biblioteca:

```rust
use iso8583_sim::infrastructure::database::{seed, Database};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let db = Database::open("switch.sqlite")?;
    seed::seed_synthetic(&db)?;
    Ok(())
}
```

Después puedes iniciar el switch con esa base:

```sh
cargo run --quiet --bin switch -- --db switch.sqlite
```

La ruta DB requiere una compra `0200` con P-35 (Track 2 del que se extrae el
PAN), P-42 (comercio), P-49 = `170` (COP) y un código P-3 soportado:
`000000`, `001000`, `002000` o `003000`. El importe debe ser positivo y la
autorización comprueba tarjeta, terminal, comercio, cuenta y disponible. El
límite de 50.000 centavos del inicio rápido corresponde sólo al modo legado.
El POS incluido no envía todos los campos que necesita esta ruta; para probar
SQLite usa un cliente que construya esos campos y firme el mensaje.

La aprobación, el débito del disponible y la reserva se escriben en una
transacción; los rechazos de negocio durables se guardan sin reserva. Una
repetición con la misma identidad y contenido devuelve la decisión existente;
la misma identidad con contenido distinto se rechaza con `30`. La reserva tiene
un TTL de 900 segundos y su vencimiento se procesa perezosamente en una
autorización posterior para esa cuenta. El catálogo sintético guarda PAN en `cards.pan` (para la búsqueda). La tabla de
autorizaciones de compra no guarda columnas de PAN ni Track 2; guarda una
huella SHA-256 para idempotencia durable. Esa huella no es anonimización ni un
límite de seguridad. Usa solo datos sintéticos; no uses PAN reales.

El pool y los timeouts se ajustan sin recompilar. Ambas unidades de tiempo son
milisegundos y los valores deben ser mayores que cero:

```sh
cargo run --quiet --bin switch -- \
  --workers 8 --queue-capacity 32 \
  --read-timeout-ms 5000 --write-timeout-ms 5000
```

`--help` muestra todas las opciones. La política MAC administrativa de
`161`–`164` se elige con `--admin-mac-policy`:

```sh
cargo run --quiet --bin switch -- --admin-mac-policy required
```

Los valores son `optional` (por defecto: verifica el MAC sólo si viene),
`required` (exige un MAC válido) y `disabled` (no exige ni verifica MAC). La
política sólo afecta a `161`–`164`; las compras `0200` siguen exigiendo MAC. Un
valor inválido, ausente o repetido, una opción desconocida o un argumento
posicional producen un error antes de abrir el listener.

Un timeout de lectura menor reduce la espera de apagado ante una conexión
ociosa, pero no impone un límite total: un cliente que sigue enviando datos
puede mantener activa cada lectura.

El binario `switch` configura `tracing` con el filtro `RUST_LOG` y nivel
predeterminado `info`:

```sh
RUST_LOG=debug cargo run --quiet --bin switch
```

Los eventos que incluyen mensajes usan `Display`, así que track 2, PIN block y
MAC siguen enmascarados. La biblioteca emite eventos pero no instala un
suscriptor global: eso lo decide quien la usa. Con
`cargo build --no-default-features` se compila sin `tracing-subscriber`
(feature `logging` desactivada) y omite los binarios `switch` y `pos`
(feature `cli` desactivada). Ambas features están habilitadas por defecto.

Como biblioteca también puedes arrancar el servidor en segundo plano y pararlo:

```rust
use std::net::TcpListener;
use iso8583_sim::switch::{Server, ServerConfig};

let listener = TcpListener::bind("127.0.0.1:0").unwrap();
let server = Server::spawn(
    listener,
    ServerConfig {
        workers: 4,
        ..ServerConfig::default()
    },
).unwrap();
// ... los clientes trabajan ...
server.shutdown().unwrap(); // despierta el accept y espera a los workers
```

## Ejemplo de salida

```sh
cargo run --quiet --example real_0200 | cargo run --quiet --example decode
```

```text
294 bytes
MTI: 0200
campo   3: "000000"
campo   4: "000000010000"
campo   7: "0101123456"
campo  11: "000001"
campo  12: "123456"
campo  13: "0101"
campo  17: "0101"
campo  32: "***********"
campo  35: "*************************************"
campo  37: "000000000123"
campo  41: "TERM0001        "
campo  42: "COMERCIO PRUEBA"
campo  43: "****************************************"
campo  49: "840"
campo  60: "****************"
campo  61: "*******************"
campo 123: "****************"
campo 124: "001001001"
campo 128: "****************"
```

La respuesta del switch para una compra aprobada:

```text
MTI: 0210
campo   3: "000000"
campo   4: "000000010000"
campo  11: "000001"
campo  39: "00"
campo  41: "TERM0001        "
campo  42: "MERCHANT0001   "
```

## Arquitectura

```text
src/
├─ lib.rs                      # módulos + re-exports públicos
├─ error/mod.rs                # MessageError, DecodeError, SemanticError
├─ field/
│  ├─ types.rs                 # Kind, Length, FieldSpec
│  ├─ spec.rs                  # tabla de campos del perfil
│  ├─ profile.rs               # Profile configurable
│  └─ validation.rs            # validación sintáctica
├─ codec/
│  ├─ encoder.rs               # forma canónica + escritura de campos
│  ├─ decoder.rs               # prefijos y lectura de campos
│  └─ bitmap.rs                # bitmap primario/secundario
├─ domain/                     # entidades y tipos del catálogo
├─ message/
│  ├─ model.rs                 # Message + Debug/Display + encode/decode
│  ├─ mti.rs                   # Mti validado ([u8; 4])
│  ├─ response.rs              # construcción de respuestas
│  └─ response_code.rs         # ResponseCode del campo 39
├─ infrastructure/
│  └─ database/                # SQLite, migraciones, seed y autorización de compra
├─ security/
│  ├─ masking.rs               # mask_field heredado (obsoleto)
│  ├─ des.rs                   # DES de FIPS 46 para el CBC-MAC
│  ├─ mac.rs                   # MAC ANSI X9.9 + formato de P-64/S-128
│  ├─ key_management.rs        # llaves fijas de prueba
│  └─ simulated_hsm.rs         # calcular/verificar MAC sobre un mensaje
├─ semantic/mod.rs             # reglas de perfil (48/53/123/125)
├─ transport/
│  ├─ mod.rs                   # DEFAULT_ADDR
│  └─ framing.rs               # read_frame/write_frame + MAX_FRAME
├─ switch/
│  ├─ administrative/
│  │  ├─ network_management.rs # LOGON, LOGOFF y ECHO TEST (S-70 001/002/301)
│  │  └─ key_management.rs     # cambio de llaves (S-70 161–164) + estado
│  ├─ validation.rs            # reglas de la petición
│  ├─ authorization.rs         # Authorizer + decisión de autorización
│  ├─ mac_keys.rs              # generación → llave de prueba
│  ├─ fingerprint.rs           # huellas de replay y compras
│  ├─ persistence.rs           # archivo de estado versionado
│  ├─ replay.rs                # anti-replay en memoria
│  └─ server/
│     ├─ mod.rs                # ciclo de vida de Server + wake_addr
│     ├─ config.rs             # ServerConfig + validación
│     ├─ state.rs              # SwitchState/SharedState + persistencia
│     ├─ connection.rs         # lectura, process y escritura
│     └─ pool.rs               # workers, cola y accept
└─ bin/
   ├─ switch.rs                # wrapper del servidor
   └─ pos.rs                   # cliente síncrono
```

Dirección de dependencias:

```text
field ← codec ← message ← switch
                     ↑
                 semantic

transport (framing no sabe nada de ISO)
security  (enmascarado + MAC/HSM; no conoce el switch)
```

## Contrato del wire

- Trama TCP: `[u16 big-endian][mensaje ISO]`, máximo 4096 bytes.
- Sin argumentos o con `-` se lee stdin; dos o más rutas imprimen cabeceras.
- Sólo los campos de la tabla del perfil son legales; el campo 2 está excluido.
- `Fixed(n)` es un máximo: `set_field` guarda la forma canónica ya rellena.
  El relleno es ceros a la izquierda para `N`, ceros a la derecha para `Hex`
  y espacios a la derecha para `AN`/`ANS`.
- La longitud máxima y la aceptación de caracteres son comunes a la entrada
  del usuario y al wire. La entrada del usuario no admite espacios en un `AN`;
  al decodificar, un `AN` admite espacios en cualquier posición, también
  internos, y los espacios finales pueden ser padding. Un `ANS` admite espacios
  en ambos caminos y los campos variables vacíos siguen siendo válidos.
- El campo 39 usa `ResponseCode`: `00` aprobada, `12` transacción inválida,
  `14` tarjeta no registrada, `30` formato, `51` fondos insuficientes,
  `54` tarjeta vencida, `57` transacción no permitida, `58` terminal/comercio
  no permitido y `96` falla del sistema.
- Antes de autorizar, el switch valida las reglas semánticas de los campos 48,
  53, 123 y 125; si fallan, responde `39 = 30`.
- El campo 123 es, en este perfil y para cualquier MTI, un Cryptographic
  Service Message (CSM) de BASE24 Network Management: `ANS LllVar(553)`,
  prefijo físico de tres posiciones y contenido `CSM(...)` no vacío. No se usa
  la definición Invoice Data de BASE24-POS. La validación no interpreta los
  componentes internos (`MCL/`, `KSM/`, `KD/`, `CTP/`…) ni comprueba
  criptografía.
- Un `0800` es un mensaje administrativo. El campo 70 distingue gestión de red
  (`001` LOGON, `002` LOGOFF, `301` ECHO TEST) de cambio de llaves
  (`161`–`164`). El switch interpreta una sola vez los códigos conocidos como
  enums internos y despacha con `match` exhaustivo; la tabla del wire no cambia.
  Sin campo 70 la respuesta es `39 = 30`; un código desconocido
  es `39 = 12`.
- LOGON, LOGOFF y ECHO TEST no llevan MAC ni cambian el estado del switch.
  Si un `001`, `002` o `301` trae P-64/S-128, el switch lo rechaza con
  `39 = 30`.
- El cambio de llaves sí tiene estado, compartido entre conexiones y workers,
  pero **particionado por terminal**: el campo 41 (P-41) identifica la partición
  y cada terminal conserva sus propias ranuras, fases y generaciones. Rotar una
  ranura en la terminal A no cambia el estado de la terminal B, aunque usen el
  mismo P-53.
  `161` pide el cambio, `162` entrega la llave, `163` la repite y `164` la
  verifica. Una secuencia fuera de orden responde `39 = 30` y obliga a empezar
  de nuevo con `161`. Los cuatro mensajes exigen los campos 41 y 53; `161` exige
  además el 123, `162` y `163` el 120 y el 123, y `164` el 120. Un `161`–`164`
  sin P-41 se rechaza (`39 = 30`) y no crea ninguna partición.
  P-120 se transporta y se devuelve en el `0810`, pero no se valida como KCV
  contra la llave nueva: el simulador no intercambia material de llave real.
- La ranura de llave son los cuatro primeros caracteres del campo 53 (tipo y
  dirección). Para MAC, `0101` (outbound) y `0102` (inbound) tienen
  generaciones independientes; `0103` es un alias compuesto de ambas, no una
  generación propia. Una operación `161`–`164` sobre `0103` valida y actualiza
  las dos fases juntas. Si divergen, falla la secuencia y ambas quedan
  `Rejected`; al completar `164`, avanzan ambas generaciones una sola vez. La
  actualización es atómica en memoria; con `--state` se guarda al terminar cada
  `161`–`164`, pero no es una transacción distribuida ni cubre una caída entre la
  respuesta y la escritura. El `0810` devuelve los campos 53 y 120, pero no el
  123.
- La dirección se interpreta desde el terminal de P-41. Una compra `0200` se
  verifica con `0101` y su `0210` se firma con `0102`; P-53 no elige la
  generación. En administración, `161`–`163` se verifican con la dirección
  indicada (`0102` usa inbound; `0101` y `0103` usan outbound) y se responden
  con inbound. El `164` se verifica y se responde con la llave vieja de la
  dirección objetivo: `0101` con outbound y `0102`/`0103` con inbound. Esto
  impide que un P-53 elegido por el emisor seleccione una generación antigua. Un
  reintento exacto del `164` ya completado se valida primero con esa misma llave
  vieja y, si no verifica, con la nueva, sin avanzar la generación otra vez.
- P-41 debe identificar un terminal real, no sólo existir: un valor vacío o de
  espacios se rechaza (`39 = 30`) antes de comprobar el MAC y no crea partición.
  Las compras y los `161`–`164` exigen esa identidad; un mensaje sin P-41 no cae
  a la generación inicial.
- Una compra `0200` exige los campos 3, 4, 7, 11 y 41. P-7 es un identificador
  opaco de 10 dígitos: el simulador no lo interpreta como fecha. El POS lo
  genera en cada ejecución y `--p7` permite fijarlo con exactamente 10 dígitos
  para pruebas deterministas; un valor con otra longitud o con caracteres no
  numéricos falla antes de conectar.
- `authorize` no conserva estado entre llamadas. Para encapsular el almacén y
  la política MAC usa `switch::Authorizer`; para mantener una secuencia
  `161 → 162 → 164`, conserva la misma instancia entre llamadas. Las funciones
  `authorize_with_state` y `authorize_with_state_and_policy` siguen disponibles
  como wrappers compatibles. El servidor integra un `Authorizer` en su estado
  compartido. El avance se aplica sobre una copia y sólo se confirma si la
  respuesta se construye y firma correctamente; si falla la escritura o el
  `rename` del estado, también se restaura el almacén previo.
- La rotación MAC es simulada y usa dos llaves fijas: `SIMKEY01` al inicio y
  `SIMKEY02` tras completar la secuencia. Sólo las ranuras MAC (`01xx` de P-53)
  avanzan la generación; una rotación PIN (`00xx`) no cambia la llave MAC.
  Repetir `163` o `164` después de completar no vuelve a rotar. Un reintento
  exacto del `164` cuya respuesta se perdió devuelve `39 = 00` firmado con la
  llave anterior, o con la nueva si el terminal ya la activó. Una terminal que no
  ha rotado nunca permanece en la generación 0 y no hereda la llave de otra.
- Con `--state <ruta>` el switch carga el estado al arrancar y lo guarda antes de
  responder a cada `161`–`164`. El archivo es texto versionado (`v2`) y sólo
  contiene la identidad del terminal, la ranura, la fase, la generación y una
  huella FNV-1a de 128 bits de la confirmación pendiente. No guarda material de
  llave ni los valores en claro de P-120/P-123, aunque todos los campos no MAC
  participan en la huella. La huella reconoce el reintento; la autenticación
  sigue siendo el MAC, verificado con la llave anterior. Para que un `164` sea
  recuperable tras un reinicio, el archivo debe guardarse con éxito después de
  ese mensaje: el flujo administrativo actual lo hace antes de escribir el
  `0810`. Un archivo `v1` sin pendientes se acepta y se migra en el siguiente
  guardado. La escritura usa un temporal, `sync_all`, `rename` y, en Unix, la
  sincronización del directorio padre. Si falla la escritura o el `rename`, el
  avance se revierte en memoria y el cliente recibe un rechazo en vez de una
  rotación que no sobreviviría al reinicio. Si falla la sincronización del
  directorio después del `rename`, el archivo nuevo ya es visible: el switch
  conserva el estado nuevo y registra un aviso. Si el archivo existe pero es
  inválido, el switch no arranca. El registro de replay no se persiste.
- El POS mantiene dos llaves en memoria, `outbound` e `inbound`, ambas
  `SIMKEY01` al arrancar. Firma sus peticiones con `outbound` y verifica las
  respuestas con `inbound`; la excepción es el `164` que cierra una rotación
  outbound, cuya respuesta se verifica con la llave vieja de `outbound`. Con
  `--rotate` ejecuta `161 → 162 → 164` y activa `SIMKEY02` sólo tras aprobar el
  `164` y verificar su respuesta. `--slot 0101|0102|0103` (por defecto `0103`)
  elige qué dirección rota; las direcciones no rotadas conservan su llave. Un
  `--slot` inválido falla antes de conectar. Las llaves no se guardan en disco:
  cada ejecución nueva del POS vuelve a empezar con `SIMKEY01` en ambas.
- El MAC viaja en P-64 o S-128 como los 16 caracteres hexadecimales del MAC
  completo de 64 bits. Es un CBC-MAC de DES (ANSI X9.9): bloques de 8 bytes,
  último bloque relleno con ceros a la derecha, encadenado con XOR e IV = 0. La
  cobertura usa P-64 si todos los campos son `<= 64`, y S-128 en cuanto aparece
  un campo mayor que 64; en ese caso P-64 se ignora. Un mensaje que traiga P-64
  y S-128 a la vez se rechaza con `AmbiguousMac`, aunque uno de los dos tenga un
  MAC válido. `SimulatedHsm::authenticate`
  calcula sobre el MTI, el bitmap y los demás campos, y excluye el valor del
  propio P-64/S-128. `SimulatedHsm::verify_in` recalcula y compara el campo que
  corresponde; no basta con comprobar que tenga 16 caracteres. Las llaves
  `SIMKEY01`/`SIMKEY02` son ASCII de 8 bytes y DES ignora sus bits de paridad.
- Las compras `0200` exigen MAC: sin MAC, con formato inválido o con un mensaje
  alterado, el switch responde `39 = 30` antes de evaluar el monto. El POS firma
  su petición con el HSM por defecto. El MAC de `161`–`164` es configurable:
  `MacKeyManagementPolicy::Optional` (por defecto) lo verifica si viene,
  `Required` lo exige y `Disabled` lo ignora. `Authorizer` conserva esta política
  junto al estado de llaves; `authorize_with_state_and_policy` se mantiene como
  wrapper compatible. Con `Disabled` tampoco se
  comprueba la ambigüedad de P-64/S-128: esa validación sólo corre cuando se
  verifica el MAC. La condición no es una regla universal del protocolo.
- Si la petición venía con un MAC válido, el switch firma la respuesta
  `0210`/`0810` con la dirección inbound y el campo que corresponda a la
  cobertura de la respuesta. La excepción es el `164` que cierra la rotación de
  `0101`: se responde con la llave vieja de outbound. El POS verifica ese MAC
  antes de mostrar el resultado. Si el MAC de la petición era inválido o P-41 no
  identificaba un terminal, la respuesta de error sale sin MAC.
- El switch deduplica compras `0200` en memoria por `(P-41, MTI, P-11, P-7)`.
  El reclamo ocurre después de verificar el MAC y antes de decidir el negocio:
  un MAC inválido o un campo obligatorio ausente no ocupa ninguna entrada. Un
  reenvío exacto devuelve la misma decisión de negocio re-firmada con la
  generación inbound vigente, así que el MAC (y quizá los bytes) puede diferir
  tras una rotación inbound. La misma identidad con otro contenido, un reclamo
  pendiente o el límite del registro responden `39 = 30` firmado con la inbound
  vigente. Los `0800`, incluidas las rotaciones `161`–`164`, no pasan por este
  registro. `authorize` y `authorize_with_state` tampoco lo usan: la
  deduplicación sólo existe en el servidor y en `authorize_with_replay`.
- P-7 es opaco y el POS lo genera con resolución de un segundo: dos operaciones
  con el mismo P-11 en la misma terminal y el mismo segundo reutilizan la
  identidad de replay. El POS debe enviar un STAN distinto por operación.
- El registro de replay no es durable: vive en memoria del proceso, retiene cada
  entrada 24 h y limpia de forma perezosa. No sobrevive a un reinicio ni cubre
  una caída entre la decisión y el registro. Los topes son 10.000 entradas vivas
  por terminal, 100.000 en total y 10.000 terminales; al llegar al límite se
  limpian las expiradas y se rechaza una clave nueva con `39 = 30`, sin desalojar
  entradas vivas.
- Un `Profile` propio se usa con `Message::set_field_with`, `Profile::encode` y
  `Profile::decode`; `Message::encode_with`/`decode_with` siguen disponibles como
  envoltorios compatibles. El perfil por defecto es `Profile::simulator()`.
- `response()` usa el perfil del simulador; `response_with(&Profile)` conserva
  las reglas del perfil con el que se construyó la petición al copiar los campos
  de eco.
- `Profile` describe la **estructura** de campos; las reglas semánticas viven en
  `semantic` y son específicas del simulador.
- `Profile::with_field` rechaza `Fixed(0)`, `LlVar` fuera de `1..=99`, `LllVar`
  fuera de `1..=999`, `min_len` mayor que el máximo y campos fuera de `2..=128`.
  Es un cambio de API: ahora devuelve `Result`.

## Verificación

```sh
cargo fmt --check
cargo test                 # lib + integración + doctests
cargo test --all-targets   # también compila bins y ejemplos
cargo test --all-targets --locked --no-default-features
cargo test --test switch_database
cargo test --doc
cargo clippy --all-targets -- -D warnings
cargo build --no-default-features
cargo build --no-default-features --features database
cargo build --no-default-features --features cli --bin switch
RUSTDOCFLAGS="-D warnings" cargo doc --no-deps
```

La feature `database` está activa por defecto (habilita `rusqlite`) y el binario
`switch` (que requiere `cli`) expone `--db`. Compila con `--no-default-features`
para construir sin SQLite; en ese modo no existe `infrastructure::database`,
`--db` no está disponible y el binario `switch` solo se compila si también se
activa `cli`. `sha2` sigue siendo una dependencia obligatoria porque también lo
usa la huella de compra del switch fuera de SQLite.

Los vectores criptográficos, su fuente, llaves, IV, relleno y comandos de
OpenSSL para reproducirlos están en
[`docs/crypto-vectors.md`](docs/crypto-vectors.md). El protocolo de reintento del
`164` y el alcance de su estado pendiente están en
[`docs/key-recovery.md`](docs/key-recovery.md).

Prueba de humo con el ejemplo en crudo:

```sh
cargo run --quiet --example real_0200 -- --framed | nc -N 127.0.0.1 8583
# en sistemas donde `nc` no acepta -N: usa -q 1
```

## Datos y seguridad

Todos los valores de los ejemplos y tests son sintéticos. `Debug` y `Display`
aplican la sensibilidad de cada `FieldSpec`: los campos nuevos quedan
enmascarados por defecto y el perfil del simulador marca explícitamente como
visibles sólo los campos que ya se mostraban antes. Esto también permite que un
perfil propio oculte un campo que el perfil del simulador deja visible.

El enmascarado es sólo de presentación: `Message::field(35)` devuelve el valor
real. `mask_field` se conserva como API obsoleta por compatibilidad y usa una
lista fija por número de campo; no la uses para mensajes con perfiles
personalizados.

El HSM de `security` es igualmente simulado. Sus llaves son constantes del
código (`SIMKEY01` por defecto y `SIMKEY02` como llave posterior a la rotación),
no hay hardware seguro ni gestión real de secretos. El cálculo del MAC sí es el
algoritmo de ANSI X9.9: CBC-MAC de DES con IV = 0, 64 bits y llave de 8 bytes.
La implementación de DES (`security::des`) es didáctica y en Rust seguro, pero
no está endurecida contra ataques de canal lateral ni sustituye a una biblioteca
criptográfica revisada. Las pruebas cubren vectores FIPS 81 de DES, X9.9 con
IV = 0 y un vector CBC interno con IV distinto de cero; este último valida el
encadenamiento, no es una variante del contrato X9.9. La cobertura del mensaje
es la del simulador, no una
normalización bancaria completa. La comparación del MAC recorre siempre los 8
bytes y acumula las diferencias, sin cortar en el primer byte distinto; eso
reduce el canal temporal de la comparación, pero no elimina otros canales
laterales. El POS y el switch comparten las mismas dos llaves fijas, así
que la rotación y la firma de respuestas demuestran el flujo, no una
autenticación real entre entidades. No uses este material ni este MAC para
proteger transacciones reales.

El modo SQLite tampoco convierte el simulador en un sistema de pagos seguro:
la base y el transporte TCP no añaden cifrado TLS ni un HSM real. El catálogo
sintético guarda PAN en `cards.pan`; la tabla de autorizaciones no guarda columnas
de PAN ni Track 2, solo una huella SHA-256 para idempotencia durable. Esa huella
no es anonimización ni una protección criptográfica; usa solo datos sintéticos.

## Limitaciones conocidas

- El pool arranca con `DEFAULT_WORKERS = 4` y la cola con
  `DEFAULT_QUEUE_CAPACITY = 16`; ambos se pueden cambiar con `--workers` y
  `--queue-capacity`. Si la cola se llena, el `accept` deja de aceptar hasta que
  un worker quede libre. No hay un límite de conexiones por cliente.
- El apagado espera a las conexiones activas; un cliente conectado y callado
  puede retrasarlo hasta el timeout de lectura (60 s por defecto, configurable
  con `--read-timeout-ms`). Las conexiones que aún están en la cola se
  descartan al apagar.
- Es un simulador: no hay HSM hardware, gestión real de secretos ni reglas de
  una red real. El cálculo del MAC sí sigue ANSI X9.9 (CBC-MAC de DES), pero el
  DES es didáctico y no está endurecido, las llaves son fijas y la cobertura del
  mensaje es la del perfil. El switch valida el MAC de las compras y firma las
  respuestas de peticiones autenticadas.
- `ReplayGuard` vive en memoria y se pierde al reiniciar. Con `--db`, la tabla
  de autorizaciones añade idempotencia durable para la identidad financiera y
  su huella; no es un registro de replay general ni coordina varios switches.
- La persistencia del estado administrativo escribe un temporal, hace
  `sync_all`, lo renombra y sincroniza el directorio padre en Unix. Si esa
  última sincronización falla, el archivo nuevo ya es visible y el switch
  conserva el estado nuevo con un aviso; un corte de energía en ese caso aún
  puede perder la última rotación. Fuera de Unix no se sincroniza el
  directorio. No es un mecanismo de persistencia de producción y no guarda el
  registro de replay. El estado del `164` y su confirmación pendiente se guardan
  antes de escribir el `0810`; si se pierde esa respuesta, un reintento exacto se
  recupera con la llave anterior incluso tras reiniciar el proceso, siempre que
  el guardado posterior al `164` haya tenido éxito. El pendiente es sólo el
  último `164` por terminal y prefijo: un `161` nuevo que solape esas ranuras lo
  descarta, y no sustituye una deduplicación persistente general. La huella usa
  FNV-1a de 128 bits: reconoce el mensaje, pero no resiste colisiones
  deliberadas ni autentica el archivo; la autenticación real es el MAC.
- El almacén de llaves acepta hasta 1.024 terminales (`MAX_TERMINALS`). Las
  existentes siguen operando cuando el cupo está lleno, pero crear una nueva
  partición falla con un error explícito y el archivo de estado se rechaza al
  arrancar si excede el límite.

## Licencia

Doble licencia, elige la que prefieras:

- [MIT](LICENSE-MIT)
- [Apache-2.0](LICENSE-APACHE)
