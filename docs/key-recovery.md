# Recuperación de un `164` perdido

Diseño del protocolo de reintento para la verificación `164` de la secuencia
`161`–`164`. La recuperación en memoria y la persistencia durable del pendiente
están implementadas; el formato del archivo de estado pasa a `v2` y acepta `v1`
sin pendientes.

## Problema

Hoy el `164` que pasa de `NewKeyReceived` a `Completed` avanza la generación MAC
y se persiste antes de escribir la respuesta en el socket. Si la respuesta se
pierde (cierre del cliente, timeout de escritura, error de red), el switch ya
instaló la llave nueva, pero el terminal no lo sabe y sigue con la anterior.

El reintento del mismo `164` no es idempotente:

- **`0101` (outbound).** El POS firma el reintento con la llave vieja porque sólo
  activa `SIMKEY02` después de verificar la respuesta del `164`. El switch, en
  cambio, ya verifica con la generación nueva y firma la respuesta con esa misma
  generación nueva. El POS no puede verificar la respuesta.
- **`0102` (inbound).** El switch espera la llave nueva en el reintento, pero el
  POS todavía firma con la vieja. El reintento se rechaza con `39 = 30` y la
  respuesta tampoco sirve para confirmar la rotación.
- **`0103` (compuesta).** Mezcla ambos casos: la petición se verifica con
  outbound y la respuesta se firma con inbound; si inbound ya rotó, el POS no
  puede verificarla.

Reordenar la persistencia no arregla esto: el problema no es *cuándo* se guarda
la generación, sino que, una vez avanzada, se pierde la información necesaria
para contestar al reintento. La respuesta tiene que ser repetible con la llave
anterior y la generación no puede avanzar dos veces.

## Objetivo

- Un reintento exacto del `164` completado devuelve `39 = 00` y una respuesta
  firmada con la llave anterior a la rotación.
- El reintento no vuelve a avanzar la generación.
- Un `164` distinto mientras hay una confirmación pendiente se rechaza sin
  destruir el estado pendiente.
- No cambian `0200`, el perfil ISO, DES/X9.9, la administración de llaves ni la
  CLI.

## Estado pendiente

Añadir a `TerminalState` un mapa de confirmaciones pendientes, indexado por el
prefijo de P-53 que usó el `164` (`0101`, `0102` o `0103`):

```text
PendingCompletion {
    fingerprint,                 // contenido del 164 sin los valores MAC
    old_generations: BTreeMap<String, u8>, // generación previa por ranura MAC
}
```

`old_generations` guarda la generación que había antes de completar: por
ejemplo, `0101 -> 0`, `0102 -> 0` para un `0103`. `fingerprint` identifica el
mensaje que produjo la confirmación; lo implementa el módulo
`switch::fingerprint`, compartido con el registro anti-replay (MTI y campos;
P-64/S-128 cuentan por presencia, no por valor).

Sólo se crean pendientes para ranuras MAC (`01xx`). Una rotación PIN (`00xx`)
no cambia la llave MAC y su reintento ya es idempotente.

El mapa tiene como máximo una entrada por prefijo y terminal, así que el
crecimiento está acotado por `MAX_TERMINALS` y los tres prefijos posibles.

## Reglas

### `164` que completa la rotación

1. Se validan los campos y el MAC como hoy.
2. Se captura la generación previa de las ranuras objetivo.
3. Se pasa a `Completed` y se avanza la generación una sola vez.
4. Se registra `PendingCompletion` con la generación previa y el fingerprint.
5. La respuesta se firma con la llave previa (comportamiento actual).

### Reintento exacto con pendiente

Se reconoce por terminal, prefijo de P-53 y fingerprint.

1. Se trabaja sobre una **vista rebobinada** del `KeyStore`: una copia en la que
   las generaciones de las ranuras pendientes vuelven a `old_generations`.
2. Se ejecuta la validación normal contra esa vista. El estado es `Completed`,
   así que la transición acepta el `164` y no incrementa nada.
3. La respuesta se construye y se firma con la llave de la vista, es decir, con
   la anterior.
4. Si el MAC no verifica con la llave anterior, se repite la validación contra el
   estado real: el terminal pudo recibir la confirmación y estar firmando ya con
   la llave nueva. El estado también es `Completed`, así que tampoco avanza.
5. La vista se descarta. El `KeyStore` real no cambia y el pendiente sigue vivo
   para admitir más reintentos.

La respuesta es determinista: `0810`, `39 = 00`, eco de P-53/P-120 y MAC con la
llave que autenticó la petición. No hace falta cachear el mensaje completo.

### Reintento con contenido distinto

Si hay un pendiente para el mismo terminal y prefijo pero el fingerprint no
coincide, se responde `39 = 30` sin tocar el pendiente ni marcar la ranura como
`Rejected`. Para iniciar otra rotación hace falta un `161` nuevo.

### Qué limpia el pendiente

Un `161` válido para ranuras que se solapan. Antes de aplicar la nueva solicitud
se eliminan los pendientes afectados (`0103` limpia `0101`/`0102`/`0103`; `0101`
limpia `0101` y `0103`; `0102` limpia `0102` y `0103`). Así una rotación nueva
nunca queda ambigua con un `164` viejo. La limpieza también se persiste con el
nuevo estado.

Un `161` inválido no limpia nada: la limpieza ocurre sólo si la transición se
confirma. El resto de mensajes no toca el pendiente; sigue acotado y un `164`
retirado no afecta a compras ni a la gestión de red.

### Llave del reintento

El reintento puede venir firmado con la llave anterior o con la nueva; se prueba
primero la anterior. La llave anterior cubre al POS que todavía no recibió la
confirmación; la nueva cubre al terminal que ya la procesó y repite el `164`. En
ambos casos la generación no avanza otra vez y la respuesta se firma con la llave
que autenticó la petición.

Con `MacKeyManagementPolicy::Disabled` no se verifica ni se firma MAC, igual que
hoy. La recuperación no cambia esa política.

## Persistencia

### Formato v2 (implementado)

El pendiente vive dentro de `KeyStore`, así que un fallo de `save` lo revierte
junto con la generación: `persist` restaura la copia previa completa. Además se
serializa con el mismo `rename` atómico que las ranuras, de modo que un reinicio
entre el `164` y su respuesta conserva la información necesaria para contestar el
reintento.

La cabecera es `iso8583-sim key state v2`. Las filas de ranura no cambian; se
añade una fila por confirmación pendiente:

```text
pending <terminal-hex> <prefijo> <slot=generación,...> <huella-hex-32>
```

- El terminal se codifica en hexadecimal como en las demás filas.
- El prefijo es `0101`, `0102` o `0103`.
- Las generaciones previas se listan separadas por comas y en orden de ranura:
  `0101=0` o `0101=0,0102=1`.
- La huella es FNV-1a de 128 bits sobre la huella canónica del `164` (MTI y
  campos; P-64/S-128 por presencia, no por valor). Cubre todos los campos no MAC,
  incluidos P-120 y P-123: evita guardar sus valores en claro, no que participen
  en la identidad. No es criptográfica, no resiste colisiones deliberadas y no
  autentica el archivo; el MAC del reintento se sigue verificando con la llave
  anterior.

Al cargar:

- Se acepta `v1`; sus filas de ranura se leen igual, pero una fila `pending` en
  un archivo `v1` se rechaza. El siguiente guardado reescribe el archivo como
  `v2`.
- El terminal debe cumplir la identidad de P-41 y el prefijo debe ser una ranura
  MAC conocida.
- El conjunto de ranuras del pendiente debe ser exactamente el que corresponde
  al prefijo: `0101`, `0102` o ambas para `0103`.
- Cada ranura debe estar en `Completed` y su generación actual debe ser la previa
  o la inmediatamente posterior. Así un archivo manipulado no puede rebobinar
  una rotación arbitraria.
- No se admiten prefijos duplicados para el mismo terminal.

El pendiente cargado se compara por huella; el creado en memoria conserva la
huella exacta. En ambos casos el MAC se verifica contra la llave rebobinada, por
lo que una colisión de la huella sin un MAC válido no aprueba el reintento.

### Alcance

El formato v2 sólo aporta recuperación si el archivo se guarda después del `164`.
El flujo administrativo actual llama a `persist` antes de escribir el `0810`; si
`save` falla, se restaura la copia previa del `KeyStore` y el cliente recibe un
rechazo, así que no queda una rotación persistida sin su pendiente. El rollback
es atómico porque el pendiente forma parte del `KeyStore`. Persiste un solo
pendiente por terminal y prefijo: un `161` nuevo que solape ranuras lo descarta.
No se guarda el registro anti-replay: un reintento sigue dependiendo de que el
guard de proceso lo permita.

## Puntos de implementación

- `administrative/key_management.rs`: `PendingCompletion`, registro, búsqueda,
  conflicto y limpieza. La rama `KeyVerification` de `transition` registra el
  pendiente al pasar de `NewKeyReceived` a `Completed`, capturando antes la
  generación previa. `PendingConflict` se traduce a `39 = 30`.
- `authorization.rs`: detectar el reintento exacto antes de elegir llaves,
  ejecutar sobre la vista rebobinada, caer al estado real si el MAC sólo
  verifica con la llave nueva y no confirmar ninguna de las dos vistas.
- `fingerprint.rs`: huella compartida por `replay.rs` y el pendiente del `164`.
- `persistence.rs`: fila `pending`, cabecera `v2`, lectura de `v1` y validación
  de la coherencia entre pendiente, estado y generación al cargar.

## Pruebas

Unitarias:

- `164` perdido y reintento exacto en `0101`, `0102` y `0103`: `39 = 00`,
  respuesta verificable con la llave anterior y generación sin segundo avance.
- Dos o más reintentos exactos: la generación sigue igual.
- Reintento con otro P-120 o distinto contenido: `39 = 30` y pendiente intacto.
- Reintento firmado con la llave nueva en `0101`, `0102` y `0103`: `39 = 00`,
  firmado con la generación instalada y sin doble avance.
- Reintento exacto con MAC inválido: `39 = 30`, sin respuesta firmada y con el
  pendiente intacto para un reintento válido posterior.
- `161` nuevo que solapa ranuras: limpia el pendiente (prueba unitaria).
- Compra posterior: usa la llave nueva con normalidad.
- Fallo de `save` tras completar: revierte generación y pendiente.
- Persistencia: ida y vuelta de ranuras más pendiente, `v1` sin pendientes se
  acepta y migra a `v2`, `v1` con filas `pending` se rechaza, y las filas
  malformadas o incoherentes con el estado se rechazan.

Integración:

- Servidor TCP real: `161 → 162 → 164` sobre `0103`; se envían dos copias
  seguidas del mismo `164` por la misma conexión y se descarta la primera
  respuesta. La segunda copia debe devolver `00`, verificar con la llave vieja y
  no avanzar dos veces; una compra posterior con la llave nueva debe aprobarse.
- Reinicio con `164` perdido en `0101`, `0102` y `0103`: se completa la
  rotación, se apaga el servidor sin que el cliente procese la respuesta, se
  arranca de nuevo desde el archivo y el mismo `164` devuelve `00` firmado con la
  llave anterior. La compra posterior usa la generación instalada; en `0101` y
  `0103` la llave vieja deja de autenticar compras y en `0102` deja de autenticar
  la administración inbound, mientras outbound sigue en la inicial.

## Decisiones

1. Fingerprint estricto: todos los campos no MAC. Un reintento real reenvía el
   mismo mensaje.
2. Limpieza sólo con un `161` nuevo que solape ranuras. El resto de mensajes no
   toca el pendiente.
3. Se aceptan las llaves anterior y nueva en el reintento; se prueba primero la
   anterior.
4. El pendiente se persiste junto con la generación en el formato `v2`; `v1` se
   acepta sin pendientes y se migra al siguiente guardado.
5. La huella persistida es FNV-1a de 128 bits: compacta, no criptográfica y sin
   pretensión de resistir colisiones deliberadas. El MAC sigue siendo la
   autenticación; sustituirla por SHA-256 truncado queda como mejora opcional si
   se acepta una dependencia nueva.

## Fuera de alcance

- Cambiar el orden de `persist` o el punto de commit.
- Sustituir DES/X9.9 o el HSM simulado.
- Persistir el registro anti-replay.
- Fragmentar el mutex global o añadir concurrencia nueva.
- Añadir campos ISO o cambiar el perfil.
