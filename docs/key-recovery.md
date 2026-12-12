# Recuperación de un `164` perdido

Diseño del protocolo de reintento para la verificación `164` de la secuencia
`161`–`164`. La fase en memoria está implementada; la persistencia del pendiente
sigue siendo una fase posterior.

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

Propuesta inicial: un `161` válido para ranuras que se solapan. Antes de aplicar
la nueva solicitud se eliminan los pendientes afectados (`0103` limpia
`0101`/`0102`/`0103`; `0101` limpia `0101` y `0103`; `0102` limpia `0102` y
`0103`). Así una rotación nueva nunca queda ambigua con un `164` viejo.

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

### Fase A: sólo memoria (implementada)

El pendiente vive dentro de `KeyStore`, así que un fallo de `save` ya lo revierte
junto con la generación: `persist` restaura la copia previa completa. Un reinicio
del proceso, en cambio, lo pierde. Esta fase cubre la pérdida de respuesta con
el servidor vivo, que es el caso que hoy rompe el POS.

### Fase B: pendiente durable

Si se quiere sobrevivir a un reinicio entre el `164` y su respuesta:

- Subir la cabecera del archivo de estado a `v2`; al leer, aceptar `v1` sin
  pendientes.
- Añadir una fila de pendiente con terminal, prefijo, generaciones previas y un
  fingerprint estable.
- No guardar P-120 ni P-123: el fingerprint debe ser un hash no secreto o cubrir
  sólo los campos que identifican la operación.
- Al cargar, exigir que el pendiente apunte a ranuras MAC en estado `Completed`;
  si no, rechazar el archivo.
- El rollback de `save` sigue siendo atómico porque el pendiente forma parte del
  `KeyStore`.

Esta fase es un cambio de formato y va después de validar el protocolo en
memoria.

## Puntos de implementación

- `administrative/key_management.rs`: `PendingCompletion`, registro, búsqueda,
  conflicto y limpieza. La rama `KeyVerification` de `transition` registra el
  pendiente al pasar de `NewKeyReceived` a `Completed`, capturando antes la
  generación previa. `PendingConflict` se traduce a `39 = 30`.
- `authorization.rs`: detectar el reintento exacto antes de elegir llaves,
  ejecutar sobre la vista rebobinada, caer al estado real si el MAC sólo
  verifica con la llave nueva y no confirmar ninguna de las dos vistas.
- `fingerprint.rs`: huella compartida por `replay.rs` y el pendiente del `164`.
- `persistence.rs` (fase B): fila nueva, cabecera `v2` y validación al cargar.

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

Integración:

- Servidor TCP real: `161 → 162 → 164` sobre `0103`; se envían dos copias
  seguidas del mismo `164` por la misma conexión y se descarta la primera
  respuesta. La segunda copia debe devolver `00`, verificar con la llave vieja y
  no avanzar dos veces; una compra posterior con la llave nueva debe aprobarse.
- Fase B: guardar, recrear el servidor desde el archivo y repetir el reintento
  perdido.

## Decisiones

1. Fingerprint estricto: todos los campos no MAC. Un reintento real reenvía el
   mismo mensaje.
2. Limpieza sólo con un `161` nuevo que solape ranuras. El resto de mensajes no
   toca el pendiente.
3. Se aceptan las llaves anterior y nueva en el reintento; se prueba primero la
   anterior.
4. El pendiente se persiste en la fase B, no en esta fase.

## Fuera de alcance

- Cambiar el orden de `persist` o el punto de commit.
- Sustituir DES/X9.9 o el HSM simulado.
- Persistir el registro anti-replay.
- Fragmentar el mutex global o añadir concurrencia nueva.
- Añadir campos ISO o cambiar el perfil.
