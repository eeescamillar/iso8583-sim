//! Utilidades compartidas por los binarios de ejemplo.

/// Devuelve el valor que sigue a `name` en la línea de argumentos.
pub fn flag_value(args: &[String], name: &str) -> Option<String> {
    let pos = args.iter().position(|arg| arg == name)?;
    args.get(pos + 1).cloned()
}
