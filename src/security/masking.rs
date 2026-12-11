//! Enmascarado de campos para logs.

/// Campos que pueden mostrarse en claro en un log. Todo lo demás se oculta:
/// es más seguro mantener una lista de campos seguros que una de campos
/// sensibles, porque un campo nuevo no se imprime por defecto.
const SAFE_FIELDS: &[u8] = &[3, 4, 7, 11, 12, 13, 17, 37, 38, 39, 41, 42, 49, 70, 124];

/// Devuelve un valor seguro para logs: los campos de `SAFE_FIELDS` se muestran
/// tal cual y el resto se sustituye por asteriscos. El campo 35 (track 2), el
/// PIN block y el MAC quedan ocultos por completo, incluida la parte detrás de `=`.
///
/// # Alcance
///
/// Es sólo una ayuda de presentación, no cifrado ni control de acceso:
/// [`Message::field`](crate::Message::field) sigue devolviendo el valor real.
/// El enmascarado automático cubre [`Debug`](std::fmt::Debug)/
/// [`Display`](std::fmt::Display) de [`Message`](crate::Message), no cualquier
/// uso del mensaje. Para mensajes nuevos, configura el enmascarado mediante
/// [`FieldSpec::with_sensitivity`](crate::FieldSpec::with_sensitivity), ya que
/// esta función no conoce el perfil usado por el mensaje.
#[deprecated(
    since = "0.1.0",
    note = "usa la sensibilidad del FieldSpec; esta función no conoce el perfil"
)]
pub fn mask_field(field: u8, value: &str) -> String {
    if SAFE_FIELDS.contains(&field) {
        value.to_string()
    } else {
        "*".repeat(value.chars().count())
    }
}

#[cfg(test)]
#[allow(deprecated)]
mod tests {
    use super::mask_field;

    #[test]
    fn mask_uses_an_allow_list() {
        let track = "4111111111111111=25122001123456789000";
        assert_eq!(mask_field(35, track), "*".repeat(track.len()));
        assert_eq!(mask_field(52, "DEADBEEF"), "********");
        assert_eq!(mask_field(128, "A1B2C3D4E5F60718"), "****************");
        assert_eq!(mask_field(32, "00000000123"), "***********");
        assert_eq!(mask_field(43, "COMERCIO PRUEBA"), "***************");

        assert_eq!(mask_field(4, "000000010000"), "000000010000");
        assert_eq!(mask_field(39, "00"), "00");
    }
}
