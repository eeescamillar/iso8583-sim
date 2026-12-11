//! Tabla estática de campos del simulador.

use super::types::{FieldSpec, Kind, Length, Sensitivity};

/// Marca un campo como visible en logs.
///
/// La lista es una allow-list: todo campo que no pase por aquí queda
/// [`Sensitivity::Masked`] por defecto.
const fn plain(spec: FieldSpec) -> FieldSpec {
    spec.with_sensitivity(Sensitivity::Plain)
}

/// Campos del perfil por defecto del simulador.
///
/// Una tabla `const` evita construirla en cada arranque; `Profile::simulator`
/// la copia a su mapa cuando alguien pide un perfil propio.
pub(crate) const SIMULATOR_FIELDS: &[(u8, FieldSpec)] = &[
    (3, plain(FieldSpec::new(Kind::N, Length::Fixed(6)))), // código de proceso
    (4, plain(FieldSpec::new(Kind::N, Length::Fixed(12)))), // monto
    (7, plain(FieldSpec::new(Kind::N, Length::Fixed(10)))), // fecha/hora
    (11, plain(FieldSpec::new(Kind::N, Length::Fixed(6)))), // STAN
    (12, plain(FieldSpec::new(Kind::N, Length::Fixed(6)))), // hora local
    (13, plain(FieldSpec::new(Kind::N, Length::Fixed(4)))), // fecha local
    (17, plain(FieldSpec::new(Kind::N, Length::Fixed(4)))), // fecha de captura
    (22, FieldSpec::new(Kind::N, Length::Fixed(3))),       // modo de entrada
    (25, FieldSpec::new(Kind::N, Length::Fixed(2))),       // condición POS
    (32, FieldSpec::new(Kind::N, Length::LlVar(11))),      // institución adquirente
    (35, FieldSpec::new(Kind::Z, Length::LlVar(37))),      // track 2
    (37, plain(FieldSpec::new(Kind::AN, Length::Fixed(12)))), // RRN
    (38, plain(FieldSpec::new(Kind::AN, Length::Fixed(6)))), // autorización
    (39, plain(FieldSpec::new(Kind::AN, Length::Fixed(2)))), // respuesta
    (
        41,
        plain(FieldSpec::with_min_len(Kind::ANS, Length::Fixed(16), 8)),
    ), // terminal
    (42, plain(FieldSpec::new(Kind::ANS, Length::Fixed(15)))), // comercio
    (43, FieldSpec::new(Kind::ANS, Length::Fixed(40))),    // nombre/localización
    (48, FieldSpec::new(Kind::ANS, Length::LllVar(47))),   // datos privados
    (49, plain(FieldSpec::new(Kind::N, Length::Fixed(3)))), // moneda
    (52, FieldSpec::new(Kind::AN, Length::Fixed(16))),     // PIN block
    (53, FieldSpec::new(Kind::N, Length::Fixed(16))),      // control de seguridad
    (58, FieldSpec::new(Kind::ANS, Length::Fixed(11))),    // datos privados
    (60, FieldSpec::new(Kind::ANS, Length::LllVar(16))),   // datos terminal
    (61, FieldSpec::new(Kind::ANS, Length::LllVar(19))),   // emisor/categoría
    (63, FieldSpec::new(Kind::ANS, Length::LllVar(977))),  // adicionales/tokens
    (64, FieldSpec::new(Kind::Hex, Length::Fixed(16))),    // MAC primario
    (70, plain(FieldSpec::new(Kind::N, Length::Fixed(3)))), // gestión de red
    (90, FieldSpec::new(Kind::N, Length::Fixed(42))),      // datos originales
    (95, FieldSpec::new(Kind::N, Length::Fixed(42))),      // montos de reemplazo
    (100, FieldSpec::new(Kind::N, Length::LlVar(11))),     // institución receptora
    (120, FieldSpec::new(Kind::ANS, Length::LllVar(6))),   // gestión de llaves
    (123, FieldSpec::new(Kind::ANS, Length::LllVar(553))), // CSM de Network Management
    (124, plain(FieldSpec::new(Kind::ANS, Length::LllVar(9)))), // batch/shift
    (125, FieldSpec::new(Kind::ANS, Length::LllVar(267))), // settlement
    (126, FieldSpec::new(Kind::ANS, Length::LllVar(998))), // datos privados
    (128, FieldSpec::new(Kind::Hex, Length::Fixed(16))),   // MAC
];

/// Especificación de un campo del perfil por defecto. `None` significa
/// "campo desconocido".
///
/// La tabla está ordenada, así que la búsqueda es binaria; para un perfil
/// propio usa [`Profile::spec`](super::Profile::spec).
pub fn spec(field: u8) -> Option<FieldSpec> {
    SIMULATOR_FIELDS
        .binary_search_by_key(&field, |(number, _)| *number)
        .ok()
        .map(|index| SIMULATOR_FIELDS[index].1)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spec_knows_the_table() {
        assert_eq!(
            spec(3),
            Some(plain(FieldSpec::new(Kind::N, Length::Fixed(6))))
        );
        assert_eq!(spec(32), Some(FieldSpec::new(Kind::N, Length::LlVar(11))));
        assert_eq!(spec(2), None); // sin información de ese campo
        assert_eq!(
            spec(70),
            Some(plain(FieldSpec::new(Kind::N, Length::Fixed(3))))
        );
        assert_eq!(spec(35), Some(FieldSpec::new(Kind::Z, Length::LlVar(37))));
        assert_eq!(
            spec(63),
            Some(FieldSpec::new(Kind::ANS, Length::LllVar(977)))
        );
        assert_eq!(
            spec(128),
            Some(FieldSpec::new(Kind::Hex, Length::Fixed(16)))
        );
        assert_eq!(spec(200), None);
    }

    #[test]
    fn spec_knows_the_private_fields() {
        for (field, kind, length) in [
            (48, Kind::ANS, Length::LllVar(47)),
            (52, Kind::AN, Length::Fixed(16)),
            (58, Kind::ANS, Length::Fixed(11)),
            (125, Kind::ANS, Length::LllVar(267)),
            (126, Kind::ANS, Length::LllVar(998)),
        ] {
            assert_eq!(
                spec(field),
                Some(FieldSpec::new(kind, length)),
                "field {field}"
            );
        }
    }

    #[test]
    fn field_41_minimum_width_lives_in_the_spec() {
        assert_eq!(spec(41).unwrap().min_len(), 8);
        assert_eq!(spec(42).unwrap().min_len(), 0);
    }

    #[test]
    fn table_is_sorted_and_has_no_duplicates() {
        // `spec` usa búsqueda binaria y `Profile::simulator` construye un
        // mapa: ambos asumen que cada campo aparece una sola vez y en orden.
        for pair in SIMULATOR_FIELDS.windows(2) {
            assert!(
                pair[0].0 < pair[1].0,
                "campos desordenados o repetidos: {} y {}",
                pair[0].0,
                pair[1].0
            );
        }
    }

    #[test]
    fn table_lengths_fit_their_prefix() {
        for field in 0..=u8::MAX {
            if let Some(spec) = spec(field) {
                match spec.length() {
                    Length::LlVar(max) => assert!(max <= 99, "field {field}: LlVar({max})"),
                    Length::LllVar(max) => assert!(max <= 999, "field {field}: LllVar({max})"),
                    Length::Fixed(_) => {}
                }
            }
        }
    }
}
