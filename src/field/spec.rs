//! Tabla estática de campos del simulador.

use super::types::{FieldSpec, Kind, Length};

/// Tabla estática del simulador. `None` significa "campo desconocido".
pub fn spec(field: u8) -> Option<FieldSpec> {
    use Kind::{AN, ANS, Hex, N, Z};
    use Length::{Fixed, LlVar, LllVar};

    match field {
        3 => Some(FieldSpec::new(N, Fixed(6))),   // código de proceso
        4 => Some(FieldSpec::new(N, Fixed(12))),  // monto
        7 => Some(FieldSpec::new(N, Fixed(10))),  // fecha/hora
        11 => Some(FieldSpec::new(N, Fixed(6))),  // STAN
        12 => Some(FieldSpec::new(N, Fixed(6))),  // hora local
        13 => Some(FieldSpec::new(N, Fixed(4))),  // fecha local
        17 => Some(FieldSpec::new(N, Fixed(4))),  // fecha de captura
        22 => Some(FieldSpec::new(N, Fixed(3))),  // modo de entrada
        25 => Some(FieldSpec::new(N, Fixed(2))),  // condición POS
        32 => Some(FieldSpec::new(N, LlVar(11))), // institución adquirente
        35 => Some(FieldSpec::new(Z, LlVar(37))), // track 2
        37 => Some(FieldSpec::new(AN, Fixed(12))), // RRN
        38 => Some(FieldSpec::new(AN, Fixed(6))), // autorización
        39 => Some(FieldSpec::new(AN, Fixed(2))), // respuesta
        41 => Some(FieldSpec::with_min_len(ANS, Fixed(16), 8)), // terminal
        42 => Some(FieldSpec::new(ANS, Fixed(15))), // comercio
        43 => Some(FieldSpec::new(ANS, Fixed(40))), // nombre/localización
        48 => Some(FieldSpec::new(ANS, LllVar(47))), // datos privados (máximo del perfil)
        49 => Some(FieldSpec::new(N, Fixed(3))),  // moneda
        52 => Some(FieldSpec::new(AN, Fixed(16))), // PIN block
        53 => Some(FieldSpec::new(N, Fixed(16))), // control de seguridad
        58 => Some(FieldSpec::new(ANS, Fixed(11))), // datos privados
        60 => Some(FieldSpec::new(ANS, LllVar(16))), // datos terminal
        61 => Some(FieldSpec::new(ANS, LllVar(19))), // emisor/categoría
        63 => Some(FieldSpec::new(ANS, LllVar(977))), // datos adicionales/tokens
        64 => Some(FieldSpec::new(Hex, Fixed(16))), // MAC primario
        70 => Some(FieldSpec::new(N, Fixed(3))),  // gestión de red
        90 => Some(FieldSpec::new(N, Fixed(42))), // datos originales
        95 => Some(FieldSpec::new(N, Fixed(42))), // montos de reemplazo
        100 => Some(FieldSpec::new(N, LlVar(11))), // institución receptora
        120 => Some(FieldSpec::new(ANS, LllVar(6))), // gestión de llaves
        123 => Some(FieldSpec::new(ANS, LllVar(168))), // invoice/settlement
        124 => Some(FieldSpec::new(ANS, LllVar(9))), // batch/shift
        125 => Some(FieldSpec::new(ANS, LllVar(267))), // settlement
        126 => Some(FieldSpec::new(ANS, LllVar(998))), // datos privados
        128 => Some(FieldSpec::new(Hex, Fixed(16))), // MAC
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spec_knows_the_table() {
        assert_eq!(spec(3), Some(FieldSpec::new(Kind::N, Length::Fixed(6))));
        assert_eq!(spec(32), Some(FieldSpec::new(Kind::N, Length::LlVar(11))));
        assert_eq!(spec(2), None); // sin información de ese campo
        assert_eq!(spec(70), Some(FieldSpec::new(Kind::N, Length::Fixed(3))));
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
        assert_eq!(spec(41).unwrap().min_len, 8);
        assert_eq!(spec(42).unwrap().min_len, 0);
    }

    #[test]
    fn table_lengths_fit_their_prefix() {
        for field in 0..=u8::MAX {
            if let Some(spec) = spec(field) {
                match spec.length {
                    Length::LlVar(max) => assert!(max <= 99, "field {field}: LlVar({max})"),
                    Length::LllVar(max) => assert!(max <= 999, "field {field}: LllVar({max})"),
                    Length::Fixed(_) => {}
                }
            }
        }
    }
}
