//! Pruebas de la capa de base de datos: migraciones, restricciones y repositorios.
//!
//! Este archivo se mantiene como agregador. Los módulos de prueba viven bajo
//! `tests/` y solo se exponen aquí los helpers compartidos que consumen.

mod authorization;
mod catalog;
mod migrations;
mod support;

pub(crate) use support::{
    TestAuthRow, account_available, apply_v1_only, assert_same_purchase_result,
    base_purchase_request, cleanup_temp_db, count_rows, insert_authorization,
    insert_legacy_seed_v1, insert_v2_prereqs, prepare_pre_v3_authorization, raw_conn_with_fk,
    seed_issuer, seed_merchant, seed_purchase_catalog, seeded_purchase_pair, temp_db, temp_db_path,
};
