//! Capa de infraestructura: catálogo financiero sobre SQLite.
//!
//! Esta capa es independiente de las reglas del switch: `server/` puede depender
//! de ella como composition root para abrir SQLite y construir el adaptador
//! `PurchaseLedger`, pero no debe contener SQL. Los repositorios y el adaptador
//! son la única ruta al SQL; `authorization.rs`, `validation.rs` y `mac_keys.rs`
//! no contienen SQL directo ni dependen de este módulo.
pub mod database;
