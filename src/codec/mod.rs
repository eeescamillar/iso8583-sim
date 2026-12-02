//! Codec del wire: encoder, decoder y bitmap.

mod bitmap;
mod decoder;
mod encoder;

pub(crate) use bitmap::{decode_bitmap, encode_bitmap};
pub(crate) use decoder::decode_field;
pub(crate) use encoder::{canonical, encode_field};
