mod decoder;

pub use decoder::parse_cose_key;
pub(crate) use decoder::{decode_bounded_cbor, integer, split_first_item};

#[cfg(test)]
mod decoder_tests;
