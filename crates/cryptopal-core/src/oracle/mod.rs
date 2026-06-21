//! Block oracle attacks for Cryptopals Sets 2–3.

pub mod ecb;
pub mod lab;
pub mod padding;

pub use ecb::ecb_byte_at_a_time_decrypt;
pub use lab::{CbcPaddingLabOracle, EcbLabOracle};
pub use padding::cbc_padding_oracle_decrypt;
