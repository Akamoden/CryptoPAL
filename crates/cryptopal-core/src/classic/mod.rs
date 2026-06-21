//! Hand-rolled classical cryptanalysis.

pub mod ecb_detect;
pub mod frequency;
pub mod xor;

pub use ecb_detect::{detect_ecb, duplicate_block_offsets, EcbDetection};
pub use frequency::{
    crack_repeating_key_xor, crack_with_key_size, hamming_distance, normalized_edit_distance,
    score_key_sizes, KeySizeScore, RepeatingKeyResult,
};
pub use xor::{
    english_score, xor_apply, xor_brute, xor_search, XorBruteHit, XorKeyCandidate,
};