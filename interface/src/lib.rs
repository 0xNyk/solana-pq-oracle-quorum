#![cfg_attr(any(target_os = "solana", target_arch = "bpf"), no_std)]

pub mod error;
pub mod instruction;
pub mod state;
pub mod wots;
