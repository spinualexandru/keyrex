//! KeyRex library
//!
//! This library provides the core functionality for the KeyRex vault system.
//! It is primarily used by the keyrex binary, but can also be used as a library
//! for testing and integration purposes.

pub mod backup;
pub mod camera;
pub mod cli;
pub mod clipboard;
pub mod commands;
pub mod completions;
pub mod config;
pub mod crypto;
pub mod generator;
pub mod logging;
pub mod otp;
pub mod output;
pub mod qr;
pub mod security;
pub mod session;
mod storage;
pub mod unlocked;
pub mod updates;
pub mod vault;
pub mod viewfinder;

// Test utilities should only be available in test mode
#[cfg(test)]
pub mod test_utils;
