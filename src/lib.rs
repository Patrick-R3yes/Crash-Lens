//! CrashLens: read Windows blue screen (bug check) crash dumps and explain them.

pub mod analysis;
pub mod app;
pub mod bugcheck;
pub mod dump;
pub mod export;
pub mod fileinfo;
pub mod fixes;
pub mod record;
pub mod synth;
