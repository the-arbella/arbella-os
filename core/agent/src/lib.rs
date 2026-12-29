//! agent：以 root 运行在每台笔记本上，拉取、验证并应用设置包。
#![forbid(unsafe_code)]

pub mod apply;
pub mod apply_worker;
pub mod backoff;
pub mod chrome_sysext;
pub mod client;
pub mod config;
pub mod credential;
pub mod deb_apps;
pub mod diag;
pub mod disk_reserve;
pub mod erase;
pub mod fetch;
pub mod homes;
pub mod hw;
pub mod i18n;
pub mod ident;
pub mod inbox;
pub mod integrity;
pub mod jobs;
pub mod join;
pub mod kiosk_session;
pub mod kiosk_window;
pub mod login_queue;
pub mod luks;
pub mod protocol_check;
pub mod push;
pub mod quiet;
pub mod removal;
pub mod report;
pub mod reset;
pub mod run;
pub mod runner;
pub mod safefs;
pub mod school;
pub mod school_cmd;
pub mod scripts;
pub mod secureboot;
pub mod shim_predict;
pub mod signin_handoff;
pub mod state;
pub mod status;
pub mod support;
pub mod sync;
pub mod sysext;
pub mod syslog;
pub mod system;
#[cfg(test)]
pub mod testutil;
pub mod tpm;
pub mod upload;
pub mod user_layer;

pub use apply::{Applier, ApplyContext, NullApplier, Phase, RecordingApplier};
pub use config::AgentConfig;
pub use run::{apply_local, apply_local_with, once, run, run_with_wake};
pub use state::State;
