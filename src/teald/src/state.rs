// SPDX-License-Identifier: MIT
/*
 * TEAL Daemon (teald)
 *
 * Copyright (c) 2026 Toshiyuki Igarashi
 */

use crate::types::{AppState, FastState, SlowState, TealDeviceState};
use std::collections::HashMap;
use std::sync::{Arc, OnceLock}; // ArcとOnceLockはstdでOK
use tokio::sync::Mutex; // types.rsを参照

pub static APP_STATE: OnceLock<Arc<Mutex<AppState>>> = OnceLock::new();

pub fn set_app_state(state: Arc<Mutex<AppState>>) {
    APP_STATE.set(state).expect("APP_STATE already initialized");
}

pub fn app_state() -> &'static Arc<Mutex<AppState>> {
    APP_STATE.get().expect("APP_STATE not initialized")
}

/// state の初期化
pub async fn init_state() -> std::io::Result<()> {
    let session_watches = crate::types::SessionWatchRegistry::from_process_limit()?;
    set_app_state(Arc::new(Mutex::new(AppState {
        fast: FastState {
            drafts: HashMap::new(),
            approved: HashMap::new(),
        },
        slow: SlowState {
            pending_requests: HashMap::new(),
            registered_keys: HashMap::new(),
            pending_ctl: None,
            active_login_sessions: HashMap::new(),
            session_watches,
        },
        dev: TealDeviceState {
            dev_teal_path: String::from("netlink:teal_ctrl"),
            device_file: None,
        },
        is_flushed: false,
        authorized_shutdown: None,
        shutdown_selection: None,
    })));
    Ok(())
}
