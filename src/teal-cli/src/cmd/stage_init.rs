// SPDX-License-Identifier: MIT
/*
 * TEAL CLI (teal-cli)
 *
 * Copyright (c) 2026 Toshiyuki Igarashi
 */

use anyhow::{bail, Result};

/// Request staging initialization from the privileged teald. The caller does
/// not need write access to /etc/teal.d or to the global staging lock.
/// Authorization is based on SO_PEERCRED and policy_update.initiator_uids.
pub fn run(force: bool, send: fn(&str, bool) -> Result<String>) -> Result<()> {
    let request = if force {
        "STAGE_INIT FORCE"
    } else {
        "STAGE_INIT"
    };
    let reply = send(request, false)?;
    if !reply.starts_with("OK ") && reply.trim_end() != "OK" {
        bail!("teald refused stage-init: {}", reply.trim());
    }
    print!("{reply}");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    fn success(cmd: &str, _: bool) -> Result<String> {
        assert_eq!(cmd, "STAGE_INIT");
        Ok("OK staged 6 files\n".into())
    }
    fn force(cmd: &str, _: bool) -> Result<String> {
        assert_eq!(cmd, "STAGE_INIT FORCE");
        Ok("OK staged 6 files\n".into())
    }
    fn denied(_: &str, _: bool) -> Result<String> {
        Ok("ERR STAGE_INIT not permitted\n".into())
    }
    #[test]
    fn stage_init_protocol_and_denial() {
        assert!(run(false, success).is_ok());
        assert!(run(true, force).is_ok());
        assert!(run(false, denied).is_err());
    }
}
