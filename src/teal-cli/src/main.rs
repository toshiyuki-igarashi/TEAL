// SPDX-License-Identifier: MIT
/*
 * TEAL CLI (teal-cli)
 *
 * Copyright (c) 2026 Toshiyuki Igarashi
 */

use anyhow::{Context, Result};
use std::env;
use std::fs;
use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::path::Path;

use blst::min_pk::SecretKey;
use clap::{Parser, Subcommand};
use colored::Colorize;
use uuid::Uuid;

// Policy Engine からのインポート
use teal_policy_engine::load::load_json_file;
use teal_policy_engine::raw::RawPolicyV14;

// teald クレートから共通型をインポート
use teal_common::TEALD_ADMIN_SOCKET_PATH;
use teald::common::{is_mgmt_id, DecisionKind};

// teal-cli 内部に移した verify モジュール
mod verify;
use verify::ast::TealIrModel;

mod cmd;

// ==========================================
// 1. CLI引数の構造体定義 (clap)
// ==========================================

/// TEAL Command Line Interface
#[derive(Parser, Debug)]
#[command(name = "teal-cli", version, about = "TEAL System Management CLI", long_about = None)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// Generate BLS keypair
    Keygen,
    /// Register public key to teald
    Register,
    /// Show pending requests
    List,
    /// Manage undelivered AI and DENY notifications
    Notify {
        #[command(subcommand)]
        command: NotifyCommands,
    },
    /// Approve with digital signature
    Approve {
        /// Request ID to approve
        id: String,

        /// Audit ID for management commands
        audit_id: Option<String>,

        /// SHA-256 of reviewed staging policy (required only for POLICY_UPDATE)
        staged_hash: Option<String>,
    },
    /// Reject request
    Deny {
        /// Request ID to deny
        id: String,

        /// Audit ID for management commands
        audit_id: Option<String>,
    },
    /// Request ticket request
    Ticket {
        /// Rule ID
        rule_id: String,
    },
    /// Start Enforce mode
    Start,
    /// Stop Enforce mode and start Audit mode
    Stop,
    /// Request MPA-authorized daemon shutdown
    Shutdown,
    /// Show policy differences and security impact
    Diff {
        #[arg(long)]
        html: Option<std::path::PathBuf>,
    },
    /// Initialize staging directory by copying current policies
    StageInit {
        /// Force overwrite even if the staging directory already exists
        #[arg(short, long)]
        force: bool,
    },
    /// Update policies and increment Epoch
    PolicyUpdate,
    /// Invalidate cached tickets and pending approvals
    Flush,
    /// Activate Break-Glass Mode
    Emergency {
        /// Emergency token
        token: String,
    },
    /// Show TEAL daemon status and queue health
    Status {
        /// Wait until log storm and queues settle before exiting
        #[arg(long)]
        wait_settle: bool,

        /// Timeout in seconds when waiting for settle (default: 120)
        #[arg(long, default_value_t = 120)]
        timeout: u64,

        /// Output status in JSON format
        #[arg(long)]
        json: bool,
    },
    /// Verify kernel Guard epoch and digest against the active policy
    GuardVerify,
    /// Display cached INFO event accounting (not a delivery verification)
    InfoHealth,
    /// Verify policy rules
    Verify {
        /// Policy JSON file path
        policy_file: String,

        /// Goal YAML file path
        #[arg(long)]
        goal: Option<String>,

        /// Enable visualization output
        #[arg(long)]
        visualize: bool,

        /// Enable debug output
        #[arg(long)]
        debug: bool,
    },
}

/// Undelivered notification management.
#[derive(Subcommand, Debug)]
enum NotifyCommands {
    /// List undelivered notifications (newest first)
    List {
        /// Number of records to skip (default: 0)
        #[arg(long, default_value_t = 0)]
        offset: usize,

        /// Number of records per page (1..=100, default: 50)
        #[arg(long, default_value_t = 50)]
        limit: usize,

        /// Output the complete server response as JSON
        #[arg(long)]
        json: bool,
    },
    /// Show one undelivered notification by its original notification ID
    Show {
        notification_id: String,

        /// Output the complete server response as JSON
        #[arg(long)]
        json: bool,
    },
    /// Explicitly retry an undelivered notification (may duplicate an earlier delivery)
    Retry {
        notification_id: String,
        /// Acknowledge the possibility of duplicate SMTP delivery
        #[arg(long)]
        yes: bool,
        /// Print the full JSON response
        #[arg(long)]
        json: bool,
    },
    /// Archive an undelivered notification as administratively resolved
    Resolve {
        notification_id: String,
        /// Confirm this state-changing administrative action
        #[arg(long)]
        yes: bool,
        /// Print the full JSON response
        #[arg(long)]
        json: bool,
    },
}

// ==========================================
// 2. メインロジック
// ==========================================

fn main() -> Result<()> {
    let cli = Cli::parse();

    match &cli.command {
        Commands::Keygen => {
            cmd::keygen::run()?;
        }
        Commands::Register => {
            let dir = cmd::keygen::teal_key_dir()?;
            let pub_path = dir.join("id_bls.pub");

            if !pub_path.exists() {
                anyhow::bail!(
                    "Error: Public key '{}' not found. Run `teal-cli keygen` first.",
                    pub_path.display()
                );
            }

            let hex_key = fs::read_to_string(&pub_path)
                .with_context(|| format!("read public key {}", pub_path.display()))?;

            send_command(&format!("REGISTER {}", hex_key.trim()), true)?;
        }
        Commands::List => {
            send_command("LIST", true)?;
        }
        Commands::Notify { command } => match command {
            NotifyCommands::List {
                offset,
                limit,
                json,
            } => cmd::notify::list(*offset, *limit, *json)?,
            NotifyCommands::Show {
                notification_id,
                json,
            } => cmd::notify::show(notification_id, *json)?,
            NotifyCommands::Retry {
                notification_id,
                yes,
                json,
            } => cmd::notify::retry(notification_id, *yes, *json)?,
            NotifyCommands::Resolve {
                notification_id,
                yes,
                json,
            } => cmd::notify::resolve(notification_id, *yes, *json)?,
        },
        Commands::Approve {
            id,
            audit_id,
            staged_hash,
        } => {
            run_signed_decision_with_hash(
                DecisionKind::Approve,
                id,
                audit_id.as_deref(),
                staged_hash.as_deref(),
            )?;
        }

        Commands::Deny { id, audit_id } => {
            run_signed_decision(DecisionKind::Deny, id, audit_id.as_deref())?;
        }
        Commands::Ticket { rule_id } => {
            run_signed_decision(DecisionKind::Ticket, rule_id, None)?;
        }
        Commands::Start => {
            run_signed_decision(DecisionKind::Start, "", None)?;
        }
        Commands::Stop => {
            run_signed_decision(DecisionKind::Stop, "", None)?;
        }
        Commands::Shutdown => {
            run_signed_decision(DecisionKind::Shutdown, "", None)?;
        }
        Commands::Diff { html } => {
            cmd::diff::run(html.clone())?;
        }
        Commands::StageInit { force } => {
            cmd::stage_init::run(*force, send_command)?;
        }
        Commands::PolicyUpdate => {
            cmd::update::run()?;
        }
        Commands::Flush => {
            run_signed_decision(DecisionKind::Flush, "", None)?;
        }
        Commands::Emergency { token } => {
            send_command(&format!("EMERGENCY {}", token), true)?;
        }
        Commands::Status {
            wait_settle,
            timeout,
            json,
        } => {
            cmd::status::run(*wait_settle, *timeout, *json)?;
        }
        Commands::InfoHealth => {
            run_info_health()?;
        }
        Commands::GuardVerify => {
            run_guard_verify()?;
        }
        Commands::Verify {
            policy_file,
            goal,
            visualize,
            debug,
        } => {
            run_verify(policy_file, goal.as_deref(), *visualize, *debug)?;
        }
    }
    Ok(())
}

/// Report success is not proof that the samples are fresh or loss-free.
fn run_info_health() -> Result<()> {
    let response = send_command("INFO_HEALTH", false)?;
    parse_info_health_response(&response)?;
    print!("{response}");
    Ok(())
}

fn parse_info_health_response(response: &str) -> Result<()> {
    if response.trim_start().starts_with("ERR ") {
        anyhow::bail!("teald INFO_HEALTH rejected: {}", response.trim());
    }
    let value: serde_json::Value =
        serde_json::from_str(response).context("invalid INFO_HEALTH response: expected JSON")?;
    let state = value.get("sampling_status").and_then(|v| v.as_str());
    anyhow::ensure!(
        value.get("status").and_then(|v| v.as_str()) == Some("ok")
        && value.get("schema_version").and_then(|v| v.as_u64()) == Some(1)
        && value.get("source").and_then(|v| v.as_str()) == Some("cached_supervisor_samples")
        && matches!(state, Some("waiting" | "disabled" | "stopped" | "skipped_busy"
            | "baseline" | "rebased" | "interval" | "unavailable"))
        && value.get("fresh").and_then(|v| v.as_bool()).is_some()
        && value.get("latest_valid").is_some()
        && value.get("interval").is_some()
        && value.get("since_baseline").is_some(),
        "invalid INFO_HEALTH report schema"
    );
    if value.get("fresh").and_then(|v| v.as_bool()) == Some(true) {
        anyhow::ensure!(
            matches!(state, Some("baseline" | "rebased" | "interval"))
            && value.get("latest_valid").is_some_and(|v| v.is_object()),
            "inconsistent INFO_HEALTH freshness"
        );
    }
    // Do not round or re-encode the original u64/u128/i128 JSON counters.
    Ok(())
}

/// Ask teald to compare its compiled Guard manifest with the kernel commitment.
/// A transport success is not a verification success: fail closed on ERR,
/// malformed JSON, or any response without an explicit verified=true.
fn run_guard_verify() -> Result<()> {
    let response = send_command("GUARD_VERIFY", false)?;
    parse_guard_verify_response(&response)?;
    print!("{response}");
    Ok(())
}

fn parse_guard_verify_response(response: &str) -> Result<()> {
    if response.trim_start().starts_with("ERR ") {
        anyhow::bail!("teald GUARD_VERIFY rejected: {}", response.trim());
    }
    let result: serde_json::Value =
        serde_json::from_str(response).context("invalid GUARD_VERIFY response: expected JSON")?;
    if result.get("status").and_then(|v| v.as_str()) != Some("ok")
        || result.get("verified").and_then(|v| v.as_bool()) != Some(true)
    {
        anyhow::bail!(
            "kernel Guard verification not confirmed: {}",
            response.trim()
        );
    }
    Ok(())
}

/// ポリシーの形式検証（Alloy連携）を実行する
fn run_verify(policy_file: &str, goal: Option<&str>, visualize: bool, debug: bool) -> Result<()> {
    let path = Path::new(policy_file);

    // 拡張子を除いたファイル名を抽出（ポリシーの識別名として利用）
    let policy_name = path
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("default_policy")
        .to_string();

    // ゴール定義（YAML）の読み込みとパース
    let mut goals: Vec<verify::VerifyGoal> = Vec::new();
    if let Some(goal_path) = goal {
        let yaml_str = std::fs::read_to_string(goal_path)
            .with_context(|| format!("Failed to read goal yaml file: {}", goal_path))?;
        goals = serde_yaml::from_str(&yaml_str)
            .with_context(|| format!("Failed to deserialize goal yaml: {}", goal_path))?;
        println!(
            "=> ゴール定義ファイル '{}' を読み込みました ({} 個のゴール)",
            goal_path,
            goals.len()
        );
    } else {
        println!("=> ゴール定義(--goal)が指定されていません。ポリシーの論理矛盾チェックのみを実行します。");
    }

    // ポリシー本体（JSON）の読み込みとパース
    let v = load_json_file(path)
        .with_context(|| format!("Failed to load policy json: {}", policy_file))?;
    let policy: RawPolicyV14 = serde_json::from_value(v)
        .with_context(|| format!("Failed to deserialize policy raw struct: {}", policy_file))?;

    // Alloy用の中間論理モデル (TEAL-IR) の構築
    println!("{} 中間論理モデル(Teal-IR)を構築中...", "-> [1/3]".cyan());
    let model = TealIrModel::from_raw(&policy, &goals, &policy_name)?;

    // Executorの初期化と実行
    let jar_path = env::var("TEAL_ALLOY_JAR").unwrap_or_else(|_| "alloy-cli.jar".to_string());
    println!("{} Alloyトランスパイラを初期化中...", "-> [2/3]".cyan());
    let mut executor = verify::VerifyExecutor::new(&jar_path);

    executor.execute(&model, visualize, debug)?;

    Ok(())
}

// 署名と検証で共通のドメイン分離タグ (DST)
const TEAL_DST: &[u8] = b"TEAL_SYSTEM_V1_MPA_SIG";

// 署名付きの決定コマンドを送る共通関数（user なし）
fn run_signed_decision(kind: DecisionKind, id: &str, audit_id: Option<&str>) -> Result<()> {
    run_signed_decision_with_hash(kind, id, audit_id, None)
}

fn validate_sha256_hex(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|b| b.is_ascii_hexdigit())
}

fn run_signed_decision_with_hash(
    kind: DecisionKind,
    id: &str,
    audit_id: Option<&str>,
    staged_hash: Option<&str>,
) -> Result<()> {
    let key_path = cmd::keygen::teal_private_key_path()?;

    if !key_path.exists() {
        anyhow::bail!(
            "TEAL identity not found. Please run 'teal-cli keygen' first.\nPath: {}",
            key_path.display()
        );
    }

    let key_bytes = fs::read(&key_path)
        .with_context(|| format!("Failed to read private key at {}", key_path.display()))?;

    let signing_key = SecretKey::from_bytes(&key_bytes)
        .map_err(|e| anyhow::anyhow!("Invalid BLS private key format: {:?}", e))?;

    let (message, command) = build_signed_decision_payload(kind, id, audit_id, staged_hash)?;

    let signature = signing_key.sign(message.as_bytes(), TEAL_DST, &[]);
    let sig_hex = hex::encode(signature.to_bytes());

    let cmd = format!("{}{}", command, sig_hex);

    let response = send_command(&cmd, true)?;
    let status = response.split_whitespace().next().unwrap_or("");
    let accepted = match &kind {
        DecisionKind::Deny => matches!(status, "OK" | "DENIED"),
        DecisionKind::Approve => matches!(status, "OK" | "PENDING"),
        _ => matches!(status, "OK" | "PENDING"),
    };
    if !accepted {
        anyhow::bail!(
            "teald rejected {} request '{}': {}",
            kind.as_str(),
            id,
            response.trim()
        );
    }

    println!(
        "Decision '{}' accepted for request '{}'.",
        kind.as_str(),
        id
    );
    Ok(())
}

/// Build the exact signed message and wire prefix without accessing a private key or socket.
/// This pure helper is tested against the teald command parser and signature verifier.
fn build_signed_decision_payload(
    kind: DecisionKind,
    id: &str,
    audit_id: Option<&str>,
    staged_hash: Option<&str>,
) -> Result<(String, String)> {
    // Preserve the documented lowercase CLI spelling while using the canonical
    // protocol identifier for management command recognition and signatures.
    let id = if id.eq_ignore_ascii_case("POLICY_UPDATE") {
        "POLICY_UPDATE"
    } else if id.eq_ignore_ascii_case("SHUTDOWN")
        && matches!(kind, DecisionKind::Approve | DecisionKind::Deny)
    {
        "SHUTDOWN"
    } else {
        id
    };
    let is_mgmt_decision =
        matches!(kind, DecisionKind::Approve | DecisionKind::Deny) && is_mgmt_id(id);
    if is_mgmt_decision && audit_id.is_none() {
        anyhow::bail!("audit_id is required for management commands");
    }

    if !is_mgmt_decision && audit_id.is_some() {
        anyhow::bail!("audit_id is only valid for management APPROVE/DENY");
    }
    if let Some(value) = audit_id {
        let uuid = Uuid::parse_str(value).context("Invalid audit_id UUID")?;
        if is_mgmt_decision && id == "SHUTDOWN" && uuid.to_string() != value {
            anyhow::bail!("SHUTDOWN audit_id must be a canonical UUID");
        }
    }

    let is_policy_approval =
        matches!(kind, DecisionKind::Approve) && id.eq_ignore_ascii_case("POLICY_UPDATE");
    if is_policy_approval {
        let hash = staged_hash.context("staged_hash is required for POLICY_UPDATE approval")?;
        if !validate_sha256_hex(hash) || hash != hash.to_ascii_lowercase() {
            anyhow::bail!("staged_hash must be 64 lowercase hexadecimal characters");
        }
    } else if staged_hash.is_some() {
        anyhow::bail!("staged_hash is only valid for POLICY_UPDATE approval");
    }

    if matches!(kind, DecisionKind::Flush | DecisionKind::Shutdown) {
        if !id.is_empty() {
            anyhow::bail!("{} does not accept an id", kind.as_str());
        }
        return Ok((format!("{}:", kind.as_str()), format!("{} ", kind.as_str())));
    }

    // 署名対象と送信コマンドを同じ条件で生成する
    let (message, command) = if is_policy_approval {
        let audit_id = audit_id.context("audit_id is required for POLICY_UPDATE approval")?;
        let hash = staged_hash.unwrap();
        (
            format!("{}:{}:{}:{}", kind.as_str(), id, audit_id, hash),
            format!("{} {} {} {} ", kind.as_str(), id, audit_id, hash),
        )
    } else if is_mgmt_decision {
        let audit_id = audit_id.ok_or_else(|| {
            anyhow::anyhow!("audit_id is required for management approval/denial")
        })?;

        (
            format!("{}:{}:{}", kind.as_str(), id, audit_id),
            format!("{} {} {} ", kind.as_str(), id, audit_id),
        )
    } else {
        (
            format!("{}:{}", kind.as_str(), id),
            format!("{} {} ", kind.as_str(), id),
        )
    };

    Ok((message, command))
}

/// teald の管理ソケットにコマンドを送信する共通関数
/// print_resp が true の場合は画面に出力し、いずれの場合もレスポンス文字列を返す
pub fn send_command(cmd: &str, print_resp: bool) -> Result<String> {
    let socket_path = TEALD_ADMIN_SOCKET_PATH;
    let mut stream = UnixStream::connect(socket_path)
        .with_context(|| format!("Failed to connect to teald at {}", socket_path))?;

    // コマンド末尾に改行がない場合は付与して送信
    if !cmd.ends_with('\n') {
        stream.write_all(format!("{}\n", cmd).as_bytes())?;
    } else {
        stream.write_all(cmd.as_bytes())?;
    }

    let mut response = String::new();
    stream.read_to_string(&mut response)?;

    if print_resp {
        print!("{}", response); // サーバー応答末尾に \n が含まれるため print! を推奨
    }

    Ok(response)
}

#[cfg(test)]
mod notify_cli_tests {
    use super::*;

    #[test]
    fn list_defaults_and_subcommand_are_distinct() {
        let cli = Cli::try_parse_from(["teal-cli", "notify", "list"]).unwrap();
        assert!(matches!(
            cli.command,
            Commands::Notify {
                command: NotifyCommands::List {
                    offset: 0,
                    limit: 50,
                    json: false
                }
            }
        ));
        assert!(matches!(
            Cli::try_parse_from(["teal-cli", "list"]).unwrap().command,
            Commands::List
        ));
    }

    #[test]
    fn list_options_and_show_id_are_parsed() {
        let cli = Cli::try_parse_from([
            "teal-cli", "notify", "list", "--offset", "50", "--limit", "25", "--json",
        ])
        .unwrap();
        assert!(matches!(
            cli.command,
            Commands::Notify {
                command: NotifyCommands::List {
                    offset: 50,
                    limit: 25,
                    json: true
                }
            }
        ));
        let cli = Cli::try_parse_from(["teal-cli", "notify", "show", "N-AI-001"]).unwrap();
        assert!(matches!(
            cli.command,
            Commands::Notify {
                command: NotifyCommands::Show { notification_id, json: false }
            } if notification_id == "N-AI-001"
        ));
    }

    #[test]
    fn notify_mutation_commands_are_parsed() {
        // --yes is checked by cmd::notify at execution time, not by clap.
        let cli = Cli::try_parse_from(["teal-cli", "notify", "retry", "N-1"]).unwrap();
        assert!(matches!(
            cli.command,
            Commands::Notify {
                command: NotifyCommands::Retry {
                    notification_id,
                    yes: false,
                    json: false,
                }
            } if notification_id == "N-1"
        ));

        let cli = Cli::try_parse_from(["teal-cli", "notify", "resolve", "N-1", "--yes", "--json"])
            .unwrap();
        assert!(matches!(
            cli.command,
            Commands::Notify {
                command: NotifyCommands::Resolve {
                    notification_id,
                    yes: true,
                    json: true,
                }
            } if notification_id == "N-1"
        ));
    }

    #[test]
    fn unknown_notify_commands_are_rejected() {
        assert!(Cli::try_parse_from(["teal-cli", "notify", "remove", "N-1"]).is_err());
        assert!(Cli::try_parse_from(["teal-cli", "notify", "retry"]).is_err());
        assert!(Cli::try_parse_from(["teal-cli", "notify", "resolve"]).is_err());
        assert!(Cli::try_parse_from(["teal-cli", "notify", "show"]).is_err());
        assert!(Cli::try_parse_from(["teal-cli", "notify", "retry", "N-1", "extra"]).is_err());
    }

    const TEST_AUDIT: &str = "123e4567-e89b-12d3-a456-426614174000";
    const TEST_HASH: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

    #[test]
    fn policy_update_approval_parses_hash_and_canonicalizes_command() {
        let cli = Cli::try_parse_from([
            "teal-cli",
            "approve",
            "policy_update",
            TEST_AUDIT,
            TEST_HASH,
        ])
        .unwrap();
        let Commands::Approve {
            id,
            audit_id,
            staged_hash,
        } = cli.command
        else {
            panic!("expected Approve command");
        };
        assert_eq!(id, "policy_update");
        assert_eq!(audit_id.as_deref(), Some(TEST_AUDIT));
        assert_eq!(staged_hash.as_deref(), Some(TEST_HASH));

        let (message, wire) = build_signed_decision_payload(
            DecisionKind::Approve,
            &id,
            audit_id.as_deref(),
            staged_hash.as_deref(),
        )
        .unwrap();
        assert_eq!(
            message,
            format!("APPROVE:POLICY_UPDATE:{TEST_AUDIT}:{TEST_HASH}")
        );
        assert_eq!(
            wire,
            format!("APPROVE POLICY_UPDATE {TEST_AUDIT} {TEST_HASH} ")
        );
    }

    #[test]
    fn policy_update_approval_rejects_missing_or_invalid_hash() {
        // clap permits an optional third argument for other management approvals;
        // the request-specific builder MUST fail closed before signing/sending.
        for hash in [
            None,
            Some("abc"),
            Some("zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz"),
            Some("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"),
        ] {
            assert!(build_signed_decision_payload(
                DecisionKind::Approve,
                "POLICY_UPDATE",
                Some(TEST_AUDIT),
                hash,
            )
            .is_err());
        }
        assert!(build_signed_decision_payload(
            DecisionKind::Approve,
            "POLICY_UPDATE",
            None,
            Some(TEST_HASH)
        )
        .is_err());
        assert!(Cli::try_parse_from([
            "teal-cli",
            "approve",
            "POLICY_UPDATE",
            TEST_AUDIT,
            TEST_HASH,
            "extra"
        ])
        .is_err());
    }

    #[test]
    fn other_decisions_preserve_old_signed_messages() {
        let (approve, wire) =
            build_signed_decision_payload(DecisionKind::Approve, "START", Some(TEST_AUDIT), None)
                .unwrap();
        assert_eq!(approve, format!("APPROVE:START:{TEST_AUDIT}"));
        assert_eq!(wire, format!("APPROVE START {TEST_AUDIT} "));
        let (deny, _) = build_signed_decision_payload(
            DecisionKind::Deny,
            "POLICY_UPDATE",
            Some(TEST_AUDIT),
            None,
        )
        .unwrap();
        assert_eq!(deny, format!("DENY:POLICY_UPDATE:{TEST_AUDIT}"));
        let (ticket, _) =
            build_signed_decision_payload(DecisionKind::Ticket, "teal-core", None, None).unwrap();
        assert_eq!(ticket, "TICKET:teal-core");
        assert!(build_signed_decision_payload(
            DecisionKind::Approve,
            "START",
            Some(TEST_AUDIT),
            Some(TEST_HASH),
        )
        .is_err());
        assert!(build_signed_decision_payload(
            DecisionKind::Deny,
            "POLICY_UPDATE",
            Some(TEST_AUDIT),
            Some(TEST_HASH),
        )
        .is_err());
    }

    #[test]
    fn signed_policy_update_hash_cannot_be_substituted() {
        let (message, _) = build_signed_decision_payload(
            DecisionKind::Approve,
            "policy_update",
            Some(TEST_AUDIT),
            Some(TEST_HASH),
        )
        .unwrap();
        let key = SecretKey::key_gen(&[21u8; 32], &[]).unwrap();
        let pubkey = key.sk_to_pk();
        let signed = key.sign(message.as_bytes(), TEAL_DST, &[]);
        assert_eq!(
            signed.verify(true, message.as_bytes(), TEAL_DST, &[], &pubkey, true),
            blst::BLST_ERROR::BLST_SUCCESS
        );
        let other_hash = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
        let (altered, _) = build_signed_decision_payload(
            DecisionKind::Approve,
            "POLICY_UPDATE",
            Some(TEST_AUDIT),
            Some(other_hash),
        )
        .unwrap();
        assert_ne!(
            signed.verify(true, altered.as_bytes(), TEAL_DST, &[], &pubkey, true),
            blst::BLST_ERROR::BLST_SUCCESS
        );
        let (different_audit, _) = build_signed_decision_payload(
            DecisionKind::Approve,
            "POLICY_UPDATE",
            Some("123e4567-e89b-12d3-a456-426614174001"),
            Some(TEST_HASH),
        )
        .unwrap();
        assert_ne!(
            signed.verify(
                true,
                different_audit.as_bytes(),
                TEAL_DST,
                &[],
                &pubkey,
                true
            ),
            blst::BLST_ERROR::BLST_SUCCESS
        );
    }
}

#[cfg(test)]
mod guard_verify_cli_tests {
    use super::*;

    #[test]
    fn guard_verify_subcommand_is_parsed() {
        let cli = Cli::try_parse_from(["teal-cli", "guard-verify"]).unwrap();
        assert!(matches!(cli.command, Commands::GuardVerify));
        assert!(Cli::try_parse_from(["teal-cli", "guard-verify", "extra"]).is_err());
    }

    #[test]
    fn guard_verify_requires_explicit_success() {
        assert!(
            parse_guard_verify_response(r#"{"status":"ok","verified":true,"policy_epoch":5}"#)
                .is_ok()
        );
        for invalid in [
            "ERR GUARD_VERIFY requires UID 0\n",
            "ERR Guard mismatch\n",
            r#"{"status":"ok","verified":false}"#,
            r#"{"status":"error","verified":true}"#,
            r#"{"status":"ok"}"#,
            "garbage",
            "",
        ] {
            assert!(parse_guard_verify_response(invalid).is_err(), "{invalid}");
        }
    }
}

#[cfg(test)]
mod signed_flush_tests {
    use super::*;

    #[test]
    fn flush_wire_and_message() {
        let (message, wire) =
            build_signed_decision_payload(DecisionKind::Flush, "", None, None).unwrap();
        assert_eq!(message, "FLUSH:");
        assert_eq!(wire, "FLUSH ");
        assert!(build_signed_decision_payload(DecisionKind::Flush, "extra", None, None).is_err());
        assert!(
            build_signed_decision_payload(DecisionKind::Flush, "", Some("extra"), None).is_err()
        );
        assert!(
            build_signed_decision_payload(DecisionKind::Flush, "", None, Some("extra")).is_err()
        );
    }
}

#[cfg(test)]
mod c5c5f1b_shutdown_cli_tests {
    use super::*;
    const AUDIT: &str = "123e4567-e89b-12d3-a456-426614174000";

    #[test]
    fn c5c5f1b_shutdown_cli_request() {
        let cli = Cli::try_parse_from(["teal-cli", "shutdown"]).unwrap();
        assert!(matches!(cli.command, Commands::Shutdown));
        assert!(Cli::try_parse_from(["teal-cli", "shutdown", "extra"]).is_err());
        assert_eq!(build_signed_decision_payload(DecisionKind::Shutdown, "", None, None).unwrap(),
            ("SHUTDOWN:".into(), "SHUTDOWN ".into()));
        assert!(build_signed_decision_payload(DecisionKind::Shutdown, "extra", None, None).is_err());
    }

    #[test]
    fn c5c5f1b_shutdown_cli_votes_bind_audit_id() {
        for kind in [DecisionKind::Approve, DecisionKind::Deny] {
            assert_eq!(
                build_signed_decision_payload(kind, "shutdown", Some(AUDIT), None).unwrap(),
                (format!("{}:SHUTDOWN:{AUDIT}", kind.as_str()),
                 format!("{} SHUTDOWN {AUDIT} ", kind.as_str())));
            assert!(build_signed_decision_payload(kind, "shutdown", None, None).is_err());
            assert!(build_signed_decision_payload(kind, "shutdown", Some("invalid"), None).is_err());
            assert!(build_signed_decision_payload(kind, "shutdown", Some(AUDIT), Some("hash")).is_err());
        }
    }
}

#[cfg(test)]
mod info_health_cli_tests {
    use super::*;

    #[test]
    fn info_health_command_is_read_only_and_argument_free() {
        let cli = Cli::try_parse_from(["teal-cli", "info-health"]).unwrap();
        assert!(matches!(cli.command, Commands::InfoHealth));
        assert!(Cli::try_parse_from(["teal-cli", "info-health", "extra"]).is_err());
    }

    #[test]
    fn info_health_unavailable_is_a_report_not_a_false_successful_sample() {
        let valid = r#"{"status":"ok","schema_version":1,"source":"cached_supervisor_samples","sampling_status":"unavailable","fresh":false,"latest_valid":null,"interval":null,"since_baseline":null}"#;
        assert!(parse_info_health_response(valid).is_ok());
        assert!(parse_info_health_response(&valid.replace("\"fresh\":false", "\"fresh\":true")).is_err());
        for invalid in [
            "", "ERR INFO_HEALTH not permitted", "garbage", r#"{"status":"ok"}"#,
            r#"{"status":"ok","schema_version":2}"#,
        ] {
            assert!(parse_info_health_response(invalid).is_err());
        }
    }
}
