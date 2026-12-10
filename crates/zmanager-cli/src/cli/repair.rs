use crate::cli::options::{GlobalOptions, parse_global_option, read_optional_password_stdin, take_value, validate_recipient_key_open_option};
use crate::cli::usage::{command_usage_error, print_error_line, print_help_stdout, print_success_line, retry_password_required, wants_help};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use zmanager_core::engine::tzap::{RecoveryErrorKind, TzapError, inspect_tzap_salvage};

#[derive(Default)]
struct RepairRequest {
    archive: String,
    output: Option<PathBuf>,
    password_stdin: bool,
    recipient_key: Option<PathBuf>,
    trusted_ca_certs: Vec<PathBuf>,
    trusted_system_roots: bool,
}

pub(crate) fn repair_command(args: &[String], global: GlobalOptions) -> ExitCode {
    if wants_help(args) {
        print_help_stdout(REPAIR_HELP, &global);
        return ExitCode::SUCCESS;
    }
    let mut global = global;
    let mut request = RepairRequest::default();
    if let Err(error) = parse_repair_request(args, &mut global, &mut request) {
        return command_usage_error("repair", &error, &global);
    }
    if !zmanager_core::engine::is_tzap_archive_path(&request.archive) {
        return command_usage_error("repair", "repair is currently supported for TZAP archives only", &global);
    }
    if let Some(code) = validate_recipient_key_open_option("repair", &request.archive, request.password_stdin, request.recipient_key.as_ref(), &global) {
        return code;
    }
    if !zmanager_core::engine::has_existing_tzap_input_volume(&Path::new(&request.archive)) {
        let message = format!("no TZAP archive volumes found for {}", request.archive);
        if global.json {
            println!("{}", serde_json::json!({"ok": false, "error": "repair_failed", "message": message}));
        } else {
            print_error_line(&global, format_args!("repair failed: {message}"));
        }
        return ExitCode::FAILURE;
    }
    let password = match read_optional_password_stdin(request.password_stdin, &global) {
        Ok(password) => password,
        Err(code) => return code,
    };
    let trust = zmanager_core::engine::tzap::TzapX509TrustOptions {
        trusted_ca_certificates: request.trusted_ca_certs.clone(),
        trusted_system_roots: request.trusted_system_roots,
        include_official_tzap_root: request.trusted_ca_certs.is_empty() && !request.trusted_system_roots,
    };
    let run = |password: Option<&str>| {
        zmanager_core::engine::tzap::repair_tzap(zmanager_core::engine::tzap::TzapRepairRequest {
            archive: Path::new(&request.archive),
            output: request.output.as_deref(),
            password,
            recipient_private_key: request.recipient_key.as_deref(),
            recipient_private_key_bytes_list: None,
            x509_trust: &trust,
        })
    };
    let result = run(password.as_ref().map(zmanager_core::secrets::SecretString::expose_secret));
    match result {
        Ok(report) => {
            print_repair_success(&request, &report, &global);
            ExitCode::SUCCESS
        }
        Err(error) if error.recovery_kind() == RecoveryErrorKind::PasswordRequired && password.is_none() && !global.json => retry_password_required(
            &global,
            "repair failed: ",
            Some("Archive password: "),
            |message| print_error_line(&global, format_args!("{message}")),
            |password| match run(Some(password.expose_secret())) {
                Ok(report) => {
                    print_repair_success(&request, &report, &global);
                    ExitCode::SUCCESS
                }
                Err(error) => report_repair_failure(&request, &error, &global),
            },
        ),
        Err(error) => report_repair_failure(&request, &error, &global),
    }
}

fn report_repair_failure(request: &RepairRequest, error: &TzapError, global: &GlobalOptions) -> ExitCode {
    let kind = error.recovery_kind();
    let can_salvage = kind.offers_salvage(|| inspect_tzap_salvage(&request.archive));
    let hint = (kind == RecoveryErrorKind::UnidentifiedPrimary).then_some(crate::cli::usage::TZAP_SURVIVING_VOLUME_HINT);
    if global.json {
        let mut response = serde_json::json!({
            "ok": false, "error": "repair_failed", "message": error.to_string(), "can_salvage": can_salvage,
        });
        if let Some(hint) = hint {
            response["action"] = serde_json::json!(hint);
        }
        println!("{response}");
    } else {
        print_error_line(global, format_args!("repair failed: {error}"));
        if let Some(hint) = hint {
            print_error_line(global, format_args!("{hint}"));
        }
        if kind == RecoveryErrorKind::HeaderAuthentication {
            print_error_line(global, format_args!("Check the password. A volume header may also be damaged."));
        }
        if can_salvage {
            print_error_line(global, format_args!("Try zm extract --salvage to recover readable files."));
        }
    }
    ExitCode::FAILURE
}

fn print_repair_success(request: &RepairRequest, report: &zmanager_core::engine::tzap::TzapRepairReport, global: &GlobalOptions) {
    if global.json {
        let volumes = report
            .fixed_volumes
            .iter()
            .map(|volume| {
                serde_json::json!({
                    "path": volume.path.display().to_string(),
                    "volume_index": volume.volume_index,
                    "reconstructed": volume.reconstructed,
                    "repaired_block_records": volume.repaired_block_records,
                    "repaired_metadata_regions": volume.repaired_metadata_regions,
                })
            })
            .collect::<Vec<_>>();
        println!("{}", serde_json::json!({"ok": true, "already_clean": report.already_clean, "fixed_volumes": volumes}));
    } else if report.already_clean {
        print_success_line(global, format_args!("{}: already clean; no fixed copy needed", request.archive));
    } else {
        for volume in &report.fixed_volumes {
            print_success_line(
                global,
                format_args!(
                    "wrote verified fixed volume {} ({} BlockRecord(s), {} metadata region(s){})",
                    volume.path.display(),
                    volume.repaired_block_records,
                    volume.repaired_metadata_regions,
                    if volume.reconstructed { ", reconstructed" } else { "" }
                ),
            );
        }
        print_success_line(global, format_args!("source volumes were left unchanged; replace them manually only after reviewing the fixed copies"));
    }
}

fn parse_repair_request(args: &[String], global: &mut GlobalOptions, request: &mut RepairRequest) -> Result<(), String> {
    let mut index = 0;
    let mut positional = Vec::new();
    while index < args.len() {
        let arg = &args[index];
        if parse_global_option(args, &mut index, global)? {
            continue;
        }
        match arg.as_str() {
            "-o" | "--output" => request.output = Some(PathBuf::from(take_value(args, &mut index, arg)?)),
            "--password-stdin" => {
                request.password_stdin = true;
                index += 1;
            }
            "--recipient-key" => request.recipient_key = Some(PathBuf::from(take_value(args, &mut index, arg)?)),
            "--trusted-ca-cert" => request.trusted_ca_certs.push(PathBuf::from(take_value(args, &mut index, arg)?)),
            "--trusted-system-roots" => {
                request.trusted_system_roots = true;
                index += 1;
            }
            "--" => {
                positional.extend(args[index + 1..].iter().cloned());
                break;
            }
            _ if arg.starts_with('-') => return Err(format!("unknown repair option: {arg}")),
            _ => {
                positional.push(arg.clone());
                index += 1;
            }
        }
    }
    if positional.len() > 1 {
        return Err("repair accepts one archive path".to_owned());
    }
    if let Some(archive) = positional.first() {
        request.archive.clone_from(archive);
    }
    if request.archive.is_empty() {
        return Err("missing archive path".to_owned());
    }
    Ok(())
}

pub(super) const REPAIR_HELP: &str = "\
Repair recoverable damage in a TZAP archive

Usage:
  zm repair <archive.tzap> [options]

Examples:
  zm repair backup.tzap
  zm repair backup.vol001.tzap --password-stdin
  zm repair sealed.tzap --recipient-key recipient.key
  zm repair backup.tzap --output recovered.tzap --json

Options:
  -o, --output <archive>         Fixed output base (defaults beside the source)
      --password-stdin           Read one password line from stdin
      --recipient-key <file>     Open RecipientWrap archives with a private key
      --trusted-ca-cert <file>   Verify signed RootAuth with a trusted CA certificate
      --trusted-system-roots     Verify signed RootAuth with system trust roots
      --json                     Emit machine-readable JSON

If repair is needed, it writes a complete standalone volume set, including
copies of undamaged volumes. Repair never replaces inputs. Review the verified
fixed set and replace originals manually if that is what you want.
";
