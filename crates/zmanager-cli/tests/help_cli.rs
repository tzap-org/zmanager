mod common;

use common::*;

use std::env;
use std::fs;
use std::path::PathBuf;
use std::process::{Command, Stdio};

const COMPLETION_BASH: &str = include_str!("../../../completions/zm.bash");
const COMPLETION_FISH: &str = include_str!("../../../completions/zm.fish");
const COMPLETION_POWERSHELL: &str = include_str!("../../../completions/zm.ps1");
const COMPLETION_ZSH: &str = include_str!("../../../completions/_zm");
const MAN_PAGE: &str = include_str!("../../../docs/man/zm.1");
const INSTALL_DOC: &str = include_str!("../../../docs/INSTALL.md");
const RELEASE_DOC: &str = include_str!("../../../RELEASE.md");
const CI_WORKFLOW: &str = include_str!("../../../.github/workflows/ci.yml");
const RELEASE_WORKFLOW: &str = include_str!("../../../.github/workflows/release.yml");
const PACKAGE_PREVIEW_WORKFLOW: &str = include_str!("../../../.github/workflows/package-preview.yml");
const PACKAGE_RELEASE_SH: &str = include_str!("../../../scripts/package-release.sh");
const PACKAGE_RELEASE_ALPINE_SH: &str = include_str!("../../../scripts/package-release-alpine.sh");
const PACKAGE_METADATA_SH: &str = include_str!("../../../scripts/generate-package-metadata.sh");
const RELEASE_COMPATIBILITY_SH: &str = include_str!("../../../scripts/release-compatibility-check.sh");
const THIRD_PARTY_NOTICE_GENERATOR: &str = include_str!("../../../scripts/generate-third-party-notices.py");
const RUNTIME_DEPS_SH: &str = include_str!("../../../scripts/inspect-runtime-deps.sh");
const FORMAT_CONTRACT: &str = include_str!("../../../crates/zmanager-cli/contracts/archive-formats.json");
const CI_WINDOWS_PS1: &str = include_str!("../../../scripts/ci-windows.ps1");
const HOMEBREW_TEMPLATE: &str = include_str!("../../../packaging/homebrew/zmanager.rb.template");
const WINGET_INSTALLER_TEMPLATE: &str = include_str!("../../../packaging/winget/TzapOrg.ZManagerCLI.installer.yaml.template");
const WINGET_LOCALE_TEMPLATE: &str = include_str!("../../../packaging/winget/TzapOrg.ZManagerCLI.locale.en-US.yaml.template");
const PUBLIC_COMMANDS: &[&str] = &["create", "extract", "list", "test", "repair", "plan", "formats", "doctor", "completions", "help"];
const LEGACY_COMMANDS: &[&str] = &[
    "job-zip-create",
    "job-source-fast",
    "zip-create",
    "zip-create-stream",
    "zip-list",
    "zip-test",
    "zip-extract",
    "tar-zst-create",
    "source-fast",
    "tar-zst-extract",
    "7z-create",
    "source-small",
    "7z-list",
    "7z-extract",
];

const TOP_LEVEL_FLAGS: &[&str] = &[
    "-h, --help",
    "-V, --version",
    "-q, --quiet",
    "-v, --verbose",
    "--json",
    "--color <auto|always|never>",
    "--no-color",
    "--progress <auto|always|never>",
    "--no-progress",
    "--no-password-prompt",
    "-c, --create",
    "-x, --extract",
    "-t, --list",
    "-T, --test",
    "-f, --file <archive>",
];

const CREATE_FLAGS: &[&str] = &[
    "--format <zip|tar.zst|tzap|aar|7z|tgz>",
    "--method <method>",
    "--level <level>",
    "-0 .. -9",
    "-r, --recursive",
    "-C, --directory <dir>",
    "-@",
    "--files-from <file|->",
    "--null",
    "-i, --include <glob>",
    "--exclude <glob>",
    "--exclude-from <file>",
    "--store",
    "--solid",
    "--no-solid",
    "--volume-size <size>",
    "--clean",
    "--no-ignore",
    "--hidden",
    "--no-hidden",
    "-j, --junk-paths",
    "-y, --preserve-symlinks",
    "--follow-symlinks",
    "--preserve-metadata",
    "-X, --no-metadata",
    "--force",
    "--dry-run",
    "-T, --test-after",
    "--encrypt",
    "--password-stdin",
    "--recipient-cert <file>",
    "--signing-cert <file>",
    "--signing-private-key <file>",
    "--signing-chain <file>",
    "--signing-identity [id]",
];

const EXTRACT_FLAGS: &[&str] = &[
    "-C, -d, --directory <dir>",
    "--here",
    "--overwrite <never|always|ask|rename>",
    "--strip-components <n>",
    "-i, --include <glob>",
    "--exclude <glob>",
    "--to-stdout",
    "--extract-nested",
    "--salvage",
    "--password-stdin",
    "--recipient-key <file>",
    "--restore <content|portable|same-os|system>",
    "--allow-degraded",
    "--salvage",
];

const LIST_FLAGS: &[&str] = &["-l, --long", "--name-only", "--tree", "-i, --include <glob>", "--exclude <glob>", "--password-stdin", "--recipient-key <file>"];

const TEST_FLAGS: &[&str] = &[
    "-i, --include <glob>",
    "--exclude <glob>",
    "--password-stdin",
    "--recipient-key <file>",
    "--public-no-key",
    "--trusted-ca-cert <file>",
    "--trusted-system-roots",
];

const PLAN_FLAGS: &[&str] = &[
    "--format <zip|tar.zst|tzap|aar|7z|tgz>",
    "-C, --directory <dir>",
    "-@",
    "--files-from <file|->",
    "--null",
    "--clean",
    "--no-ignore",
    "-i, --include <glob>",
    "--exclude <glob>",
    "--exclude-from <file>",
];

const FILTER_GLOB_NOTE: &str = "Glob patterns match archive paths";

const CREATE_HELP_NEEDLES: &[&str] = &[
    "Create ZIP, TAR.ZST, TZAP, AAR, 7Z, or TGZ archives",
    "zm create <archive> <paths...>",
    "--exclude <glob>",
    "--volume-size <size>",
    "-x always means extract",
    FILTER_GLOB_NOTE,
    "printf '%s\\n'",
];

const EXTRACT_HELP_NEEDLES: &[&str] = &[
    "Extract supported archives",
    "zm extract <archive> [-C dir]",
    "--overwrite <never|always|ask|rename>",
    "--extract-nested",
    FILTER_GLOB_NOTE,
    "printf '%s\\n'",
];

const LIST_HELP_NEEDLES: &[&str] = &["List archive contents", "zm list <archive>", "--name-only", "--tree", FILTER_GLOB_NOTE, "printf '%s\\n'"];

const TEST_HELP_NEEDLES: &[&str] =
    &["Verify archive readability", "zm test <archive>", "--include <glob>", "--public-no-key", "--json", FILTER_GLOB_NOTE, "printf '%s\\n'"];

const REPAIR_HELP_NEEDLES: &[&str] = &[
    "Repair recoverable damage in a TZAP archive",
    "zm repair <archive.tzap>",
    "--output <archive>",
    "--recipient-key <file>",
    "--json",
    "complete standalone volume set",
    "Repair never replaces inputs",
];

const PLAN_HELP_NEEDLES: &[&str] =
    &["Show what create would archive", "zm plan <paths...>", "--files-from <file|->", "--exclude-from <file>", FILTER_GLOB_NOTE, "zm plan project/"];

const FORMATS_HELP_NEEDLES: &[&str] = &[
    "Show supported archive formats",
    "Create:",
    "Extract/List/Test:",
    "raw single-file streams",
    "zm formats --json",
    ".tar.zst, .tzst",
    ".tzap",
    ".tgz, .tar.gz",
];

const DOCTOR_HELP_NEEDLES: &[&str] = &["Verify the installed CLI and archive engine", "zm doctor", "--json", "bug reports", "zm doctor --json", "Use --json"];

const COMPLETIONS_HELP_NEEDLES: &[&str] = &[
    "Print shell completion scripts",
    "zm completions <bash|zsh|fish|powershell>",
    "source <(zm completions bash)",
    "zm completions zsh > ~/.zfunc/_zm",
    "zm completions powershell > zm.ps1",
    "current Bash session",
    "History-based inline",
];

const COMMAND_HELP_CASES: &[(&str, &[&str])] = &[
    ("create", CREATE_HELP_NEEDLES),
    ("extract", EXTRACT_HELP_NEEDLES),
    ("list", LIST_HELP_NEEDLES),
    ("test", TEST_HELP_NEEDLES),
    ("repair", REPAIR_HELP_NEEDLES),
    ("plan", PLAN_HELP_NEEDLES),
    ("formats", FORMATS_HELP_NEEDLES),
    ("doctor", DOCTOR_HELP_NEEDLES),
    ("completions", COMPLETIONS_HELP_NEEDLES),
];

#[test]
fn top_level_help_is_user_facing_and_hides_legacy_commands() {
    let output = Command::new(zm_path()).arg("--help").output().unwrap();
    assert_success("zm --help", &output);

    let stdout = String::from_utf8_lossy(&output.stdout);
    assert_contains(&stdout, "ZManager is a universal file archiver built for high-performance compression");
    assert_contains(&stdout, "Usage:");
    assert_contains(&stdout, "zm [options] <command>");
    assert_contains(&stdout, "zm -cf <archive> [create-options] <paths...>");
    assert_contains(&stdout, "Commands:");
    assert_contains(&stdout, "create");
    assert_contains(&stdout, "extract");
    assert_contains(&stdout, "formats");
    #[cfg(feature = "tzap-online")]
    assert_contains(&stdout, "auth");
    assert_contains(&stdout, "completions");
    assert_contains(&stdout, "Run 'zm help <command>'");
    assert_contains(&stdout, "Run 'zm completions --help'");
    assert_contains(&stdout, "--color <auto|always|never>");
    assert_contains(&stdout, "--progress <auto|always|never>");
    assert_contains(&stdout, "--no-password-prompt");
    assert!(
        !stdout.contains("zip-create") && !stdout.contains("Legacy development commands") && !stdout.contains("help legacy"),
        "top-level help should not expose development commands\n{stdout}"
    );
}

#[test]
fn legacy_help_topic_and_command_aliases_are_rejected() {
    let help = Command::new(zm_path()).arg("help").arg("legacy").output().unwrap();
    assert_usage_failure("zm help legacy", &help);
    let stderr = String::from_utf8_lossy(&help.stderr);
    assert_contains(&stderr, "error: unknown help topic: legacy");

    for command in LEGACY_COMMANDS {
        let output = Command::new(zm_path()).arg(command).output().unwrap();
        assert_usage_failure(&format!("zm {command}"), &output);
    }
}

#[test]
fn no_args_prints_help_successfully() {
    let output = Command::new(zm_path()).output().unwrap();
    assert_success("zm", &output);
    assert!(output.stderr.is_empty(), "no-arg help should not emit stderr");

    let stdout = String::from_utf8_lossy(&output.stdout);
    assert_contains(&stdout, "Usage:");
    assert_contains(&stdout, "zm [options] <command>");
    assert_contains(&stdout, "Commands:");
    assert_contains(&stdout, "Run 'zm help <command>'");
}

#[test]
fn formats_command_lists_apple_archive_with_platform_annotation() {
    let supported = zmanager_core::backend_test_support::apple_archive_backend::apple_archive_supported();
    let expected_aar_json = if supported {
        r#"{"format":"aar","extensions":[".aar",".aea"],"status":"available"}"#
    } else {
        r#"{"format":"aar","extensions":[".aar",".aea"],"status":"unsupported_platform"}"#
    };

    let table = Command::new(zm_path()).arg("formats").output().unwrap();
    assert_success("zm formats", &table);
    let table_stdout = String::from_utf8_lossy(&table.stdout);
    assert_contains(&table_stdout, "aar");
    if supported {
        // Apple Archive runs natively here, so no row is annotated.
        assert_not_contains(&table_stdout, "(not supported on this platform)");
    } else {
        // Apple Archive is recognized but its backend cannot run on this platform.
        assert_contains(&table_stdout, "(not supported on this platform)");
    }

    let json = Command::new(zm_path()).arg("formats").arg("--json").output().unwrap();
    assert_success("zm formats --json", &json);
    let json_stdout = String::from_utf8_lossy(&json.stdout);
    assert_contains(&json_stdout, expected_aar_json);
}

#[test]
fn formats_contract_matches_committed_artifact() {
    // Downstream projects (desktop manifest generation, mobile snapshots) read
    // crates/zmanager-cli/contracts/archive-formats.json; this test keeps the
    // committed artifact byte-identical to `zm formats --contract`. Regenerate
    // with scripts/refresh-format-contract.sh after registry changes.
    let output = Command::new(zm_path()).arg("formats").arg("--contract").output().unwrap();
    assert_success("zm formats --contract", &output);
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert_eq!(stdout, FORMAT_CONTRACT, "contract drift: run scripts/refresh-format-contract.sh");
}

#[test]
fn color_always_styles_help_without_changing_text() {
    let output = Command::new(zm_path()).arg("--color").arg("always").arg("--help").output().unwrap();
    assert_success("zm --color always --help", &output);
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert_contains(&stdout, "\x1b[");

    let plain = strip_ansi(&stdout);
    assert_contains(&plain, "Usage:");
    assert_contains(&plain, "Commands:");
    assert_contains(&plain, "--color <auto|always|never>");
}

#[test]
fn color_modes_and_no_color_env_control_help_styling() {
    let never = Command::new(zm_path()).arg("--color").arg("never").arg("--help").output().unwrap();
    assert_success("zm --color never --help", &never);
    assert_not_contains(&String::from_utf8_lossy(&never.stdout), "\x1b[");

    let no_color_auto = Command::new(zm_path()).env("NO_COLOR", "1").arg("--color").arg("auto").arg("--help").output().unwrap();
    assert_success("NO_COLOR=1 zm --color auto --help", &no_color_auto);
    assert_not_contains(&String::from_utf8_lossy(&no_color_auto.stdout), "\x1b[");

    let no_color_always = Command::new(zm_path()).env("NO_COLOR", "1").arg("--color").arg("always").arg("--help").output().unwrap();
    assert_success("NO_COLOR=1 zm --color always --help", &no_color_always);
    assert_contains(&String::from_utf8_lossy(&no_color_always.stdout), "\x1b[");
}

#[test]
fn every_public_command_has_targeted_help() {
    for (command, required) in COMMAND_HELP_CASES {
        let direct = Command::new(zm_path()).arg(command).arg("--help").output().unwrap();
        assert_success(&format!("zm {command} --help"), &direct);
        assert!(direct.stderr.is_empty(), "help should not emit stderr");
        let direct_stdout = String::from_utf8_lossy(&direct.stdout);
        for needle in *required {
            assert_contains(&direct_stdout, needle);
        }

        let help_command = Command::new(zm_path()).arg("help").arg(command).output().unwrap();
        assert_success(&format!("zm help {command}"), &help_command);
        assert_eq!(direct.stdout, help_command.stdout, "zm help {command} should match zm {command} --help");
    }
}

#[test]
fn offline_tzap_help_reaches_the_requested_command() {
    for (command, required) in [
        ("sign", "zm tzap sign <input.json>"),
        ("verify", "zm tzap verify <envelope.json>"),
        ("contact", "zm tzap contact keygen"),
        ("share", "zm tzap share <archive.tzap>"),
        ("certs", "zm tzap certs [options]"),
    ] {
        let direct = Command::new(zm_path()).args(["tzap", command, "--help"]).output().unwrap();
        assert_success("targeted TZAP help", &direct);
        assert_contains(&String::from_utf8_lossy(&direct.stdout), required);
        let nested = Command::new(zm_path()).args(["help", "tzap", command]).output().unwrap();
        assert_success("nested TZAP help topic", &nested);
        assert_eq!(direct.stdout, nested.stdout);
    }
    let unknown = Command::new(zm_path()).args(["tzap", "unknown", "--help"]).output().unwrap();
    assert_failure("unknown TZAP subcommand", &unknown);
}

#[test]
fn tzap_errors_point_to_help_that_actually_works() {
    for command in ["sign", "verify", "share", "contact", "certs"] {
        let invalid = Command::new(zm_path()).args(["tzap", command, "--unknown-option"]).output().unwrap();
        assert_failure("invalid TZAP option", &invalid);
        let stderr = String::from_utf8_lossy(&invalid.stderr);
        assert_contains(&stderr, &format!("zm tzap {command} --help"));
        assert_not_contains(&stderr, &format!("zm {command} --help"));
        let help = Command::new(zm_path()).args(["tzap", command, "--help"]).output().unwrap();
        assert_success("suggested TZAP help", &help);
    }
}

#[cfg(all(windows, not(feature = "tzap-online")))]
#[test]
fn powershell_tab_completion_matches_the_offline_user_journey() {
    let shell = find_on_path("pwsh.exe").or_else(|| find_on_path("powershell.exe")).expect("Windows PowerShell is available");
    let temp = TestDir::new("powershell-completion-journey");
    fs::write(temp.path("space archive.zip"), b"fixture").unwrap();
    let script = temp.path("completion-check.ps1");
    fs::write(
        &script,
        r#"
param($binaryDirectory, $completionScript)
$ErrorActionPreference = 'Stop'
$env:PATH = $binaryDirectory + ';' + $env:PATH
. $completionScript
function Matches($line) {
    @([System.Management.Automation.CommandCompletion]::CompleteInput($line, $line.Length, $null).CompletionMatches.CompletionText)
}

function Require($line, $value) {
    $values = Matches $line
    if ($values -notcontains $value) { throw "Missing $value for $line : $values" }
}
function Reject($line, $value) {
    if ((Matches $line) -contains $value) { throw "Unexpected $value for $line" }
}
Require 'zm ' 'tzap'
Reject 'zm ' 'auth'
Reject 'zm help ' 'auth'
Reject 'zm help ' 'me'
Require 'zm tzap ' 'sign'
Require 'zm tzap ' 'verify'
Require 'zm help tzap ' 'sign'
Reject 'zm help tzap ' 'create'
Require 'zm help tzap contact ' 'import'
Require 'zm tzap contact ' 'keygen'
Require 'zm tzap contact ' 'export'
Require 'zm create --s' '--sidecar'
Require 'zm create --s' '--signing-cert'
Require 'zm -cf sample.zip --s' '--sidecar'
Require 'zm -xf sample.zip --o' '--overwrite'
Require 'zm create --n' '--no-sidecar'
Require 'zm create --j' '--json'
Require 'zm create --c' '--color'
Require 'zm list --t' '--tree'
Require 'zm create --format ' 'tzap'
Require 'zm extract --overwrite ' 'rename'
Require 'zm extract --restore ' 'content'
Require 'zm tzap sign --output sp' "'space archive.zip'"
Require 'zm tzap verify --custom-trust-root-cert sp' "'space archive.zip'"
# A Full binary still exposes the online command and help topics.
function global:zm { 'zm 2.4.1-dev (full, test)' }
Require 'zm ' 'auth'
Require 'zm help ' 'auth'
Require 'zm auth ' 'login'
Write-Output 'completion journey passed'
"#,
    )
    .unwrap();
    let output = Command::new(shell)
        .args(["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File"])
        .arg(&script)
        .arg(zm_path().parent().unwrap())
        .arg(PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../completions/zm.ps1"))
        .current_dir(temp.root())
        .output()
        .unwrap();
    assert_success("PowerShell Tab completion user journey", &output);
}

#[cfg(not(feature = "tzap-online"))]
#[test]
fn bash_tab_completion_matches_the_offline_user_journey() {
    let shell = find_on_path(if cfg!(windows) { "bash.exe" } else { "bash" }).or_else(|| {
        let candidate = PathBuf::from("C:/Program Files/Git/bin/bash.exe");
        candidate.is_file().then_some(candidate)
    });
    let Some(shell) = shell else { return };
    let temp = TestDir::new("bash-completion-journey");
    let script = temp.path("completion-check.sh");
    fs::write(
        &script,
        r#"
completion=$1
binary=$2
if command -v cygpath >/dev/null; then
  completion=$(cygpath -u "$completion")
  binary=$(cygpath -u "$binary")
fi
export PATH="$(dirname "$binary"):$PATH"
source "$completion"
check() {
  expected=$1
  shift
  COMP_WORDS=("$@")
  COMP_CWORD=$((${#COMP_WORDS[@]} - 1))
  COMPREPLY=()
  _zm
  [[ " ${COMPREPLY[*]} " == *" $expected "* ]] || { printf 'Missing %s for %s\n' "$expected" "${COMP_WORDS[*]}"; exit 1; }
}
check tzap zm ""
[[ " ${COMPREPLY[*]} " != *" auth "* ]] || exit 1
check sign zm help ""
[[ " ${COMPREPLY[*]} " != *" auth "* ]] || exit 1
check sign zm help tzap ""
[[ " ${COMPREPLY[*]} " != *" create "* ]] || exit 1
check import zm help tzap contact ""
check --sidecar zm create --s
check --signing-cert zm create --s
check --json zm create --j
check --json zm repair --j
check repair zm help ""
check --sidecar zm -cf archive.zip --s
check --overwrite zm -xf archive.zip --o
check tzap zm create --format ""
check rename zm extract --overwrite ""
printf 'bash completion journey passed\n'
"#,
    )
    .unwrap();
    let output = Command::new(shell)
        .args(["--noprofile", "--norc"])
        .arg(script)
        .arg(PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../completions/zm.bash"))
        .arg(zm_path())
        .output()
        .unwrap();
    assert_success("Bash Tab completion user journey", &output);
}

// The auth subcommand surface only exists in the full build; the offline
// binary has no `zm auth` command at all.
#[cfg(feature = "tzap-online")]
#[test]
fn me_has_targeted_help_through_both_navigation_paths() {
    let direct = Command::new(zm_path()).args(["auth", "me", "--help"]).output().unwrap();
    assert_success("zm auth me --help", &direct);
    let stdout = String::from_utf8_lossy(&direct.stdout);
    assert_contains(&stdout, "Show the local TZAP session summary");
    assert_contains(&stdout, "zm auth me [options]");

    let help = Command::new(zm_path()).args(["help", "me"]).output().unwrap();
    assert_success("zm help me", &help);
    assert_eq!(direct.stdout, help.stdout);
}

#[test]
fn help_covers_public_flag_inventory() {
    assert_help_contains(&["--help"], TOP_LEVEL_FLAGS);
    assert_help_contains(&["create", "--help"], CREATE_FLAGS);
    assert_help_contains(&["extract", "--help"], EXTRACT_FLAGS);
    assert_help_contains(&["list", "--help"], LIST_FLAGS);
    assert_help_contains(&["test", "--help"], TEST_FLAGS);
    assert_help_contains(
        &["repair", "--help"],
        &["-o, --output <archive>", "--password-stdin", "--recipient-key <file>", "--trusted-ca-cert <file>", "--trusted-system-roots", "--json"],
    );
    assert_help_contains(&["plan", "--help"], PLAN_FLAGS);
}

#[test]
fn completion_files_cover_public_commands_and_hide_legacy_commands() {
    for command in PUBLIC_COMMANDS {
        assert_contains(COMPLETION_BASH, command);
        assert_contains(COMPLETION_FISH, command);
        assert_contains(COMPLETION_POWERSHELL, command);
        assert_contains(COMPLETION_ZSH, command);
    }

    for legacy in LEGACY_COMMANDS {
        assert_not_contains(COMPLETION_BASH, legacy);
        assert_not_contains(COMPLETION_FISH, legacy);
        assert_not_contains(COMPLETION_POWERSHELL, legacy);
        assert_not_contains(COMPLETION_ZSH, legacy);
    }

    for command in ["auth", "me", "cert", "device", "sign", "verify", "contact", "share"] {
        assert_contains(COMPLETION_BASH, command);
        assert_contains(COMPLETION_FISH, command);
        assert_contains(COMPLETION_POWERSHELL, command);
        assert_contains(COMPLETION_ZSH, command);
    }

    for required_flag in [
        "progress",
        "color",
        "format",
        "overwrite",
        "include",
        "exclude",
        "strip-components",
        "to-stdout",
        "password-stdin",
        "recipient-cert",
        "recipient-key",
        "restore",
        "allow-degraded",
        "public-no-key",
        "volume-size",
        "signing-cert",
        "signing-identity",
        "trusted-ca-cert",
    ] {
        assert_contains(COMPLETION_BASH, &format!("--{required_flag}"));
        assert_contains(COMPLETION_FISH, &format!("-l {required_flag}"));
        assert_contains(COMPLETION_POWERSHELL, &format!("--{required_flag}"));
        assert_contains(COMPLETION_ZSH, &format!("--{required_flag}"));
    }

    for shell in ["bash", "zsh", "fish", "powershell"] {
        assert_contains(COMPLETION_BASH, shell);
        assert_contains(COMPLETION_FISH, shell);
        assert_contains(COMPLETION_POWERSHELL, shell);
        assert_contains(COMPLETION_ZSH, shell);
    }

    assert_not_contains(COMPLETION_BASH, "_init_completion");
    assert_not_contains(COMPLETION_BASH, "_filedir");
    assert_contains(COMPLETION_POWERSHELL, "Register-ArgumentCompleter");
    assert_contains(COMPLETION_POWERSHELL, "$helpTopics");
    assert_contains(COMPLETION_POWERSHELL, "Complete-ZmFiles");
}

#[test]
fn static_completion_files_capture_navigation_contract() {
    for completion in [COMPLETION_BASH, COMPLETION_FISH, COMPLETION_POWERSHELL, COMPLETION_ZSH] {
        assert_contains(completion, "create");
        assert_contains(completion, "volume-size");
        assert_contains(completion, "tzap");
        assert_contains(completion, "completions");
        assert_contains(completion, "help");
        assert_contains(completion, "bash");
        assert_contains(completion, "powershell");
    }

    assert_contains(
        COMPLETION_BASH,
        "local help_topics=\"create extract list test repair plan formats tzap sign verify contact share certs auth me cert device doctor completions\"",
    );
    assert_contains(
        COMPLETION_FISH,
        "set -l zm_help_topics create extract list test repair plan formats tzap sign verify contact share certs auth me cert device doctor completions",
    );
    assert_contains(COMPLETION_ZSH, "help_topics=(");
    assert_contains(
        COMPLETION_POWERSHELL,
        "$helpTopics = @(\"create\", \"extract\", \"list\", \"test\", \"repair\", \"plan\", \"formats\", \"tzap\", \"sign\", \"verify\", \"contact\", \"share\", \"certs\", \"auth\", \"me\", \"cert\", \"device\", \"doctor\", \"completions\")",
    );
}

#[test]
fn bash_completion_matches_help_navigation_contract() {
    if cfg!(windows) {
        record_optional_skip("Windows uses the PowerShell completion contract");
        return;
    }

    if !command_available("bash") {
        record_optional_skip("missing optional tool: bash");
        return;
    }

    let temp = env::temp_dir().join(format!("zm-completion-contract-{}", std::process::id()));
    let _ = fs::remove_dir_all(&temp);
    fs::create_dir_all(&temp).unwrap();
    fs::write(temp.join("archive.zip"), b"").unwrap();

    let completion = workspace_root().join("completions/zm.bash");
    let output = Command::new("bash")
        .args(["--noprofile", "--norc", "-c"])
        .arg(
            r#"
export PATH="$(dirname "$2"):$PATH"
source "$1"
run_case() {
  local name="$1"
  shift
  COMP_WORDS=("$@")
  COMP_CWORD=$((${#COMP_WORDS[@]} - 1))
  COMPREPLY=()
  _zm
  printf '%s:' "$name"
  printf ' %s' "${COMPREPLY[@]}"
  printf '\n'
}
run_case top zm h
run_case help_topics zm help ""
run_case list_options zm list --
run_case create_options zm create --
run_case tzap_commands zm tzap ""
run_case auth_commands zm auth ""
run_case cert_commands zm auth cert ""
run_case device_commands zm auth device ""
run_case contact_commands zm tzap contact ""
run_case auth_options zm auth status --
run_case completion_shells zm completions ""
run_case list_files zm list ""
"#,
        )
        .arg("_")
        .arg(completion)
        .arg(zm_path())
        .current_dir(&temp)
        .output()
        .unwrap();

    let _ = fs::remove_dir_all(&temp);
    assert_success("bash completion contract", &output);
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert_contains(&stdout, "top: help\n");
    let hosted_topics = if cfg!(feature = "tzap-online") { "auth me cert device " } else { "" };
    assert_contains(
        &stdout,
        &format!("help_topics: create extract list test repair plan formats tzap sign verify contact share certs {hosted_topics}doctor completions\n"),
    );
    assert_contains(&stdout, "list_options: --help");
    assert_contains(&stdout, "--tree");
    assert_contains(&stdout, "create_options: --help");
    assert_contains(&stdout, "--exclude-from");
    assert_contains(&stdout, "tzap_commands: sign verify contact share certs\n");
    assert_contains(&stdout, "auth_commands: login callback status forget account me cert device\n");
    assert_contains(&stdout, "cert_commands: enroll renew revoke\n");
    assert_contains(&stdout, "device_commands: retire revoke\n");
    assert_contains(&stdout, "contact_commands: keygen export import list remove\n");
    assert_contains(&stdout, "auth_options: --help");
    assert_contains(&stdout, "completion_shells: bash zsh fish powershell\n");
    assert_contains(&stdout, "list_files: archive.zip\n");
    assert_not_contains(
        &stdout,
        "help_topics: create extract list test repair plan formats tzap sign verify contact share certs auth me cert device doctor completions help",
    );
}

#[test]
fn completions_command_prints_packaged_completion_scripts() {
    for (shell, expected) in [("bash", COMPLETION_BASH), ("zsh", COMPLETION_ZSH), ("fish", COMPLETION_FISH), ("powershell", COMPLETION_POWERSHELL)] {
        let output = Command::new(zm_path()).arg("completions").arg(shell).output().unwrap();
        assert_success(&format!("zm completions {shell}"), &output);
        assert!(output.stderr.is_empty(), "completion output should not use stderr");
        assert_eq!(String::from_utf8(output.stdout).unwrap(), expected);
    }
}

#[test]
fn completion_setup_accepts_consecutive_global_flags() {
    let plain = Command::new(zm_path()).args(["completions", "powershell"]).output().unwrap();
    let options = Command::new(zm_path()).args(["completions", "--quiet", "--json", "--color", "never", "powershell"]).output().unwrap();
    assert_success("completion setup with global flags", &options);
    assert_eq!(plain.stdout, options.stdout);
}

#[test]
fn release_packaging_includes_completion_files() {
    for completion in ["zm.bash", "_zm", "zm.fish", "zm.ps1"] {
        assert_contains(PACKAGE_RELEASE_SH, completion);
        assert_contains(CI_WINDOWS_PS1, completion);
    }
}

#[test]
fn release_packaging_generates_third_party_notices() {
    for required in ["generate-third-party-notices.py", "THIRD_PARTY_NOTICES.md", "third-party-licenses", "NOTICE"] {
        assert_contains(PACKAGE_RELEASE_SH, required);
        assert_contains(CI_WINDOWS_PS1, required);
    }

    for required in ["cargo metadata", "vendor/unrar/license.txt", "VCPKG_PORTS", "Rust Crate License Inventory", "License: Apache-2.0", "Notice file: NOTICE"]
    {
        assert_contains(THIRD_PARTY_NOTICE_GENERATOR, required);
    }

    assert_contains(HOMEBREW_TEMPLATE, "Apache-2.0");
    assert_contains(HOMEBREW_TEMPLATE, "NOTICE");
    assert_contains(WINGET_LOCALE_TEMPLATE, "License: Apache-2.0");
}

#[test]
fn man_page_covers_public_commands_and_release_topics() {
    for command in PUBLIC_COMMANDS {
        assert_contains(MAN_PAGE, command);
    }

    for legacy in LEGACY_COMMANDS {
        assert_not_contains(MAN_PAGE, legacy);
    }

    for required_topic in [
        ".Sh GLOBAL OPTIONS",
        ".Sh CREATE OPTIONS",
        ".Sh EXTRACT OPTIONS",
        ".Sh SUPPORTED FORMATS",
        ".Sh PASSWORD HANDLING",
        ".Sh SHELL COMPLETIONS",
        ".Sh STDOUT AND JSON",
        ".Sh EXIT STATUS",
        "password-stdin",
        "volume-size",
        "to-stdout",
        "strip-components",
    ] {
        assert_contains(MAN_PAGE, required_topic);
    }
}

#[test]
fn release_packaging_includes_man_page() {
    assert_contains(PACKAGE_RELEASE_SH, "docs/man/zm.1");
    assert_contains(PACKAGE_RELEASE_SH, "man/man1");
    assert_contains(CI_WINDOWS_PS1, "docs\\man\\zm.1");
    assert_contains(CI_WINDOWS_PS1, "man\\man1");
}

#[test]
fn package_channel_metadata_uses_release_checksums() {
    for target_constant in [
        "TARGET_AARCH64_APPLE_DARWIN",
        "TARGET_X86_64_APPLE_DARWIN",
        "TARGET_AARCH64_UNKNOWN_LINUX_MUSL",
        "TARGET_X86_64_UNKNOWN_LINUX_MUSL",
        "TARGET_AARCH64_PC_WINDOWS_MSVC",
        "TARGET_X86_64_PC_WINDOWS_MSVC",
    ] {
        assert_contains(PACKAGE_METADATA_SH, target_constant);
    }

    for required in [
        "SHA256SUMS",
        "package-metadata/homebrew/Formula/",
        "zmanager.rb",
        "zmanager-full.rb",
        "package-metadata\\winget\\TzapOrg.ZManagerCLI",
        "brew install tzap-org/zmanager/zmanager",
        "winget validate",
    ] {
        assert_contains(INSTALL_DOC, required);
    }

    assert_contains(HOMEBREW_TEMPLATE, "__SHA_AARCH64_APPLE_DARWIN__");
    assert_contains(HOMEBREW_TEMPLATE, "__SHA_X86_64_UNKNOWN_LINUX_MUSL__");
    assert_contains(HOMEBREW_TEMPLATE, "class Zmanager < Formula");
    assert_contains(WINGET_INSTALLER_TEMPLATE, "__SHA_X86_64_PC_WINDOWS_MSVC__");
    assert_contains(WINGET_INSTALLER_TEMPLATE, "__SHA_AARCH64_PC_WINDOWS_MSVC__");
    assert_contains(WINGET_INSTALLER_TEMPLATE, "PortableCommandAlias: zm");
}

#[test]
fn release_validation_artifacts_are_declared() {
    assert_eq!(env!("CARGO_PKG_VERSION"), "2.4.1-dev");

    for required in ["*.deps.txt", "package-metadata.tar.gz", "SHA256SUMS", "sha256sum package-metadata.tar.gz >> SHA256SUMS"] {
        assert_contains(RELEASE_WORKFLOW, required);
    }

    for required in ["otool -L", "readelf -d", "no ELF NEEDED entries", "zm-$TARGET.deps.txt"] {
        assert_contains(RUNTIME_DEPS_SH, required);
    }

    for required in ["dumpbin /dependents", "zm-$TargetTriple.deps.txt"] {
        assert_contains(CI_WINDOWS_PS1, required);
    }
}

#[test]
fn unix_packages_embed_the_checked_out_revision_before_packaging() {
    let revision_step = "ZMANAGER_BUILD_REV=$(git rev-parse --short HEAD)";
    assert_contains(RELEASE_WORKFLOW, revision_step);
    assert!(RELEASE_WORKFLOW.find(revision_step).unwrap() < RELEASE_WORKFLOW.find("Use published tzap-core").unwrap());
    assert_contains(PACKAGE_PREVIEW_WORKFLOW, revision_step);
    assert!(PACKAGE_PREVIEW_WORKFLOW.find(revision_step).unwrap() < PACKAGE_PREVIEW_WORKFLOW.find("name: Package Unix").unwrap());
    assert!(!PACKAGE_PREVIEW_WORKFLOW.contains("Use published tzap-core"));
    assert_contains(PACKAGE_RELEASE_ALPINE_SH, "-e ZMANAGER_BUILD_REV");
}

#[test]
fn package_preview_uploads_artifacts_without_publishing_release() {
    for required in [
        "name: Package Preview",
        "workflow_dispatch:",
        "branches: [main]",
        "scripts/package-release.sh",
        "powershell -ExecutionPolicy Bypass -File scripts/ci-windows.ps1",
        "actions/download-artifact@v7",
        "name: ci-sibling-inputs",
        "path: .build-inputs",
        "name: Prepare frozen sibling snapshot",
        "actions/upload-artifact@v6",
        "name: ci-sibling-inputs",
        "path: target/ci-sibling-inputs.lock",
        "name: zm-preview-${{ matrix.target }}-offline",
        "path: dist/zm-${{ matrix.target }}.*",
        "name: zm-preview-${{ matrix.target }}-full",
        "path: dist/zm-full-${{ matrix.target }}.*",
        "name: zm-preview-build-inputs-${{ matrix.target }}",
        "path: target/build-inputs-report.tsv",
        "Linux tarballs are static single-binary artifacts.",
        "if-no-files-found: error",
        "retention-days: 14",
        "contents: read",
    ] {
        assert_contains(PACKAGE_PREVIEW_WORKFLOW, required);
    }

    for forbidden in ["contents: write", "gh release create", "scripts/package-deb.sh", "dist/zmanager-cli_*.deb", "matrix.deb_arch"] {
        assert_not_contains(PACKAGE_PREVIEW_WORKFLOW, forbidden);
    }

    assert_eq!(PACKAGE_PREVIEW_WORKFLOW.matches("actions/upload-artifact@v6").count(), 4);

    for required in ["--features", "New-FullReleasePackage", "zm-full-$TargetTriple.zip"] {
        assert_contains(CI_WINDOWS_PS1, required);
    }
}

#[test]
fn tool_dependent_release_compatibility_validation_is_declared() {
    assert_contains(RELEASE_DOC, "scripts/release-compatibility-check.sh");
    assert_contains(RELEASE_DOC, "fully provisioned validation");

    for required in [
        "cargo test -p zmanager-cli --test compat_formats_cli -- --nocapture",
        "require_any_tool \"7zz or 7z\" 7zz 7z",
        "rar",
        "zip",
        "zstd",
        "bsdtar",
        "dpkg-deb",
        "rpmbuild",
    ] {
        assert_contains(RELEASE_COMPATIBILITY_SH, required);
    }
}

#[test]
fn linux_release_artifacts_are_static_tarballs() {
    for required in ["*-unknown-linux-musl", "zig is required", "zig cc -target $musl_abi", "CARGO_TARGET_${target_env_upper}_LINKER"] {
        assert_contains(PACKAGE_RELEASE_SH, required);
    }

    for required in ["readelf is required to verify static Linux release artifacts", "static Linux runtime dependency inspection failed"] {
        assert_contains(RUNTIME_DEPS_SH, required);
    }

    for required in [
        "zm-x86_64-unknown-linux-musl.tar.gz",
        "zm-aarch64-unknown-linux-musl.tar.gz",
        "Linux release archives are statically linked musl builds",
        "without installing extra runtime packages",
    ] {
        assert_contains(INSTALL_DOC, required);
    }

    for required in
        ["target: x86_64-unknown-linux-musl", "target: aarch64-unknown-linux-musl", "musl-tools", "sha256sum *.tar.gz *.zip *.deps.txt > SHA256SUMS"]
    {
        assert_contains(RELEASE_WORKFLOW, required);
    }

    for forbidden in ["scripts/package-deb.sh", "deb_arch:", "release-artifacts/*.deb", "zmanager-cli-${{ matrix.deb_arch }}-deb"] {
        assert_not_contains(RELEASE_WORKFLOW, forbidden);
        assert_not_contains(PACKAGE_PREVIEW_WORKFLOW, forbidden);
    }
}

#[test]
fn linux_ci_and_release_builds_use_ubuntu_22_04_baseline() {
    let release_workflow = normalize_newlines(RELEASE_WORKFLOW);
    let ci_workflow = normalize_newlines(CI_WORKFLOW);
    let release_package_job = section_between(&release_workflow, "  package:\n", "\n  publish:\n");
    let ci_test_job = section_between(&ci_workflow, "  test:\n", "\n  windows-test:\n");

    for required in
        ["- os: ubuntu-22.04\n            target: x86_64-unknown-linux-musl", "- os: ubuntu-22.04-arm\n            target: aarch64-unknown-linux-musl"]
    {
        assert_contains(&release_package_job, required);
    }

    for required in ["name: Linux x86_64\n            os: ubuntu-22.04", "name: Linux ARM64\n            os: ubuntu-22.04-arm"] {
        assert_contains(&ci_test_job, required);
    }

    for newer_or_floating_linux_runner in ["ubuntu-latest", "ubuntu-24.04-arm"] {
        assert_not_contains(&release_package_job, newer_or_floating_linux_runner);
        assert_not_contains(&ci_test_job, newer_or_floating_linux_runner);
    }

    let publish_job = section_between(&release_workflow, "  publish:\n", "\n    steps:\n");
    assert_contains(&publish_job, "name: Stage draft GitHub release");
    assert_contains(&publish_job, "runs-on: ubuntu-22.04");
    assert_not_contains(&release_workflow, "ubuntu-latest");
    assert_not_contains(&ci_workflow, "ubuntu-latest");
}

#[test]
fn windows_ci_and_release_builds_use_static_crt() {
    for workflow in [CI_WORKFLOW, RELEASE_WORKFLOW, PACKAGE_PREVIEW_WORKFLOW] {
        assert_contains(workflow, "triplet: x64-windows-static");
        assert_contains(workflow, "triplet: arm64-windows-static");
        assert_not_contains(workflow, "triplet: x64-windows-static-md");
        assert_not_contains(workflow, "triplet: arm64-windows-static-md");
    }

    for required in [
        "-C target-feature=+crt-static",
        "RUSTFLAGS",
        "static Windows runtime dependency inspection failed",
        "MSVCP[0-9]+\\.dll",
        "VCRUNTIME[0-9_]*\\.dll",
        "api-ms-win-crt-.*\\.dll",
    ] {
        assert_contains(CI_WINDOWS_PS1, required);
    }
}

#[test]
fn macos_ci_and_release_builds_set_deployment_target() {
    for workflow in [CI_WORKFLOW, PACKAGE_PREVIEW_WORKFLOW, RELEASE_WORKFLOW] {
        assert_contains(workflow, "MACOSX_DEPLOYMENT_TARGET: \"11.0\"");
    }
}

#[test]
fn workflow_section_helpers_tolerate_windows_line_endings() {
    let workflow = "jobs:\r\n  package:\r\n    runs-on: ubuntu-22.04\r\n  publish:\r\n";

    assert_contains(&section_between(workflow, "  package:\n", "\n  publish:\n"), "runs-on: ubuntu-22.04");
}

#[test]
fn command_usage_errors_point_to_targeted_help() {
    let unknown = Command::new(zm_path()).arg("create").arg("--excldue").output().unwrap();
    assert_usage_failure("zm create --excldue", &unknown);
    let stderr = String::from_utf8_lossy(&unknown.stderr);
    assert_contains(&stderr, "error: unknown option '--excldue' for 'zm create'");
    assert_contains(&stderr, "Did you mean '--exclude'?");
    assert_contains(&stderr, "Try 'zm create --help' for usage.");

    let missing_source = Command::new(zm_path()).arg("create").arg("out.zip").output().unwrap();
    assert_usage_failure("zm create out.zip", &missing_source);
    let stderr = String::from_utf8_lossy(&missing_source.stderr);
    assert_contains(&stderr, "error: missing source path");
    assert_contains(&stderr, "Usage:");
    assert_contains(&stderr, "zm create <archive> <paths...>");
    assert_contains(&stderr, "Try 'zm create --help' for examples.");
    assert!(!stderr.contains("Legacy development commands"), "usage errors should not dump legacy help\n{stderr}");
}

fn help_output(args: &[&str]) -> String {
    let output = Command::new(zm_path()).args(args).output().unwrap();
    assert_success(&format!("zm {}", args.join(" ")), &output);
    String::from_utf8(output.stdout).unwrap()
}

fn assert_help_contains(args: &[&str], needles: &[&str]) {
    let output = help_output(args);
    for needle in needles {
        assert_contains(&output, needle);
    }
}

fn workspace_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(|path| path.parent())
        .expect("zmanager-cli crate should be inside the CLI workspace")
        .to_path_buf()
}

fn command_available(command: &str) -> bool {
    Command::new(command).arg("--version").stdout(Stdio::null()).stderr(Stdio::null()).status().is_ok()
}

fn assert_usage_failure(label: &str, output: &std::process::Output) {
    assert_eq!(
        output.status.code(),
        Some(2),
        "{label} did not fail with usage status\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

fn assert_contains(haystack: &str, needle: &str) {
    assert!(haystack.contains(needle), "expected output to contain {needle:?}\n{haystack}");
}

fn assert_not_contains(haystack: &str, needle: &str) {
    assert!(!haystack.contains(needle), "expected output not to contain {needle:?}\n{haystack}");
}

fn normalize_newlines(input: &str) -> String {
    input.replace("\r\n", "\n").replace('\r', "\n")
}

fn section_between(haystack: &str, start: &str, end: &str) -> String {
    let normalized = normalize_newlines(haystack);
    let start_index = normalized.find(start).unwrap_or_else(|| panic!("section start not found: {start:?}"));
    let section_start = start_index + start.len();
    let relative_end = normalized[section_start..].find(end).unwrap_or_else(|| panic!("section end not found: {end:?}"));
    normalized[section_start..section_start + relative_end].to_owned()
}
