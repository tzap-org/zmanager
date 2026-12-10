//! Safe TZAP archive and volume repair.

use super::open::{discover_tzap_input_volume_paths, open_tzap_archive_from_paths, open_tzap_archive_with_key_options_multi};
use super::x509::{TzapX509TrustOptions, verify_opened_x509_root_auth};
use super::{TzapError, io_error};
use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use tempfile::NamedTempFile;
use tzap_core::reader::ArchiveRepairVolumeReport;
use tzap_core::volume_file::{multi_volume_base_name, parse_volume_file_name, volume_file_name, volume_output_path};
use tzap_core::{OpenedArchive, format::FormatError};
use tzap_plugin_signing::x509_chain::X509_AUTHENTICATOR_ID;

/// Request to write a complete verified fixed archive set when recoverable
/// damage or missing volumes are found. Source volumes are never replaced.
pub struct TzapRepairRequest<'a> {
    pub archive: &'a Path,
    pub output: Option<&'a Path>,
    pub password: Option<&'a str>,
    pub recipient_private_key: Option<&'a Path>,
    /// In-memory private-key candidates for non-CLI callers.
    pub recipient_private_key_bytes_list: Option<&'a [Vec<u8>]>,
    pub x509_trust: &'a TzapX509TrustOptions,
}

/// Details for one published fixed-volume copy.
#[derive(Debug, Clone, Eq, PartialEq)]
pub struct TzapFixedVolume {
    pub path: PathBuf,
    pub volume_index: u32,
    pub reconstructed: bool,
    pub repaired_block_records: usize,
    pub repaired_metadata_regions: usize,
}

/// Result of a TZAP repair attempt.
#[derive(Debug, Clone, Eq, PartialEq)]
pub struct TzapRepairReport {
    /// True when the archive was already clean and no copy was needed.
    pub already_clean: bool,
    /// Fixed copies, each independently verified as part of the complete set.
    pub fixed_volumes: Vec<TzapFixedVolume>,
}

struct StagedVolume {
    report: ArchiveRepairVolumeReport,
    temp: NamedTempFile,
    output: PathBuf,
}

/// Repair recoverable TZAP archive structures and write a complete standalone
/// set of fixed volume copies beside the inputs. The candidate set is reopened,
/// fully verified, checked for remaining repair work, and RootAuth-verified
/// before any copy is published.
///
/// # Errors
///
/// Returns an error if the archive cannot be opened or fully verified, if
/// damage exceeds the available recovery data, or if staging/publication fails.
pub fn repair_tzap_archive(request: TzapRepairRequest<'_>) -> Result<TzapRepairReport, TzapError> {
    let TzapRepairRequest { archive, output, password, recipient_private_key, recipient_private_key_bytes_list, x509_trust } = request;
    let opened = open_tzap_archive_with_key_options_multi(archive, password, recipient_private_key, recipient_private_key_bytes_list)?;
    verify_repair_candidate(&opened, x509_trust)?;

    let plan = opened.repair_plan()?;
    if plan.is_empty() {
        return Ok(TzapRepairReport { already_clean: true, fixed_volumes: Vec::new() });
    }

    let stripe_width = u32::from(opened.volume_header.stripe_width);
    let source_paths = discover_tzap_input_volume_paths(archive);
    let mut source_by_index = BTreeMap::new();
    for path in &source_paths {
        let index = source_volume_index(path, stripe_width)?;
        if source_by_index.insert(index, path.clone()).is_some() {
            return Err(TzapError::Format(FormatError::InvalidArchive("duplicate input volume index")));
        }
    }
    let output_base = output.map(Path::to_path_buf).unwrap_or_else(|| default_fixed_base(archive, stripe_width));

    let mut staged = Vec::with_capacity(stripe_width as usize);
    let mut staged_by_index = BTreeMap::new();
    // Publish a complete standalone archive set. Unchanged volumes are copied
    // through the same repair writer so every output is part of one verified,
    // self-contained set and callers never have to combine originals with fixes.
    for volume_index in 0..stripe_width {
        let destination = fixed_volume_path(&output_base, stripe_width, volume_index)?;
        if (0..stripe_width).any(|index| same_path(&destination, &expected_source_path(archive, stripe_width, index))) {
            return Err(io_error(&destination, io::ErrorKind::InvalidInput, "fixed output must not replace an input volume"));
        }
        if destination.exists() {
            return Err(io_error(&destination, io::ErrorKind::AlreadyExists, "fixed output already exists"));
        }
        let parent = destination.parent().filter(|path| !path.as_os_str().is_empty()).unwrap_or_else(|| Path::new("."));
        let mut temp = tempfile::Builder::new()
            .prefix(".zm-fixed-")
            .suffix(".partial")
            .tempfile_in(parent)
            .map_err(|source| TzapError::Io { path: parent.to_path_buf(), source })?;
        let report = plan.write_repaired_volume(volume_index, temp.as_file_mut()).map_err(|error| TzapError::Repair(error.to_string()))?;
        temp.as_file_mut().sync_all().map_err(|source| TzapError::Io { path: destination.clone(), source })?;
        let slot = staged.len();
        staged_by_index.insert(volume_index, slot);
        staged.push(StagedVolume { report, temp, output: destination });
    }

    let mut candidate_paths = Vec::with_capacity(stripe_width as usize);
    for volume_index in 0..stripe_width {
        if let Some(slot) = staged_by_index.get(&volume_index) {
            candidate_paths.push(staged[*slot].temp.path().to_path_buf());
        } else if let Some(path) = source_by_index.get(&volume_index) {
            candidate_paths.push(path.clone());
        } else {
            return Err(TzapError::Format(FormatError::InvalidArchive("repair candidate set is missing a volume")));
        }
    }
    let candidate = open_tzap_archive_from_paths(&candidate_paths, password, recipient_private_key, recipient_private_key_bytes_list)?;
    verify_repair_candidate(&candidate, x509_trust)?;
    if !candidate.repair_plan()?.is_empty() {
        return Err(TzapError::Format(FormatError::InvalidArchive("fixed candidate still requires recovery after reopening")));
    }
    // On Windows the candidate readers keep the staged volume files open;
    // close them before renaming those files into their fixed destinations.
    drop(candidate);

    let mut published = Vec::new();
    let mut fixed_volumes = Vec::with_capacity(staged.len());
    for volume in staged {
        if let Err(error) = volume.temp.persist_noclobber(&volume.output) {
            for path in &published {
                let _ = fs::remove_file(path);
            }
            return Err(TzapError::Io { path: volume.output, source: error.error });
        }
        published.push(volume.output.clone());
        fixed_volumes.push(fixed_volume_report(&volume.output, &volume.report));
    }

    Ok(TzapRepairReport { already_clean: false, fixed_volumes })
}

fn verify_repair_candidate(opened: &OpenedArchive, trust: &TzapX509TrustOptions) -> Result<(), TzapError> {
    opened.verify()?;
    let explicit_x509_trust = !trust.trusted_ca_certificates.is_empty() || trust.trusted_system_roots;
    match opened.root_auth_footer.as_ref() {
        None if explicit_x509_trust => return Err(TzapError::Format(FormatError::InvalidArchive("missing X.509 RootAuthFooter"))),
        Some(footer) if footer.authenticator_id == X509_AUTHENTICATOR_ID => {
            verify_opened_x509_root_auth(opened, trust)?;
        }
        Some(_) if explicit_x509_trust => return Err(TzapError::Format(FormatError::ReaderUnsupported("X.509 trust can only verify X.509 RootAuth"))),
        _ => {}
    }
    Ok(())
}

fn source_volume_index(path: &Path, stripe_width: u32) -> Result<u32, TzapError> {
    let parsed_index =
        path.file_name().and_then(|name| name.to_str()).and_then(parse_volume_file_name).and_then(|parsed| u32::try_from(parsed.volume_index).ok());
    let index = match (stripe_width, parsed_index) {
        (1, None) => 0,
        (_, Some(index)) => index,
        _ => return Err(TzapError::Format(FormatError::InvalidArchive("multi-volume TZAP input has an unnumbered volume path"))),
    };
    if index >= stripe_width {
        return Err(TzapError::Format(FormatError::InvalidArchive("input volume index exceeds archive stripe width")));
    }
    Ok(index)
}

fn default_fixed_base(archive: &Path, stripe_width: u32) -> PathBuf {
    let file_name = archive.file_name().and_then(|name| name.to_str()).unwrap_or("archive.tzap");
    let fixed_name = if let Some(parsed) = parse_volume_file_name(file_name) {
        format!("{}.fixed.tzap", parsed.base)
    } else if stripe_width > 1 {
        format!("{}.fixed.tzap", multi_volume_base_name(file_name))
    } else {
        let path = Path::new(file_name);
        match path.extension().and_then(|extension| extension.to_str()) {
            Some(extension) => format!("{}.fixed.{extension}", path.file_stem().and_then(|stem| stem.to_str()).unwrap_or(file_name)),
            None => format!("{file_name}.fixed"),
        }
    };
    archive.parent().filter(|parent| !parent.as_os_str().is_empty()).unwrap_or_else(|| Path::new(".")).join(fixed_name)
}

fn fixed_volume_path(output_base: &Path, stripe_width: u32, volume_index: u32) -> Result<PathBuf, TzapError> {
    if stripe_width > 1 {
        let index = usize::try_from(volume_index).map_err(|_| TzapError::Format(FormatError::InvalidArchive("volume index overflow")))?;
        let file_name = output_base
            .file_name()
            .and_then(|name| name.to_str())
            .ok_or_else(|| io_error(output_base, io::ErrorKind::InvalidInput, "output base must have a UTF-8 file name"))?;
        let base = parse_volume_file_name(file_name).map_or_else(|| multi_volume_base_name(file_name), |parsed| parsed.base);
        let parent = output_base.parent().filter(|parent| !parent.as_os_str().is_empty()).unwrap_or_else(|| Path::new("."));
        Ok(parent.join(volume_file_name(&base, index)))
    } else {
        Ok(output_base.to_path_buf())
    }
}

fn expected_source_path(archive: &Path, stripe_width: u32, volume_index: u32) -> PathBuf {
    if stripe_width <= 1 {
        return archive.to_path_buf();
    }
    let file_name = archive.file_name().and_then(|name| name.to_str()).unwrap_or("archive.tzap");
    let parent = archive.parent().filter(|parent| !parent.as_os_str().is_empty()).unwrap_or_else(|| Path::new("."));
    let base = parse_volume_file_name(file_name).map_or_else(|| multi_volume_base_name(file_name), |parsed| parsed.base);
    let base_path = parent.join(format!("{base}.tzap"));
    volume_output_path(&base_path, usize::try_from(volume_index).unwrap_or(usize::MAX))
}

fn same_path(left: &Path, right: &Path) -> bool {
    fn absolute(path: &Path) -> PathBuf {
        let path = if path.is_absolute() { path.to_path_buf() } else { std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")).join(path) };
        let parent = path.parent().unwrap_or_else(|| Path::new("."));
        let parent = fs::canonicalize(parent).unwrap_or_else(|_| parent.to_path_buf());
        parent.join(path.file_name().unwrap_or_default())
    }
    absolute(left).to_string_lossy().eq_ignore_ascii_case(&absolute(right).to_string_lossy())
}

fn fixed_volume_report(path: &Path, report: &ArchiveRepairVolumeReport) -> TzapFixedVolume {
    TzapFixedVolume {
        path: path.to_path_buf(),
        volume_index: report.volume_index,
        reconstructed: report.reconstructed,
        repaired_block_records: report.repaired_block_record_count,
        repaired_metadata_regions: report.repaired_metadata_region_count,
    }
}
