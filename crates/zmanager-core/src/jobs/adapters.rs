use super::{CancellationToken, JobContext, JobEvent, JobEventSink, JobKind};
use crate::engine::{CreateOptions, CreateReport, CreateRequest, FormatId, create_default_engine};
use crate::manifest::{PlanOptions, plan_archives};
use std::collections::HashMap;
use std::path::{Path, PathBuf};

/// Forwards job events while recording warnings already emitted by the backend.
/// The final report can then supply warnings that were not streamed directly,
/// without duplicating warnings that were.
struct RecordingJobEventSink<'a> {
    inner: &'a mut dyn JobEventSink,
    emitted_warnings: HashMap<String, usize>,
}

impl RecordingJobEventSink<'_> {
    fn emit_report_warnings_once(&mut self, warnings: &[String]) {
        for warning in warnings {
            let already_emitted = self.emitted_warnings.get_mut(warning).is_some_and(|count| {
                if *count == 0 {
                    false
                } else {
                    *count -= 1;
                    true
                }
            });
            if !already_emitted {
                self.emit(JobEvent::Warning { message: warning.clone() });
            }
        }
    }
}

impl JobEventSink for RecordingJobEventSink<'_> {
    fn emit(&mut self, event: JobEvent) {
        if let JobEvent::Warning { message } = &event {
            *self.emitted_warnings.entry(message.clone()).or_default() += 1;
        }
        self.inner.emit(event);
    }
}

/// Runs one normalized engine creation job for multiple source roots.
pub fn run_engine_create_job_from_sources(
    sources: &[PathBuf],
    destination: impl AsRef<Path>,
    options: &CreateOptions,
    plan_options: &PlanOptions,
    token: &CancellationToken,
    sink: &mut dyn JobEventSink,
) -> Result<CreateReport, crate::engine::ArchiveError> {
    let mut recording_sink = RecordingJobEventSink { inner: sink, emitted_warnings: HashMap::new() };
    let manifest = match plan_archives(sources, plan_options) {
        Ok(manifest) => manifest,
        Err(error) => {
            let error = crate::engine::ArchiveError::usable(crate::engine::ErrorKind::InvalidFormat, error.to_string());
            recording_sink.emit(JobEvent::Failed { message: error.to_string() });
            return Err(error);
        }
    };
    let kind = match options.format() {
        FormatId::ZIP | FormatId::SPLIT_ZIP => JobKind::ZipCreate,
        FormatId::SEVEN_Z => JobKind::SevenZCreate,
        FormatId::TAR_ZST => JobKind::TarZstdCreate,
        FormatId::TAR_GZ => JobKind::TarGzCreate,
        FormatId::TZAP => JobKind::TzapCreate,
        FormatId::APPLE_ARCHIVE => JobKind::AppleArchiveCreate,
        _ => JobKind::ArchiveExtract,
    };
    recording_sink.emit(JobEvent::Started { kind, total_bytes: Some(manifest.total_bytes) });
    let result = {
        let mut context = JobContext::new_with_progress_total(token, &mut recording_sink, Some(manifest.total_bytes));
        let request = CreateRequest::new(manifest, destination.as_ref().to_path_buf(), options.clone());
        let result = create_default_engine().and_then(|engine| engine.create(&request, &mut context));
        context.flush_progress();
        result
    };
    match result {
        Ok(report) => {
            recording_sink.emit_report_warnings_once(&report.warnings);
            recording_sink.emit(JobEvent::Completed { entries: usize::try_from(report.written_entries).unwrap_or(usize::MAX), bytes: report.written_bytes });
            Ok(report)
        }
        Err(error) => {
            if error.kind == crate::engine::ErrorKind::Cancelled {
                recording_sink.emit(JobEvent::Cancelled { message: error.message.clone() });
            } else {
                recording_sink.emit(JobEvent::Failed { message: error.to_string() });
            }
            Err(error)
        }
    }
}
