# TZAP single-pass compression and cancellation

## Behavior

Ordinary TZAP creation now uses the ordered-parallel writer, which compresses
source payloads once and reports progress in the emitting phase. The desktop and
CLI use zero volume-loss tolerance when output is not being split, so their
standard single-volume jobs take this path. Recipient-wrapped archives already
used the ordered-parallel writer.

Target-size splitting and nonzero volume-loss tolerance still use the existing
writer path. The single-pass writer rejects those options because it cannot
currently determine the requested volume layout in one pass.

## Cancellation cause and fix

The TZAP source reader represented a requested cancellation as an ordinary I/O
error. The writer classified source-read errors as failed entries, and its
source-recovery behavior could retry archive creation without the cancelled
entry. Cancellation now uses a typed I/O marker that the writer maps directly to
`ArchiveWriteError::Cancelled`, so cancellation exits the current writer attempt
instead of triggering source recovery.

## Verification

- `tzap-core` regression test: a cancellation from a source read returns
  `Cancelled` after one writer attempt.
- Real-input check on the `zmanager` project folder, using clean-source
  exclusions, portable metadata, and the desktop's default 5% recovery setting:
  727 entries, 54,094,120 source bytes.
- The check requested cancellation after the writer entered `EmittingPayload`.
  The create call returned cancelled 13 ms after the cancellation request.
- The real-input harness was temporary and removed after the run. The check
  exercised `zmanager-core` directly; it did not exercise the desktop window.
