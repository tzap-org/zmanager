# ADR 023: Shared native FFI contract

**Status:** Accepted; implementation in progress  
**Date:** 2026-12-05

## Context

The Swift GUI and the Android/iOS mobile apps consume the public
`zmanager-ffi` UniFFI component. Mobile also links `zmanager-mobile-ffi` for
identity, platform key wrapping, and mobile-owned state. Both components had
archive-session and job operations with the same exported UniFFI names. The
duplicate names could coexist in Kotlin packages, but collide in the mobile
Swift target when both generated components are compiled together. Some shared
job DTOs were also named `MobileJob*` in the public bridge.

The bridge contract needs to describe compatibility directly and make the
shared and mobile-only seams clear without moving platform-specific secrets or
mobile lifecycle policy into the public surface.

## Decision

1. `zmanager-core` remains the source of archive behavior and safety rules.
2. `zmanager-ffi` is the shared native archive contract consumed by GUI and
   mobile. Shared job types use product-neutral `ArchiveJob*` names.
3. The shared bridge reports an explicit contract major/minor version and
   capability identifiers through `bridgeInfo()`. The major is the
   compatibility boundary; capabilities advertise optional build features.
   The Cargo package version is reported separately as build metadata.
4. `zmanager-mobile-ffi` remains the adapter for mobile identity/key-wrapper
   integration and mobile-owned persistence/lifecycle. Its archive extension
   functions and DTOs use `mobile`/`Mobile` names so both UniFFI components can
   be linked into one app without global Swift symbol collisions.
5. Native bridge bindings are generated from their UDL files. Release checks
   must validate the public contract version/capabilities and compile both
   components in the mobile application.
6. Desktop continues to call `zmanager-core` directly for its archive
   workflows; this FFI contract does not replace its Tauri command adapter.

## Upgrade rules

- Additive fields or capabilities can be introduced within a contract major
  only when supported by UniFFI and the checked-in bindings. A minor version
  increment records the contract addition.
- Removing or changing the meaning/type of an existing exported operation or
  DTO requires a contract major increment and coordinated consumer migration.
- Optional operations are gated by capability identifiers, not assumptions
  based on a crate version string.
- Binding regeneration and native compilation are one change across the
  shared FFI, GUI, and mobile repositories; generated bindings are never
  edited by hand.

## Consequences

Consumers can check the bridge contract before using optional features, and
the public and private mobile components have distinct generated symbol
spaces. The mobile archive extension remains a separate schema for now; it
must be kept aligned with shared archive semantics by contract tests until
those operations can be delegated through one common service boundary.
