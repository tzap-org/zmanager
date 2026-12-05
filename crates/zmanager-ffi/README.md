# zmanager-ffi

UniFFI-based native bridge for ZManager, exposing shared archive operations to
the Swift GUI and Android/iOS clients. Archive behavior and safety remain in
`zmanager-core`; this crate owns DTO translation and the native contract.

`bridgeInfo()` reports the FFI contract major/minor version, build version, and
available capability identifiers. Consumers should require a matching major
version and check capabilities before calling optional operations. Contract
changes are documented in [ADR 023](../../docs/adr/023-shared-native-ffi-contract.md).

Regenerate native bindings from the UDL with `scripts/regenerate-bindings.sh`.
Do not hand-edit generated Swift or Kotlin files. The mobile app also links a
private adapter for platform key wrappers and mobile-owned state; its exported
archive extension is namespaced to avoid collisions with this shared bridge.
