# Temporary native engine host override

This crate is the AGPL-3.0-only host crate from
[AIOStreams/engine v1.2.11](https://github.com/AIOStreams/engine/tree/89948f22de1d96ea24fbb9b42e07d1c138841e84/crates/host).
The original project and root LICENSE apply. The remaining engine crates still
use the original pinned Git dependency. Only worker.rs changes behaviour:
a VPN route change ends active streams, drains outstanding route users and
discards stale asynchronous results before the next route is used.
This is a temporary fork-local override because the engine lives in a separate
repository. Prefer a separate upstream engine change and repinning the normal
dependency before an upstream AIOStreams contribution.

Previously authorised direct operations can finish while the old route drains;
the transition is not an OS-wide instantaneous packet filter. The new route
does not fall back to direct when its WireGuard configuration is invalid.
Live egress testing on actual devices remains required.
