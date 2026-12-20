//! Network providers bounded context (mDNS, local DNS, readiness probes,
//! shared UDP bindings, exact-service TLS front-door).
//!
//! Boundary law: may depend only on `kernel` and `platform`, never on
//! `certmesh`, `workloads`, or `surfaces`.
