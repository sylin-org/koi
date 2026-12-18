//! Windows mDNS provider backed by the official `dnsapi.dll` DNS-SD surface.
//!
//! dnsapi is a partial collaborator with the same shape as Linux resolve1: it
//! contributes the discovery read routes (continuous browse, browse-driven
//! resolution, and direct point resolution) while the publication route stays
//! with another provider. The split is evidence-driven: the 2026-09-01 lab
//! probe proved the read routes end-to-end against independent Avahi peers,
//! and equally proved that the Windows DNS Client responder answers no peer
//! queries for `DnsServiceRegister` records on this network, so claiming the
//! publication route would strand every announcement. Publication returns to
//! this provider only when a probe proves peers can resolve its records.
//! Browse uses the lower-level multicast query because `DnsServiceBrowse` does
//! not surface removal callbacks; the multicast response retains the TTL-zero
//! goodbye needed for exact cache eviction and subscriber lifecycle events.
//!
//! All dnsapi types stay inside this module; provider-neutral values cross the
//! session boundary.

use std::collections::HashMap;
use std::sync::mpsc;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use tokio::sync::{mpsc as tokio_mpsc, oneshot, watch};
use tokio_util::sync::CancellationToken;
use windows_sys::Win32::Foundation::ERROR_INVALID_PARAMETER;
use windows_sys::Win32::NetworkManagement::Dns::{
    DnsFree, DnsFreeRecordList, DnsServiceFreeInstance, DnsServiceResolve, DnsServiceResolveCancel,
    DnsStartMulticastQuery, DnsStopMulticastQuery, DNS_QUERY_RESULT, DNS_RECORDW,
    DNS_SERVICE_CANCEL, DNS_SERVICE_INSTANCE, DNS_SERVICE_RESOLVE_REQUEST, DNS_TYPE_PTR,
    MDNS_QUERY_HANDLE, MDNS_QUERY_REQUEST,
};
use windows_sys::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryW};
use windows_sys::Win32::System::Services::{
    CloseServiceHandle, OpenSCManagerW, OpenServiceW, QueryServiceStatusEx, SC_MANAGER_CONNECT,
    SERVICE_QUERY_STATUS, SERVICE_RUNNING, SERVICE_STATUS_PROCESS,
};

use crate::adapter::{
    failed_assessment, MdnsAdapter, MdnsCapabilities, MdnsProviderReport, ProbeFact, ProviderApi,
    ProviderAvailability, ProviderDescriptor, ProviderSessionState,
};
use crate::error::{MdnsError, ProviderFailure, ProviderOperation};
use crate::provider::{
    classify_dnssd_ptr, parse_service_instance_name, provider_error, Announcement, BrowseLease,
    DnsSdPtr, ProviderAddress, ProviderBrowse, ProviderEvent, ProviderService, ProviderSession,
    ProviderTask, PublicationLease,
};
use crate::Result;

const DNSAPI_PRIORITY: u16 = 200;
const HEALTH_INTERVAL: Duration = Duration::from_secs(2);
const RESOLVE_WAIT: Duration = Duration::from_secs(6);
const EVENT_BRIDGE_POLL: Duration = Duration::from_millis(50);
const BROWSE_CHANNEL_CAPACITY: usize = 512;
const HEALTH_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(1);
const BROWSE_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(8);
const CALL_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(7);

const DESCRIPTOR: ProviderDescriptor = ProviderDescriptor::new(
    "windows-dns-sd",
    DNSAPI_PRIORITY,
    ProviderApi::Win32DnsApi,
    MdnsCapabilities {
        publish: false,
        withdraw: false,
        continuous_browse: true,
        browse_resolves: true,
        direct_resolve: true,
        explicit_address: false,
    },
);

/// The dnsapi DNS-SD entry points the read routes actually call. Publication
/// exports are deliberately not required: this adapter claims browse and
/// resolve only, so a Windows build without the registration surface still
/// counts as installed for the routes Koi arms.
const REQUIRED_EXPORTS: &[&str] = &[
    "DnsStartMulticastQuery",
    "DnsStopMulticastQuery",
    "DnsServiceResolve",
    "DnsServiceResolveCancel",
    "DnsServiceFreeInstance",
];

/// The async DNS-SD calls return "pending" and deliver results through the
/// completion callback; pending is the call-level success path.
const DNS_CALL_SUCCESS: i32 = 0;
const DNS_CALL_PENDING: i32 = 9506;
/// Callback-level statuses arrive as DNS_STATUS (unsigned).
const DNS_CB_SUCCESS: u32 = 0;

#[derive(Debug, Default)]
pub struct WindowsDnsSdAdapter;

#[async_trait::async_trait]
impl MdnsAdapter for WindowsDnsSdAdapter {
    fn descriptor(&self) -> ProviderDescriptor {
        DESCRIPTOR
    }

    async fn assess(&self) -> MdnsProviderReport {
        match inspect() {
            Ok(inspection) => inspection.report,
            Err(report) => report,
        }
    }

    async fn open(&self) -> Result<Arc<dyn ProviderSession>> {
        let inspection = inspect().map_err(|report| {
            provider_error(
                DESCRIPTOR.name,
                ProviderOperation::Open,
                ProviderFailure::Unavailable,
                report.detail,
            )
        })?;
        Ok(Arc::new(DnsApiSession::start(inspection.capabilities)))
    }
}

struct DnsApiInspection {
    report: MdnsProviderReport,
    capabilities: MdnsCapabilities,
}

/// Read-only inspection of the Windows DNS Client facility. Shared by `assess`
/// and `open` so capability claims come from the same measured facts.
fn inspect() -> std::result::Result<DnsApiInspection, MdnsProviderReport> {
    let failed = |availability, detail| failed_assessment(DESCRIPTOR, availability, detail);

    let exports = export_probe();
    if !exports.complete {
        return Err(failed(
            ProviderAvailability::Absent,
            format!(
                "dnsapi.dll is missing DNS-SD entry points: {}",
                exports.missing.join(", ")
            ),
        ));
    }

    let running = dnscache_running();

    let availability = if running {
        ProviderAvailability::Ready
    } else {
        ProviderAvailability::Unavailable
    };
    let usable = availability == ProviderAvailability::Ready;
    let capabilities = if usable {
        DESCRIPTOR.capabilities
    } else {
        MdnsCapabilities::default()
    };

    // No registry multicast policy is claimed as an mDNS fact:
    // DNSClient\EnableMulticast is Microsoft's documented LLMNR switch
    // (ADMX "Turn off multicast name resolution"), not an mDNS control.
    let report = MdnsProviderReport {
        name: DESCRIPTOR.name.to_string(),
        priority: DESCRIPTOR.priority,
        api: DESCRIPTOR.api,
        availability,
        installed: ProbeFact::Yes,
        configured: ProbeFact::NotApplicable,
        running: if running {
            ProbeFact::Yes
        } else {
            ProbeFact::No
        },
        capabilities,
        session: None,
        detail: format!(
            "official Windows DNS-SD via dnsapi.dll; DNS Client (Dnscache) {}; \
             read routes only: the OS responder answers no peer queries for registered records \
             (lab probe 2026-09-01), so publication stays with another provider",
            if running { "running" } else { "stopped" },
        ),
    };
    Ok(DnsApiInspection {
        report,
        capabilities,
    })
}

struct ExportProbe {
    complete: bool,
    missing: Vec<&'static str>,
}

fn export_probe() -> &'static ExportProbe {
    static EXPORTS: OnceLock<ExportProbe> = OnceLock::new();
    EXPORTS.get_or_init(|| {
        let module = unsafe { LoadLibraryW(wide("dnsapi.dll").as_ptr()) };
        if module.is_null() {
            return ExportProbe {
                complete: false,
                missing: REQUIRED_EXPORTS.to_vec(),
            };
        }
        let mut missing: Vec<&'static str> = Vec::new();
        for name in REQUIRED_EXPORTS {
            let symbol: Vec<u8> = name.bytes().chain(std::iter::once(0)).collect();
            let proc = unsafe { GetProcAddress(module, symbol.as_ptr()) };
            if proc.is_none() {
                missing.push(name);
            }
        }
        ExportProbe {
            complete: missing.is_empty(),
            missing,
        }
    })
}

/// Whether a Windows service is running. Querying service state is read-only
/// and needs no elevation. Shared with the Bonjour adapter's assessment.
pub(crate) fn service_running(name: &str) -> bool {
    unsafe {
        let scm = OpenSCManagerW(std::ptr::null(), std::ptr::null(), SC_MANAGER_CONNECT);
        if scm.is_null() {
            return false;
        }
        let service = OpenServiceW(scm, wide(name).as_ptr(), SERVICE_QUERY_STATUS);
        if service.is_null() {
            CloseServiceHandle(scm);
            return false;
        }
        let mut status: SERVICE_STATUS_PROCESS = std::mem::zeroed();
        let mut needed = 0u32;
        let ok = QueryServiceStatusEx(
            service,
            0, // SC_STATUS_PROCESS_INFO
            &mut status as *mut SERVICE_STATUS_PROCESS as *mut u8,
            std::mem::size_of::<SERVICE_STATUS_PROCESS>() as u32,
            &mut needed,
        );
        let running = ok != 0 && status.dwCurrentState == SERVICE_RUNNING;
        CloseServiceHandle(service);
        CloseServiceHandle(scm);
        running
    }
}

/// Whether the DNS Client service, which hosts the mDNS responder, is running.
fn dnscache_running() -> bool {
    service_running("Dnscache")
}

// ── session ───────────────────────────────────────────────────────────

struct DnsApiSession {
    state_tx: watch::Sender<ProviderSessionState>,
    state_rx: watch::Receiver<ProviderSessionState>,
    capabilities: MdnsCapabilities,
    browses: DnsApiBrowseRegistry,
    calls: DnsApiCallRegistry,
    health_cancel: CancellationToken,
    health: ProviderTask,
}

impl DnsApiSession {
    fn start(capabilities: MdnsCapabilities) -> Self {
        let (state_tx, state_rx) = watch::channel(ProviderSessionState::Ready);
        let health_tx = state_tx.clone();
        let health_cancel = CancellationToken::new();
        let health_stop = health_cancel.clone();
        let health = ProviderTask::new(tokio::spawn(async move {
            let mut was_running = dnscache_running();
            let mut interval = tokio::time::interval(HEALTH_INTERVAL);
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            interval.tick().await; // the first tick fires immediately; skip it
            loop {
                tokio::select! {
                    _ = health_stop.cancelled() => break,
                    _ = interval.tick() => {}
                }
                let running = dnscache_running();
                if running == was_running {
                    continue;
                }
                if !running {
                    tracing::info!(
                        provider = DESCRIPTOR.name,
                        "DNS Client stopped; session is recovering"
                    );
                    health_tx.send_replace(ProviderSessionState::Recovering);
                } else {
                    tracing::info!(
                        provider = DESCRIPTOR.name,
                        "DNS Client returned; session is ready again"
                    );
                    health_tx.send_replace(ProviderSessionState::Ready);
                }
                was_running = running;
            }
        }));
        Self {
            state_tx,
            state_rx,
            capabilities,
            browses: DnsApiBrowseRegistry::default(),
            calls: DnsApiCallRegistry::default(),
            health_cancel,
            health,
        }
    }
}

#[async_trait::async_trait]
impl ProviderSession for DnsApiSession {
    fn descriptor(&self) -> ProviderDescriptor {
        DESCRIPTOR
    }

    fn capabilities(&self) -> MdnsCapabilities {
        self.capabilities
    }

    fn state(&self) -> watch::Receiver<ProviderSessionState> {
        self.state_rx.clone()
    }

    async fn publish(&self, _announcement: &Announcement) -> Result<Box<dyn PublicationLease>> {
        Err(provider_error(
            DESCRIPTOR.name,
            ProviderOperation::Publish,
            ProviderFailure::Unavailable,
            "publication is not claimed: the OS responder answers no peer queries for \
             dnsapi-registered records on the observed network; the route stays with another \
             provider",
        ))
    }

    async fn browse(&self, service_type: &str, is_meta: bool) -> Result<ProviderBrowse> {
        if *self.state_tx.borrow() != ProviderSessionState::Ready {
            return Err(provider_error(
                DESCRIPTOR.name,
                ProviderOperation::Browse,
                ProviderFailure::Recovering,
                "the DNS Client is recovering; browse reconnects when it returns",
            ));
        }
        let (browse, owner) = open_dnsapi_browse(service_type, is_meta).await?;
        if !self.browses.track(Arc::clone(&owner)) {
            let _ = owner.close().await;
            return Err(dnsapi_lost(
                ProviderOperation::Browse,
                "session shutdown began during browse startup",
            ));
        }
        Ok(browse)
    }

    async fn resolve(&self, name: &str, service_type: &str) -> Result<ProviderService> {
        if *self.state_tx.borrow() != ProviderSessionState::Ready {
            return Err(provider_error(
                DESCRIPTOR.name,
                ProviderOperation::Resolve,
                ProviderFailure::Recovering,
                "the DNS Client is recovering; resolution reconnects when it returns",
            ));
        }
        let (reply, task) = self
            .calls
            .start(name.to_string(), service_type.to_string())?;
        let outcome = reply.await.map_err(|_| {
            dnsapi_lost(
                ProviderOperation::Resolve,
                "resolve worker dropped its reply",
            )
        });
        let reaped = task
            .join(CALL_SHUTDOWN_TIMEOUT)
            .await
            .map_err(|detail| dnsapi_lost(ProviderOperation::Resolve, detail));
        if reaped.is_ok() {
            self.calls.release(&task);
        }
        reaped?;
        outcome?
    }

    async fn shutdown(&self) -> Result<()> {
        self.state_tx.send_replace(ProviderSessionState::Lost);
        self.health_cancel.cancel();
        let mut first_error = self
            .health
            .join(HEALTH_SHUTDOWN_TIMEOUT)
            .await
            .err()
            .map(|detail| dnsapi_lost(ProviderOperation::Shutdown, detail));
        let browses = self.browses.begin_shutdown();
        for browse in &browses {
            if let Err(error) = browse.request_stop() {
                first_error.get_or_insert(error);
            }
        }
        let browse_deadline = tokio::time::Instant::now() + BROWSE_SHUTDOWN_TIMEOUT;
        for browse in &browses {
            let remaining = browse_deadline.saturating_duration_since(tokio::time::Instant::now());
            if let Err(error) = browse.reap(remaining).await {
                first_error.get_or_insert(error);
            }
        }
        let calls = self.calls.begin_shutdown();
        let call_deadline = tokio::time::Instant::now() + CALL_SHUTDOWN_TIMEOUT;
        for call in &calls {
            let remaining = call_deadline.saturating_duration_since(tokio::time::Instant::now());
            if let Err(detail) = call.join(remaining).await {
                first_error.get_or_insert_with(|| dnsapi_lost(ProviderOperation::Shutdown, detail));
            }
        }
        if first_error.is_none() {
            self.browses.clear();
            self.calls.clear();
        }
        first_error.map_or(Ok(()), Err)
    }
}

impl Drop for DnsApiSession {
    fn drop(&mut self) {
        self.state_tx.send_replace(ProviderSessionState::Lost);
        self.health_cancel.cancel();
        self.health.abort();
        for browse in self.browses.begin_shutdown() {
            let _ = browse.request_stop();
            browse.reaper.abort();
        }
        for call in self.calls.begin_shutdown() {
            call.abort();
        }
    }
}

#[derive(Default)]
struct DnsApiCallRegistry {
    state: Mutex<DnsApiCallRegistryState>,
}

#[derive(Default)]
struct DnsApiCallRegistryState {
    shutting_down: bool,
    tasks: Vec<Arc<ProviderTask>>,
}

impl DnsApiCallRegistry {
    fn start(
        &self,
        name: String,
        service_type: String,
    ) -> Result<(
        oneshot::Receiver<Result<ProviderService>>,
        Arc<ProviderTask>,
    )> {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if state.shutting_down {
            return Err(dnsapi_lost(
                ProviderOperation::Resolve,
                "session is shutting down",
            ));
        }
        let (reply_tx, reply_rx) = oneshot::channel();
        let task = Arc::new(ProviderTask::new(tokio::task::spawn_blocking(move || {
            let _ = reply_tx.send(blocking_resolve(&name, &service_type));
        })));
        state.tasks.push(Arc::clone(&task));
        Ok((reply_rx, task))
    }

    fn release(&self, completed: &Arc<ProviderTask>) {
        self.state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .tasks
            .retain(|task| !Arc::ptr_eq(task, completed));
    }

    fn begin_shutdown(&self) -> Vec<Arc<ProviderTask>> {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        state.shutting_down = true;
        state.tasks.clone()
    }

    fn clear(&self) {
        self.state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .tasks
            .clear();
    }
}

#[derive(Default)]
struct DnsApiBrowseRegistry {
    state: Mutex<DnsApiBrowseRegistryState>,
}

#[derive(Default)]
struct DnsApiBrowseRegistryState {
    shutting_down: bool,
    owners: Vec<Arc<DnsApiBrowseOwner>>,
}

impl DnsApiBrowseRegistry {
    fn track(&self, owner: Arc<DnsApiBrowseOwner>) -> bool {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if state.shutting_down {
            return false;
        }
        state.owners.push(owner);
        true
    }

    fn begin_shutdown(&self) -> Vec<Arc<DnsApiBrowseOwner>> {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        state.shutting_down = true;
        state.owners.clone()
    }

    fn clear(&self) {
        self.state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .owners
            .clear();
    }
}

// ── browse ────────────────────────────────────────────────────────────

/// Callback-side state for one live `DnsStartMulticastQuery`. dnsapi invokes the
/// callback on its own worker thread, so the context is moved through a raw
/// pointer reclaimed only after the query is stopped.
struct BrowseContext {
    events: mpsc::Sender<BrowseObservation>,
    requested_query: String,
}

enum BrowseObservation {
    /// One PTR response, including the TTL-zero goodbye signal.
    Ptr {
        ptr: DnsSdPtr,
        removed: bool,
    },
    Terminal(i32),
}

/// # Safety
/// The pointer must come from [`into_raw_context`] and the terminal status
/// must already have been observed (or never arrive; the box then leaks
/// rather than race the callback thread).
unsafe fn into_raw_context(context: Box<BrowseContext>) -> *mut std::ffi::c_void {
    Box::into_raw(context) as *mut std::ffi::c_void
}

/// # Safety
/// The pointer must come from [`into_raw_context`] and dnsapi must no longer
/// reference the callback after the terminal status.
unsafe fn reclaim_context(raw: *mut std::ffi::c_void) {
    drop(Box::from_raw(raw as *mut BrowseContext));
}

/// The opaque query handle may move between Koi's control threads, but only
/// dnsapi dereferences its internal pointers while the query is running.
struct MulticastHandle(Box<MDNS_QUERY_HANDLE>);
unsafe impl Send for MulticastHandle {}

struct DnsApiBrowseResource {
    handle: MulticastHandle,
    context_ptr: Option<ContextPtr>,
}

struct DnsApiBrowseOwner {
    resource: Mutex<Option<DnsApiBrowseResource>>,
    cancel: CancellationToken,
    reaper: ProviderTask,
}

impl DnsApiBrowseOwner {
    fn request_stop(&self) -> Result<()> {
        self.cancel.cancel();
        let mut slot = self
            .resource
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let Some(resource) = slot.as_mut() else {
            return Ok(());
        };
        let status = unsafe { DnsStopMulticastQuery(&mut *resource.handle.0) };
        if status != DNS_CALL_SUCCESS {
            // The callback may still be reachable from dnsapi. Relinquish the
            // Rust pointer without reclaiming its allocation; that is the
            // safe quarantine for an unacknowledged native stop.
            let _ = resource.context_ptr.take();
            return Err(dnsapi_error(
                ProviderOperation::Browse,
                status,
                "DnsStopMulticastQuery failed",
            ));
        }
        if let Some(context_ptr) = resource.context_ptr.take() {
            // DnsStopMulticastQuery is the native callback barrier.
            unsafe { reclaim_context(context_ptr.0) };
        }
        slot.take();
        Ok(())
    }

    async fn close(&self) -> Result<()> {
        let release = self.request_stop();
        let reaped = self.reap(BROWSE_SHUTDOWN_TIMEOUT).await;
        release?;
        reaped
    }

    async fn reap(&self, wait: Duration) -> Result<()> {
        self.reaper
            .join(wait)
            .await
            .map_err(|detail| dnsapi_lost(ProviderOperation::Browse, detail))
    }
}

impl Drop for DnsApiBrowseOwner {
    fn drop(&mut self) {
        let _ = self.request_stop();
        self.reaper.abort();
    }
}

async fn open_dnsapi_browse(
    service_type: &str,
    _is_meta: bool,
) -> Result<(ProviderBrowse, Arc<DnsApiBrowseOwner>)> {
    let (event_tx, event_rx) = tokio_mpsc::channel(BROWSE_CHANNEL_CAPACITY);
    let (observation_tx, observation_rx) = mpsc::channel::<BrowseObservation>();

    let query_name = service_type.trim_end_matches('.').to_string();
    let cancel = CancellationToken::new();
    let mut handle = Box::new(MDNS_QUERY_HANDLE::default());

    let context_ptr = unsafe {
        into_raw_context(Box::new(BrowseContext {
            events: observation_tx,
            requested_query: query_name.clone(),
        }))
    };

    unsafe extern "system" fn browse_callback(
        query_context: *const std::ffi::c_void,
        _query_handle: *mut MDNS_QUERY_HANDLE,
        query_results: *mut DNS_QUERY_RESULT,
    ) {
        let context = unsafe { &*(query_context as *const BrowseContext) };
        if query_results.is_null() {
            let _ = context.events.send(BrowseObservation::Terminal(-1));
            return;
        }
        let results = unsafe { &mut *query_results };
        let records = results.pQueryRecords;
        if results.QueryStatus != DNS_CALL_SUCCESS {
            let _ = context
                .events
                .send(BrowseObservation::Terminal(results.QueryStatus));
            if !records.is_null() {
                unsafe { DnsFree(records.cast(), DnsFreeRecordList) };
            }
            return;
        }
        // MDNS_QUERY_REQUEST is the wide-character API even though the generated
        // DNS_QUERY_RESULT binding names its generic record pointer `DNS_RECORDA`.
        let mut current = records.cast::<DNS_RECORDW>();
        while !current.is_null() {
            let entry = unsafe { &*current };
            if entry.wType == DNS_TYPE_PTR {
                let target = unsafe { read_wide(entry.Data.PTR.pNameHost) };
                let owner = unsafe { read_wide(entry.pName) };
                if let Some(ptr) = classify_dnssd_ptr(&context.requested_query, &owner, &target) {
                    if context
                        .events
                        .send(BrowseObservation::Ptr {
                            ptr,
                            removed: ptr_is_removed(entry.dwTtl),
                        })
                        .is_err()
                    {
                        break;
                    }
                }
            }
            current = entry.pNext;
        }
        if !records.is_null() {
            unsafe { DnsFree(records.cast(), DnsFreeRecordList) };
        }
    }

    let query_wide = wide(&query_name);
    let request = MDNS_QUERY_REQUEST {
        Version: 1,
        ulRefCount: 0,
        Query: query_wide.as_ptr(),
        QueryType: DNS_TYPE_PTR,
        QueryOptions: 0,
        InterfaceIndex: 0,
        pQueryCallback: Some(browse_callback),
        pQueryContext: context_ptr.cast(),
        fAnswerReceived: 0,
        ulResendCount: 0,
    };
    let call_status = unsafe { DnsStartMulticastQuery(&request, &mut *handle) };
    if call_status != DNS_CALL_SUCCESS {
        unsafe { reclaim_context(context_ptr) };
        return Err(dnsapi_error(
            ProviderOperation::Browse,
            call_status,
            "DnsStartMulticastQuery rejected the query",
        ));
    }
    // Reap observations on a blocking thread: meta observations surface service
    // types, ordinary observations are resolved (the Apple browse+resolve
    // two-step) before surfacing. The cancel token breaks the wait so shutdown
    // cannot hang on a silent channel.
    let reap_cancel = cancel.clone();
    let mut instances = ResolvedInstances::default();
    let reaper = ProviderTask::new(tokio::task::spawn_blocking(move || loop {
        if reap_cancel.is_cancelled() {
            break;
        }
        match observation_rx.recv_timeout(EVENT_BRIDGE_POLL) {
            Ok(BrowseObservation::Terminal(status)) => {
                tracing::debug!(
                    provider = DESCRIPTOR.name,
                    status,
                    "dnsapi multicast browse stream ended"
                );
                break;
            }
            Ok(BrowseObservation::Ptr { ptr, removed }) => match ptr {
                DnsSdPtr::ServiceType { service_type } => {
                    let event = if removed {
                        ProviderEvent::Removed {
                            name: service_type,
                            service_type: String::new(),
                        }
                    } else {
                        ProviderEvent::Found(ProviderService {
                            name: service_type,
                            service_type: String::new(),
                            host: None,
                            addresses: Vec::new(),
                            port: None,
                            txt: HashMap::new(),
                        })
                    };
                    if event_tx.blocking_send(event).is_err() {
                        break;
                    }
                }
                DnsSdPtr::Instance {
                    full_name,
                    name,
                    service_type,
                } => {
                    if removed {
                        instances.removed(&name, &service_type);
                        if event_tx
                            .blocking_send(ProviderEvent::Removed { name, service_type })
                            .is_err()
                        {
                            break;
                        }
                        continue;
                    }
                    // Every PTR answer, including the announcement of a peer
                    // that restarted on a new port, is resolved again, so SRV
                    // changes arrive here; the merge decides what is news.
                    match blocking_resolve(&full_name, &service_type) {
                        Ok(service) => {
                            let Some(event) = instances.resolved(service, Instant::now()) else {
                                continue;
                            };
                            if event_tx.blocking_send(event).is_err() {
                                break;
                            }
                        }
                        Err(error) => {
                            tracing::debug!(
                                provider = DESCRIPTOR.name,
                                instance = %full_name,
                                %error,
                                "browse resolve failed; instance stays unresolved"
                            );
                        }
                    }
                }
            },
            Err(mpsc::RecvTimeoutError::Timeout) => continue,
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
        }
    }));

    let owner = Arc::new(DnsApiBrowseOwner {
        resource: Mutex::new(Some(DnsApiBrowseResource {
            handle: MulticastHandle(handle),
            context_ptr: Some(ContextPtr(context_ptr)),
        })),
        cancel,
        reaper,
    });

    let browse = ProviderBrowse::new(
        event_rx,
        Box::new(DnsApiBrowseLease {
            owner: Arc::clone(&owner),
            active: true,
        }),
    );
    Ok((browse, owner))
}

fn ptr_is_removed(ttl: u32) -> bool {
    ttl == 0
}

/// Instances one browse has resolved, so each answer merges into what is
/// known instead of replacing it.
///
/// `DnsServiceResolve` reports at most one IPv4 and one IPv6 address, and for
/// a dual-stack or multi-homed peer successive answers carry different ones
/// (measured on Windows 11: one second an IPv4 address, the next only a ULA
/// IPv6 one). The newest answer names the host, port and TXT. The addresses
/// are every address seen for that host that is still fresh, in first-seen
/// order. An address goes stale only once it has been missing for
/// [`ADDRESS_HOLD`] and for [`ADDRESS_HOLD_ANSWERS`] answers, so neither a
/// burst of answers nor a long quiet spell drops it early. A new host starts
/// a fresh set. An event leaves only when the merged record changes.
#[derive(Default)]
struct ResolvedInstances {
    instances: HashMap<(String, String), ResolvedInstance>,
}

struct ResolvedInstance {
    host: Option<String>,
    seen: Vec<SeenAddress>,
    answers: u64,
    emitted: Option<ProviderService>,
}

struct SeenAddress {
    address: ProviderAddress,
    at: Instant,
    answer: u64,
}

/// The mDNS host-record TTL (RFC 6762 section 10).
const ADDRESS_HOLD: Duration = Duration::from_secs(120);
const ADDRESS_HOLD_ANSWERS: u64 = 16;

fn instance_key(name: &str, service_type: &str) -> (String, String) {
    (
        name.to_ascii_lowercase(),
        service_type.trim_end_matches('.').to_ascii_lowercase(),
    )
}

impl ResolvedInstances {
    fn resolved(&mut self, service: ProviderService, now: Instant) -> Option<ProviderEvent> {
        let instance = self
            .instances
            .entry(instance_key(&service.name, &service.service_type))
            .or_insert_with(|| ResolvedInstance {
                host: service.host.clone(),
                seen: Vec::new(),
                answers: 0,
                emitted: None,
            });
        if instance.host != service.host {
            instance.host = service.host.clone();
            instance.seen.clear();
        }
        instance.answers += 1;
        let answer = instance.answers;
        for address in &service.addresses {
            match instance
                .seen
                .iter_mut()
                .find(|seen| seen.address.address == address.address)
            {
                Some(seen) => {
                    seen.address = address.clone();
                    seen.at = now;
                    seen.answer = answer;
                }
                None => instance.seen.push(SeenAddress {
                    address: address.clone(),
                    at: now,
                    answer,
                }),
            }
        }
        instance.seen.retain(|seen| {
            now.duration_since(seen.at) < ADDRESS_HOLD
                || answer - seen.answer < ADDRESS_HOLD_ANSWERS
        });
        let merged = ProviderService {
            addresses: instance
                .seen
                .iter()
                .map(|seen| seen.address.clone())
                .collect(),
            ..service
        };
        if instance.emitted.as_ref() == Some(&merged) {
            return None;
        }
        instance.emitted = Some(merged.clone());
        Some(ProviderEvent::Resolved(merged))
    }

    fn removed(&mut self, name: &str, service_type: &str) {
        self.instances.remove(&instance_key(name, service_type));
    }
}

/// Owned raw context pointer handed to dnsapi. Send is sound because the query
/// is stopped before the owning lease reclaims it.
struct ContextPtr(*mut std::ffi::c_void);
unsafe impl Send for ContextPtr {}

struct DnsApiBrowseLease {
    owner: Arc<DnsApiBrowseOwner>,
    active: bool,
}

#[async_trait::async_trait]
impl BrowseLease for DnsApiBrowseLease {
    fn provider_name(&self) -> &'static str {
        DESCRIPTOR.name
    }

    async fn close(&mut self) -> Result<()> {
        if self.active {
            self.owner.close().await?;
            self.active = false;
        }
        Ok(())
    }
}

impl Drop for DnsApiBrowseLease {
    fn drop(&mut self) {
        if self.active {
            let _ = self.owner.request_stop();
            self.owner.reaper.abort();
        }
    }
}

// ── resolve ───────────────────────────────────────────────────────────

struct ResolveRuntime {
    cancel: DNS_SERVICE_CANCEL,
    reply: mpsc::Sender<(u32, *const DNS_SERVICE_INSTANCE)>,
}

/// Resolve one instance through `DnsServiceResolve`, returning full service
/// data only after dnsapi delivered its completion callback.
fn blocking_resolve(instance_full_name: &str, service_type: &str) -> Result<ProviderService> {
    let (reply_tx, reply_rx) = mpsc::channel::<(u32, *const DNS_SERVICE_INSTANCE)>();
    let runtime = Box::new(ResolveRuntime {
        cancel: DNS_SERVICE_CANCEL {
            reserved: std::ptr::null_mut(),
        },
        reply: reply_tx,
    });
    let runtime_ptr = Box::into_raw(runtime);

    unsafe extern "system" fn resolve_callback(
        status: u32,
        query_context: *const std::ffi::c_void,
        instance: *const DNS_SERVICE_INSTANCE,
    ) {
        let runtime = unsafe { &*(query_context as *const ResolveRuntime) };
        let _ = runtime.reply.send((status, instance));
    }

    let mut query_name = wide(instance_full_name);
    let request = DNS_SERVICE_RESOLVE_REQUEST {
        Version: 1,
        InterfaceIndex: 0,
        QueryName: query_name.as_mut_ptr(),
        pResolveCompletionCallback: Some(resolve_callback),
        pQueryContext: runtime_ptr as *mut std::ffi::c_void,
    };
    // SAFETY: runtime_ptr stays valid for the whole operation; the cancel
    // field's address is stable from here until DnsServiceResolveCancel.
    let call_status = unsafe { DnsServiceResolve(&request, &raw mut (*runtime_ptr).cancel) };

    if call_status != DNS_CALL_SUCCESS && call_status != DNS_CALL_PENDING {
        unsafe { drop(Box::from_raw(runtime_ptr)) };
        return Err(dnsapi_error(
            ProviderOperation::Resolve,
            call_status,
            "DnsServiceResolve rejected the query",
        ));
    }

    let outcome = reply_rx.recv_timeout(RESOLVE_WAIT);
    let mut timed_out = false;
    if outcome.is_err() {
        timed_out = true;
        // SAFETY: the runtime is still alive at this point.
        unsafe { DnsServiceResolveCancel(&raw const (*runtime_ptr).cancel) };
        // Give the cancel a moment to deliver the terminal callback so no
        // reply races the reclaim.
        let _ = reply_rx.recv_timeout(Duration::from_millis(500));
    }
    // SAFETY: every send has happened (or the operation was cancelled above);
    // reclaiming now cannot race a callback that will never run.
    let runtime = unsafe { Box::from_raw(runtime_ptr) };
    drop(runtime);

    match outcome {
        Ok((DNS_CB_SUCCESS, instance)) if !instance.is_null() => unsafe {
            let service = instance_to_service(instance, service_type);
            DnsServiceFreeInstance(instance);
            service
        },
        Ok((status, _)) => Err(dnsapi_error(
            ProviderOperation::Resolve,
            status as i32,
            "DnsServiceResolve completed with an error",
        )),
        Err(_) if timed_out => Err(provider_error(
            DESCRIPTOR.name,
            ProviderOperation::Resolve,
            ProviderFailure::Timeout,
            format!("DnsServiceResolve completion exceeded {RESOLVE_WAIT:?}"),
        )),
        Err(_) => Err(provider_error(
            DESCRIPTOR.name,
            ProviderOperation::Resolve,
            ProviderFailure::Lost,
            "DnsServiceResolve callback channel closed",
        )),
    }
}

/// Project a completed dnsapi instance onto provider-neutral service data.
///
/// # Safety
/// `instance` must be a live dnsapi allocation whose callback already ran.
unsafe fn instance_to_service(
    instance: *const DNS_SERVICE_INSTANCE,
    _service_type: &str,
) -> Result<ProviderService> {
    let full_name = read_wide((*instance).pszInstanceName);
    if full_name.is_empty() {
        return Err(provider_error(
            DESCRIPTOR.name,
            ProviderOperation::Resolve,
            ProviderFailure::Protocol,
            "resolved instance carries no name",
        ));
    }
    let (name, service_type) = parse_service_instance_name(&full_name).ok_or_else(|| {
        provider_error(
            DESCRIPTOR.name,
            ProviderOperation::Resolve,
            ProviderFailure::Protocol,
            format!("resolved instance has an invalid DNS-SD name: {full_name}"),
        )
    })?;
    let mut addresses = Vec::new();
    if !(*instance).ip4Address.is_null() {
        let octets = (*(*instance).ip4Address).to_le_bytes();
        addresses.push(ProviderAddress {
            address: std::net::IpAddr::V4(std::net::Ipv4Addr::new(
                octets[0], octets[1], octets[2], octets[3],
            )),
            interface_index: None,
            interface_name: None,
        });
    }
    if !(*instance).ip6Address.is_null() {
        let bytes = std::slice::from_raw_parts((*instance).ip6Address as *const u8, 16);
        if let Ok(octets) = <[u8; 16]>::try_from(bytes) {
            addresses.push(ProviderAddress {
                address: std::net::IpAddr::V6(std::net::Ipv6Addr::from(octets)),
                interface_index: None,
                interface_name: None,
            });
        }
    }
    let mut txt = HashMap::new();
    let count = (*instance).dwPropertyCount as usize;
    for index in 0..count {
        let key = read_wide(*(*instance).keys.add(index));
        let value = read_wide(*(*instance).values.add(index));
        if !key.is_empty() {
            txt.insert(key, value);
        }
    }
    Ok(ProviderService {
        name,
        service_type,
        host: non_empty(read_wide((*instance).pszHostName)),
        addresses,
        port: ((*instance).wPort != 0).then_some((*instance).wPort),
        txt,
    })
}

fn non_empty(value: String) -> Option<String> {
    (!value.is_empty()).then_some(value)
}

// ── shared helpers ────────────────────────────────────────────────────

fn wide(value: &str) -> Vec<u16> {
    value.encode_utf16().chain(std::iter::once(0)).collect()
}

/// # Safety
/// `ptr` must point to a NUL-terminated UTF-16 string owned by dnsapi, or null.
unsafe fn read_wide(ptr: *const u16) -> String {
    if ptr.is_null() {
        return String::new();
    }
    let mut len = 0usize;
    while *ptr.add(len) != 0 {
        len += 1;
    }
    String::from_utf16_lossy(std::slice::from_raw_parts(ptr, len))
}

fn dnsapi_error(operation: ProviderOperation, status: i32, what: &str) -> MdnsError {
    let failure = if status == ERROR_INVALID_PARAMETER as i32 {
        ProviderFailure::Rejected
    } else {
        ProviderFailure::Protocol
    };
    provider_error(
        DESCRIPTOR.name,
        operation,
        failure,
        format!("{what} (dnsapi status {status})"),
    )
}

fn dnsapi_lost(operation: ProviderOperation, detail: impl Into<String>) -> MdnsError {
    provider_error(DESCRIPTOR.name, operation, ProviderFailure::Lost, detail)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn descriptor_claims_only_proven_read_routes() {
        let capabilities = DESCRIPTOR.capabilities;
        assert!(capabilities.continuous_browse);
        assert!(capabilities.browse_resolves);
        assert!(capabilities.direct_resolve);
        assert!(!capabilities.publish);
        assert!(!capabilities.withdraw);
        assert!(!capabilities.explicit_address);
        assert!(!capabilities.satisfies_provider_contract());
    }

    #[test]
    fn instance_labels_preserve_escaped_dns_label_boundaries() {
        assert_eq!(
            parse_service_instance_name(r"Koi\032MCP\.test._mcp._tcp.local."),
            Some(("Koi MCP.test".to_string(), "_mcp._tcp.local.".to_string()))
        );
        assert_eq!(parse_service_instance_name("plainname"), None);
    }

    #[test]
    fn ttl_zero_ptrs_normalize_to_removed_events() {
        assert!(ptr_is_removed(0));
        assert!(!ptr_is_removed(1));
        assert!(classify_dnssd_ptr(
            "_koi-ph4._tcp.local.",
            "_other._tcp.local.",
            "Peer One._other._tcp.local."
        )
        .is_none());
    }

    fn answer(port: u16, addresses: &[&str]) -> ProviderService {
        ProviderService {
            name: "tag".to_string(),
            service_type: "_koi-certmesh._tcp.local.".to_string(),
            host: Some("peer.local".to_string()),
            addresses: addresses
                .iter()
                .map(|address| ProviderAddress {
                    address: address.parse().unwrap(),
                    interface_index: None,
                    interface_name: None,
                })
                .collect(),
            port: Some(port),
            txt: HashMap::new(),
        }
    }

    fn emitted(event: Option<ProviderEvent>) -> (Option<u16>, Vec<String>) {
        let Some(ProviderEvent::Resolved(service)) = event else {
            panic!("expected Resolved, got {event:?}");
        };
        let addresses = service
            .addresses
            .iter()
            .map(|address| address.address.to_string())
            .collect();
        (service.port, addresses)
    }

    /// Bug seen on this host: successive `DnsServiceResolve` answers for one
    /// dual-stack peer each carried a single, different address, and each
    /// replaced the record. A partial answer must not drop a fresh address,
    /// a repeat must not churn the snapshot, a restart on a new port must
    /// still come out, and an address the peer stopped answering with goes.
    #[test]
    fn partial_answers_merge_and_a_new_port_still_comes_out() {
        let mut instances = ResolvedInstances::default();
        let start = Instant::now();
        let first = instances.resolved(answer(5662, &["192.0.2.7"]), start);
        assert_eq!(emitted(first), (Some(5662), vec!["192.0.2.7".to_string()]));
        let both = instances.resolved(answer(5662, &["2001:db8::7"]), start);
        assert_eq!(
            emitted(both).1,
            ["192.0.2.7".to_string(), "2001:db8::7".to_string()]
        );
        assert_eq!(
            instances.resolved(answer(5662, &["192.0.2.7"]), start),
            None
        );
        let moved = instances.resolved(answer(5672, &["2001:db8::7"]), start);
        assert_eq!(
            emitted(moved),
            (
                Some(5672),
                vec!["192.0.2.7".to_string(), "2001:db8::7".to_string()]
            )
        );

        let later = start + ADDRESS_HOLD;
        // 192.0.2.7 was last in answer 3; answer 19 is the sixteenth without it.
        for _ in 2..ADDRESS_HOLD_ANSWERS {
            instances.resolved(answer(5672, &["2001:db8::7"]), later);
        }
        let aged = instances.resolved(answer(5672, &["2001:db8::7"]), later);
        assert_eq!(emitted(aged).1, ["2001:db8::7".to_string()]);
    }

    #[test]
    fn shutdown_registry_rejects_a_new_unowned_resolve_worker() {
        let calls = DnsApiCallRegistry::default();
        assert!(calls.begin_shutdown().is_empty());
        assert!(calls
            .start("late".to_string(), "_late._tcp.local.".to_string())
            .is_err());
    }

    #[tokio::test]
    #[ignore = "requires the Windows DNS Client facility"]
    async fn real_dnsapi_report_declares_read_routes_only() {
        let report = WindowsDnsSdAdapter.assess().await;
        assert_eq!(report.name, DESCRIPTOR.name);
        assert_eq!(report.api, ProviderApi::Win32DnsApi);
        assert_eq!(report.running, ProbeFact::Yes);
        assert!(report.capabilities.continuous_browse);
        assert!(!report.capabilities.publish);
    }

    #[tokio::test]
    #[ignore = "requires a live physical DNS-SD peer and KOI_REAL_MDNS_TEST_TYPE/NAME"]
    async fn real_multicast_browse_observes_resolve_and_withdrawal() {
        let service_type = std::env::var("KOI_REAL_MDNS_TEST_TYPE")
            .expect("KOI_REAL_MDNS_TEST_TYPE must name a live physical service type");
        let expected_name = std::env::var("KOI_REAL_MDNS_TEST_NAME")
            .expect("KOI_REAL_MDNS_TEST_NAME must name the run-owned physical publication");
        let (mut browse, registration) = open_dnsapi_browse(&service_type, false)
            .await
            .expect("open multicast browse");
        tokio::time::timeout(Duration::from_secs(15), async {
            loop {
                match browse.recv().await.expect("browse stream ended") {
                    ProviderEvent::Resolved(service) if service.name == expected_name => break,
                    _ => {}
                }
            }
        })
        .await
        .expect("network resolution timeout");
        println!("READY_FOR_WITHDRAWAL");
        tokio::time::timeout(Duration::from_secs(20), async {
            loop {
                match browse.recv().await.expect("browse stream ended") {
                    ProviderEvent::Removed { name, .. } if name == expected_name => break,
                    _ => {}
                }
            }
        })
        .await
        .expect("network withdrawal timeout");
        browse.close().await.expect("close multicast browse");
        registration
            .close()
            .await
            .expect("browse owner remains idempotently reaped");
    }
}
