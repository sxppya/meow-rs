//! Process-wide self-bypass socket hook registry.
//!
//! Ported from liuran001/mihomo (GPL-3.0): the registry mirrors
//! `component/dialer/socket_protect.go` (`RegisterSocketProtectFunc` /
//! `ApplySocketProtect`, multi-owner, idempotent cleanup), and the hook
//! contract mirrors `common/ebpf/self_bypass.go` `RegisterSocket` — one
//! `SO_COOKIE` read plus one `cgroup_socket_bypass` map update per
//! socket, performed before `connect()` / first send so the eBPF cgroup
//! hooks never capture meow's own outbound traffic. This file is
//! GPL-3.0; see `docs/ebpf-port.md`.
//!
//! The eBPF listener (`meow-listener`, `listener-ebpf` feature) is the
//! registrant: one hook per local-scope backend, registered before the
//! cgroup programs attach and removed when the listener stops. Every
//! outbound socket meow opens through this module's dialer
//! ([`super::connect_tcp`] / [`super::connect_tcp_host`] /
//! [`super::bind_udp`] / [`super::bind_udp_for_peer`]) is offered to
//! every registered hook before it connects or binds. Socket sites
//! outside the dialer can call [`apply_self_bypass`] on their fd before
//! `connect()` / first send for the same treatment.
//!
//! Semantics, matching upstream:
//! - **Multi-owner.** Each registration is independent; registering the
//!   same hook twice calls it twice (two eBPF instances each maintain
//!   their own bypass map). Dropping the [`SelfBypassHookGuard`]
//!   unregisters exactly that one registration, idempotently.
//! - **Fail-closed.** A hook error aborts the dial/bind, like upstream's
//!   control-chain error. An unregistered socket would be captured by
//!   our own cgroup hooks and loop, so silently continuing is worse
//!   than failing the one dial. All hooks still run even if one fails
//!   (upstream `errors.Join`), so one instance's failure does not leave
//!   another instance's map missing the socket.
//! - **Zero-cost when unused.** With no hook registered,
//!   [`self_bypass_active`] is one relaxed atomic load and the dialer
//!   keeps its plain-Tokio fast path; no lock is taken.
//! - **Cleanup is the registrant's data plane.** Entries are removed by
//!   the cgroup `sock_release` program when attached, otherwise they
//!   age out of the LRU bypass map (upstream's `lru_fallback` mode).
//!   Cookies are unique per socket, so a stale entry never matches a
//!   later socket; duplicate registration of one socket is an idempotent
//!   map update, so no reference counting is needed.
//!
//! The dialer integration is wired on Linux and Android (the platforms
//! with the eBPF data plane). On other platforms the registry still
//! works for explicit [`apply_self_bypass`] callers, but
//! [`super::connect_tcp`] / [`super::bind_udp`] do not consult it.

use std::collections::HashMap;
use std::io;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use parking_lot::RwLock;

#[cfg(unix)]
use std::os::fd::RawFd;
#[cfg(not(unix))]
type RawFd = i32;

/// One self-bypass registrant (an eBPF local-scope backend). Called on
/// every outbound socket fd just before `connect()` / `bind()`.
///
/// Implementations must not block — the call runs on the async runtime
/// worker that is dialing the socket. Returning `Err` aborts the
/// dial/bind (fail-closed; see module docs).
pub trait SelfBypassHook: Send + Sync {
    /// Register `fd`'s socket as self-bypassed (read its `SO_COOKIE`
    /// and record it in the bypass map).
    fn register_socket(&self, fd: RawFd) -> io::Result<()>;
}

/// The owner table. Kept as a plain struct (not only a global) so the
/// registration semantics are unit-testable without touching
/// process-global state.
#[derive(Default)]
struct HookRegistry {
    next: u64,
    hooks: HashMap<u64, Arc<dyn SelfBypassHook>>,
}

impl HookRegistry {
    fn register(&mut self, hook: Arc<dyn SelfBypassHook>) -> u64 {
        self.next += 1;
        let id = self.next;
        self.hooks.insert(id, hook);
        id
    }

    /// Remove one registration. Returns whether it was still present,
    /// so double-unregister is a detectable no-op, not an error.
    fn unregister(&mut self, id: u64) -> bool {
        self.hooks.remove(&id).is_some()
    }

    fn snapshot(&self) -> Vec<Arc<dyn SelfBypassHook>> {
        self.hooks.values().cloned().collect()
    }
}

/// Run every hook in `hooks` against `fd`, even after a failure
/// (upstream `errors.Join`): each registrant owns a separate bypass
/// map, and skipping the rest would leave their maps missing a socket
/// that is about to connect anyway if the caller ignores the error.
/// One failure is returned as-is; several are joined into one message.
fn apply_hooks(hooks: &[Arc<dyn SelfBypassHook>], fd: RawFd) -> io::Result<()> {
    let mut errors: Vec<io::Error> = Vec::new();
    for hook in hooks {
        if let Err(e) = hook.register_socket(fd) {
            errors.push(e);
        }
    }
    match errors.len() {
        0 => Ok(()),
        1 => Err(errors.pop().expect("one error")),
        _ => Err(io::Error::other(format!(
            "self-bypass registration failed for {} hooks: {}",
            errors.len(),
            errors
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join("; ")
        ))),
    }
}

static REGISTRY: RwLock<Option<HookRegistry>> = RwLock::new(None);
/// Live registration count, maintained under the registry lock so the
/// dialer fast path can skip the lock entirely when no eBPF listener
/// is running.
static ACTIVE_HOOKS: AtomicUsize = AtomicUsize::new(0);

/// Whether any self-bypass hook is registered. One relaxed atomic
/// load; the dialer checks this before deciding it must create the
/// socket itself (so the fd exists before `connect()`).
pub fn self_bypass_active() -> bool {
    ACTIVE_HOOKS.load(Ordering::Relaxed) > 0
}

/// Register one self-bypass hook owner. The returned guard owns the
/// registration: dropping it unregisters (idempotently — the guard
/// unregisters at most once). Register before attaching any
/// interception that could capture this process's sockets, mirroring
/// upstream's prepare-then-attach order.
pub fn register_self_bypass_hook(hook: Arc<dyn SelfBypassHook>) -> SelfBypassHookGuard {
    let mut registry = REGISTRY.write();
    let registry = registry.get_or_insert_with(HookRegistry::default);
    let id = registry.register(hook);
    ACTIVE_HOOKS.store(registry.hooks.len(), Ordering::Relaxed);
    SelfBypassHookGuard { id: Some(id) }
}

/// RAII registration handle returned by [`register_self_bypass_hook`].
pub struct SelfBypassHookGuard {
    id: Option<u64>,
}

impl SelfBypassHookGuard {
    /// Unregister now instead of at drop. Idempotent.
    pub fn unregister(mut self) {
        self.unregister_inner();
    }

    fn unregister_inner(&mut self) {
        let Some(id) = self.id.take() else {
            return;
        };
        let mut registry = REGISTRY.write();
        if let Some(registry) = registry.as_mut() {
            registry.unregister(id);
            ACTIVE_HOOKS.store(registry.hooks.len(), Ordering::Relaxed);
        }
    }
}

impl Drop for SelfBypassHookGuard {
    fn drop(&mut self) {
        self.unregister_inner();
    }
}

impl std::fmt::Debug for SelfBypassHookGuard {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SelfBypassHookGuard")
            .field("registered", &self.id.is_some())
            .finish()
    }
}

/// Offer `fd` to every registered self-bypass hook. No-op (one atomic
/// load) when none is registered. Call before `connect()` / first
/// send; a hook error should abort the dial (fail-closed).
pub fn apply_self_bypass(fd: RawFd) -> io::Result<()> {
    if !self_bypass_active() {
        return Ok(());
    }
    // Snapshot under the read lock, run hooks unlocked: a hook must be
    // free to (un)register re-entrantly without deadlocking, and the
    // lock is never held across a syscall.
    let hooks = {
        let registry = REGISTRY.read();
        match registry.as_ref() {
            Some(registry) => registry.snapshot(),
            None => Vec::new(),
        }
    };
    apply_hooks(&hooks, fd)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;
    use std::sync::Mutex;

    #[derive(Default)]
    struct RecordingHook {
        fds: Mutex<Vec<RawFd>>,
        fail: bool,
    }

    impl SelfBypassHook for RecordingHook {
        fn register_socket(&self, fd: RawFd) -> io::Result<()> {
            self.fds.lock().unwrap().push(fd);
            if self.fail {
                Err(io::Error::other("register failed"))
            } else {
                Ok(())
            }
        }
    }

    #[test]
    fn registry_register_apply_unregister() {
        let mut registry = HookRegistry::default();
        let hook = Arc::new(RecordingHook::default());
        let id = registry.register(hook.clone() as Arc<dyn SelfBypassHook>);

        apply_hooks(&registry.snapshot(), 42).unwrap();
        assert_eq!(*hook.fds.lock().unwrap(), vec![42]);

        assert!(registry.unregister(id));
        // Double-unregister is a no-op, not an error (guard idempotence).
        assert!(!registry.unregister(id));
        apply_hooks(&registry.snapshot(), 43).unwrap();
        assert_eq!(*hook.fds.lock().unwrap(), vec![42]);
    }

    #[test]
    fn duplicate_registration_calls_hook_per_owner() {
        // Two eBPF instances (or the same hook registered twice) each
        // own a registration; upstream keys hooks by owner id, not by
        // identity, so both run and unregistering one leaves the other.
        let mut registry = HookRegistry::default();
        let hook = Arc::new(RecordingHook::default());
        let first = registry.register(hook.clone() as Arc<dyn SelfBypassHook>);
        let _second = registry.register(hook.clone() as Arc<dyn SelfBypassHook>);

        apply_hooks(&registry.snapshot(), 7).unwrap();
        assert_eq!(*hook.fds.lock().unwrap(), vec![7, 7]);

        assert!(registry.unregister(first));
        apply_hooks(&registry.snapshot(), 8).unwrap();
        assert_eq!(*hook.fds.lock().unwrap(), vec![7, 7, 8]);
    }

    #[test]
    fn hook_failure_still_runs_remaining_hooks() {
        let mut registry = HookRegistry::default();
        let failing = Arc::new(RecordingHook {
            fail: true,
            ..Default::default()
        });
        let ok = Arc::new(RecordingHook::default());
        registry.register(failing.clone() as Arc<dyn SelfBypassHook>);
        registry.register(ok.clone() as Arc<dyn SelfBypassHook>);

        let err = apply_hooks(&registry.snapshot(), 9).unwrap_err();
        assert!(err.to_string().contains("register failed"), "{err}");
        // Both owners saw the socket despite the failure.
        assert_eq!(*failing.fds.lock().unwrap(), vec![9]);
        assert_eq!(*ok.fds.lock().unwrap(), vec![9]);
    }

    #[test]
    fn multiple_hook_failures_are_joined() {
        let hooks: Vec<Arc<dyn SelfBypassHook>> = vec![
            Arc::new(RecordingHook {
                fail: true,
                ..Default::default()
            }),
            Arc::new(RecordingHook {
                fail: true,
                ..Default::default()
            }),
        ];
        let err = apply_hooks(&hooks, 9).unwrap_err();
        assert!(err.to_string().contains("2 hooks"), "{err}");
    }

    #[test]
    fn apply_with_no_hooks_is_noop() {
        apply_hooks(&[], 9).unwrap();
    }

    /// Global-registry lifecycle: active flag follows registration,
    /// guard drop unregisters. Serialised against the other
    /// process-global dialer tests; the hook itself always succeeds so
    /// a concurrent loopback dial in another test binary thread is
    /// unaffected either way.
    #[cfg(unix)]
    #[tokio::test]
    async fn global_registry_guard_lifecycle() {
        let _state = super::super::TEST_DIAL_STATE_LOCK.lock().await;
        assert!(!self_bypass_active());
        apply_self_bypass(9).unwrap();

        let calls = Arc::new(AtomicUsize::new(0));
        struct Counting(Arc<AtomicUsize>);
        impl SelfBypassHook for Counting {
            fn register_socket(&self, _fd: RawFd) -> io::Result<()> {
                self.0.fetch_add(1, Ordering::Relaxed);
                Ok(())
            }
        }
        let guard = register_self_bypass_hook(Arc::new(Counting(Arc::clone(&calls))));
        assert!(self_bypass_active());
        apply_self_bypass(9).unwrap();
        assert_eq!(calls.load(Ordering::Relaxed), 1);

        drop(guard);
        assert!(!self_bypass_active());
        apply_self_bypass(9).unwrap();
        assert_eq!(calls.load(Ordering::Relaxed), 1);
    }

    /// Dialer integration (Linux): with a hook registered,
    /// `connect_tcp` and `bind_udp_for_peer` must offer the real
    /// socket fd to the hook before connecting/binding, and a hook
    /// failure must fail the dial closed. Without a hook the plain
    /// fast paths run (covered by the existing socket_protect tests).
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn dialer_offers_sockets_to_hook_and_fails_closed() {
        let _state = super::super::TEST_DIAL_STATE_LOCK.lock().await;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let hook = Arc::new(RecordingHook::default());
        let guard = register_self_bypass_hook(hook.clone() as Arc<dyn SelfBypassHook>);
        let _stream = super::super::connect_tcp(addr).await.unwrap();
        let _udp = super::super::bind_udp_for_peer(addr.ip()).await.unwrap();
        assert_eq!(hook.fds.lock().unwrap().len(), 2);
        drop(guard);

        let failing = Arc::new(RecordingHook {
            fail: true,
            ..Default::default()
        });
        let _guard = register_self_bypass_hook(failing as Arc<dyn SelfBypassHook>);
        assert!(super::super::connect_tcp(addr).await.is_err());
        assert!(super::super::bind_udp_for_peer(addr.ip()).await.is_err());
    }
}
