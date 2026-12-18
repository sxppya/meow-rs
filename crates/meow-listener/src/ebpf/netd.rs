//! Cgroup program attach with Android netd placeholder takeover,
//! ported from liuran001/mihomo `common/ebpf/{cgroup_netd.go,
//! cgroup_attachment.go, loader.go}` (GPL-3.0; see
//! `assets/ebpf/README.md` for provenance).
//!
//! Android 15+ (API 35) netd attaches a pass-through program
//! (`return BPF_ALLOW`) to every socket-address hook of the cgroup v2
//! root with an unflagged `BPF_PROG_ATTACH`. Each hook is then in
//! single-program mode: the kernel rejects every multi-program
//! attachment on it and in every descendant cgroup —
//! `BPF_LINK_CREATE` included — with `EPERM`. The only way to run an
//! interception program there is to *replace* the placeholder, which
//! keeps the hook in single-program mode (netd depends on that: on
//! restart it re-attaches unflagged and aborts unless
//! `BPF_PROG_QUERY` reports exactly one program), and to swap the
//! placeholder back on detach.
//!
//! The attach chain mirrors upstream exactly, per program:
//! `BPF_LINK_CREATE` → legacy `BPF_PROG_ATTACH|BPF_F_ALLOW_MULTI` →
//! if multi is unavailable and a query shows an owner, replace it
//! only when it is provably a pass-through placeholder (see
//! [`displaceable_owner`]); any other owner is kept and startup
//! fails loudly naming it. An empty/unqueryable hook falls back to
//! the historical unflagged attach (legacy exclusive).
//!
//! There is deliberately **no Android version check**: upstream
//! decides purely from attach failure + owner inspection, so vendor
//! ROMs that differ in names/pins are handled by what the owner
//! *does*, not what it is called. The only filesystem probe is
//! `/sys/fs/bpf/netd_shared` (Android 13+), and it gates only the
//! stale-program placeholder restore, never the takeover itself.
//!
//! aya cannot express any of this (its cgroup attach is
//! link-create-or-legacy-multi with no query/replace), so this
//! module issues raw `bpf(2)` syscalls against the aya-loaded
//! program fds, the same way `backend::RawMap` does for maps.

use std::ffi::CString;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};

use tracing::warn;

// bpf(2) commands (linux/bpf.h enum bpf_cmd).
const BPF_PROG_LOAD: libc::c_int = 5;
const BPF_OBJ_GET: libc::c_int = 7;
const BPF_PROG_ATTACH: libc::c_int = 8;
const BPF_PROG_DETACH: libc::c_int = 9;
const BPF_PROG_GET_FD_BY_ID: libc::c_int = 13;
const BPF_OBJ_GET_INFO_BY_FD: libc::c_int = 15;
const BPF_PROG_QUERY: libc::c_int = 16;
const BPF_LINK_CREATE: libc::c_int = 28;

const BPF_PROG_TYPE_CGROUP_SOCK_ADDR: u32 = 18;

// Attach types (linux/bpf.h enum bpf_attach_type).
pub(crate) const ATTACH_INET4_CONNECT: u32 = 10;
pub(crate) const ATTACH_INET6_CONNECT: u32 = 11;
pub(crate) const ATTACH_UDP4_SENDMSG: u32 = 14;
pub(crate) const ATTACH_UDP6_SENDMSG: u32 = 15;
pub(crate) const ATTACH_UDP4_RECVMSG: u32 = 19;
pub(crate) const ATTACH_UDP6_RECVMSG: u32 = 20;
pub(crate) const ATTACH_INET_SOCK_RELEASE: u32 = 34;

/// The only flag a single-program hook's recorded mode may carry
/// besides 0; displaced-owner replace/restore pass the queried
/// flags through unchanged, as upstream does.
#[allow(dead_code)]
const BPF_F_ALLOW_OVERRIDE: u32 = 1 << 0;
const BPF_F_ALLOW_MULTI: u32 = 1 << 1;

/// Linux `ENOTSUPP` (524), which libc does not name on every target;
/// upstream matches it as `linuxErrnoNotSupported`.
const ENOTSUPP_LINUX: i32 = 524;

/// bpffs directories Android's BPF loaders pin programs in
/// (upstream `netdPinnedProgramRoots`).
const NETD_PIN_ROOTS: [&str; 3] = [
    "/sys/fs/bpf/netd_shared",
    "/sys/fs/bpf/netd_readonly",
    "/sys/fs/bpf",
];

/// A pass-through is two instructions, three with the zero-extension
/// the verifier inserts on some architectures; anything longer does
/// real work (upstream `maxPassThroughInstructions`).
const MAX_PASS_THROUGH_INSNS: usize = 8;

/// Kernel name of the placeholder we load when netd's own pinned
/// program is not at hand (upstream `sb_hook_allow`).
const PLACEHOLDER_NAME: &str = "sb_hook_allow";

/// Attach type for one of the vendored cgroup object's programs, by
/// kernel name. The mapped-only variants share the plain v6 hooks —
/// exactly one program per hook is ever attached (the backend picks
/// mapped *or* plain), which the single-program takeover relies on.
pub(crate) fn attach_type_for_program(name: &str) -> Option<u32> {
    let attach = if name.starts_with("sb_ebpf_conn4") {
        ATTACH_INET4_CONNECT
    } else if name.starts_with("sb_ebpf_conn6") {
        ATTACH_INET6_CONNECT
    } else if name.starts_with("sb_ebpf_udp4") {
        ATTACH_UDP4_SENDMSG
    } else if name.starts_with("sb_ebpf_udp6") {
        ATTACH_UDP6_SENDMSG
    } else if name.starts_with("sb_ebpf_urcv4") {
        ATTACH_UDP4_RECVMSG
    } else if name.starts_with("sb_ebpf_urcv6") {
        ATTACH_UDP6_RECVMSG
    } else if name.starts_with("sb_ebpf_rel") {
        ATTACH_INET_SOCK_RELEASE
    } else {
        return None;
    };
    Some(attach)
}

/// Human-readable hook name for logs/errors.
pub(crate) fn hook_name(attach_type: u32) -> &'static str {
    match attach_type {
        ATTACH_INET4_CONNECT => "cgroup/connect4",
        ATTACH_INET6_CONNECT => "cgroup/connect6",
        ATTACH_UDP4_SENDMSG => "cgroup/sendmsg4",
        ATTACH_UDP6_SENDMSG => "cgroup/sendmsg6",
        ATTACH_UDP4_RECVMSG => "cgroup/recvmsg4",
        ATTACH_UDP6_RECVMSG => "cgroup/recvmsg6",
        ATTACH_INET_SOCK_RELEASE => "cgroup/sock_release",
        _ => "cgroup/unknown",
    }
}

/// Prefix of the pin AOSP netd creates for its program on a hook:
/// `prog_<object>_<section with '/' → '_'>`. Suffixes vary between
/// releases/kernel variants, so only the prefix is contractual.
/// `None` = hook is never taken over — notably `sock_release`,
/// whose netd program does real traffic-accounting cleanup.
fn netd_pin_prefix(attach_type: u32) -> Option<&'static str> {
    let prefix = match attach_type {
        ATTACH_INET4_CONNECT => "prog_netd_connect4_",
        ATTACH_INET6_CONNECT => "prog_netd_connect6_",
        ATTACH_UDP4_SENDMSG => "prog_netd_sendmsg4_",
        ATTACH_UDP6_SENDMSG => "prog_netd_sendmsg6_",
        ATTACH_UDP4_RECVMSG => "prog_netd_recvmsg4_",
        ATTACH_UDP6_RECVMSG => "prog_netd_recvmsg6_",
        _ => return None,
    };
    Some(prefix)
}

/// How a program ended up attached; strings match upstream's
/// `cgroupAttachMode*` values so logs line up with the Go core.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum AttachMode {
    LinkCreate,
    LegacyMulti,
    LegacyExclusive,
    /// Unflagged attach that replaced netd's pass-through
    /// placeholder; the hook stays single-program and the
    /// placeholder returns on detach.
    LegacyNetdReplace,
}

impl AttachMode {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::LinkCreate => "link_create",
            Self::LegacyMulti => "legacy_multi",
            Self::LegacyExclusive => "legacy_exclusive",
            Self::LegacyNetdReplace => "legacy_netd_replace",
        }
    }
}

/// `BPF_LINK_CREATE` errors after which the legacy path may still
/// work (upstream `cgroupLinkUnavailable`). Anything else is a hard
/// failure — notably a verifier/permission error that legacy attach
/// would only repeat less clearly.
fn link_unavailable(errno: i32) -> bool {
    matches!(
        errno,
        // ENOTSUP == EOPNOTSUPP on Linux/Android.
        libc::EINVAL | libc::ENOSYS | libc::ENOTSUP | libc::EPERM | libc::EACCES | ENOTSUPP_LINUX
    )
}

/// Legacy multi-attach errors that mean "multi unavailable here"
/// (upstream `cgroupMultiAttachUnavailable`): the netd
/// single-program hook shape is `EPERM`.
fn multi_unavailable(errno: i32) -> bool {
    matches!(
        errno,
        libc::EINVAL | libc::EPERM | libc::ENOTSUP | ENOTSUPP_LINUX
    )
}

fn errno_of(err: &io::Error) -> i32 {
    err.raw_os_error().unwrap_or(0)
}

/// One `bpf(2)` call over a zeroed 128-byte `union bpf_attr`.
fn bpf(cmd: libc::c_int, attr: &mut [u8; 128]) -> io::Result<i32> {
    // SAFETY: attr is the full union size, zeroed except the fields
    // the caller set for this command; pointers embedded in it point
    // at caller buffers that outlive the call.
    let ret = unsafe { libc::syscall(libc::SYS_bpf, cmd, attr.as_mut_ptr(), attr.len()) };
    if ret >= 0 {
        Ok(ret as i32)
    } else {
        Err(io::Error::last_os_error())
    }
}

fn put_u32(attr: &mut [u8], offset: usize, value: u32) {
    attr[offset..offset + 4].copy_from_slice(&value.to_ne_bytes());
}

fn put_u64(attr: &mut [u8], offset: usize, value: u64) {
    attr[offset..offset + 8].copy_from_slice(&value.to_ne_bytes());
}

fn get_u32(buf: &[u8], offset: usize) -> u32 {
    u32::from_ne_bytes(buf[offset..offset + 4].try_into().unwrap_or([0; 4]))
}

/// `BPF_PROG_ATTACH` / `BPF_PROG_DETACH` (same attr arm:
/// target_fd@0, attach_bpf_fd@4, attach_type@8, attach_flags@12).
fn prog_attach_detach(
    cmd: libc::c_int,
    cgroup_fd: RawFd,
    prog_fd: RawFd,
    attach_type: u32,
    flags: u32,
) -> io::Result<()> {
    let mut attr = [0u8; 128];
    put_u32(&mut attr, 0, cgroup_fd as u32);
    put_u32(&mut attr, 4, prog_fd as u32);
    put_u32(&mut attr, 8, attach_type);
    put_u32(&mut attr, 12, flags);
    bpf(cmd, &mut attr).map(|_| ())
}

fn prog_attach(cgroup_fd: RawFd, prog_fd: RawFd, attach_type: u32, flags: u32) -> io::Result<()> {
    prog_attach_detach(BPF_PROG_ATTACH, cgroup_fd, prog_fd, attach_type, flags)
}

fn prog_detach(cgroup_fd: RawFd, prog_fd: RawFd, attach_type: u32) -> io::Result<()> {
    prog_attach_detach(BPF_PROG_DETACH, cgroup_fd, prog_fd, attach_type, 0)
}

/// `BPF_LINK_CREATE` (prog_fd@0, target_fd@4, attach_type@8,
/// flags@12). Flags 0, as upstream: cgroup links are inherently
/// multi-program.
fn link_create(cgroup_fd: RawFd, prog_fd: RawFd, attach_type: u32) -> io::Result<OwnedFd> {
    let mut attr = [0u8; 128];
    put_u32(&mut attr, 0, prog_fd as u32);
    put_u32(&mut attr, 4, cgroup_fd as u32);
    put_u32(&mut attr, 8, attach_type);
    let fd = bpf(BPF_LINK_CREATE, &mut attr)?;
    // SAFETY: a successful BPF_LINK_CREATE returns a new link fd.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

/// `BPF_PROG_QUERY`: owner program ids + the hook's recorded attach
/// flags (0, `BPF_F_ALLOW_OVERRIDE`, or `BPF_F_ALLOW_MULTI`).
/// The attr arm runs through `revision` at offset 56; the full
/// 128-byte union is passed because Linux 6.17/6.18 write
/// `query.revision` back at that offset whatever size the caller
/// passes (upstream `cgroupProgQueryAttr`).
fn query_hook(cgroup_fd: RawFd, attach_type: u32) -> io::Result<(Vec<u32>, u32)> {
    let mut capacity = 64usize;
    loop {
        let mut ids = vec![0u32; capacity];
        let mut attr = [0u8; 128];
        put_u32(&mut attr, 0, cgroup_fd as u32);
        put_u32(&mut attr, 4, attach_type);
        // query_flags@8 = 0, attach_flags@12 is an output.
        put_u64(&mut attr, 16, ids.as_mut_ptr() as u64);
        put_u32(&mut attr, 24, capacity as u32);
        bpf(BPF_PROG_QUERY, &mut attr)?;
        let flags = get_u32(&attr, 12);
        let count = get_u32(&attr, 24) as usize;
        if count < capacity || capacity >= 4096 {
            ids.truncate(count.min(capacity));
            return Ok((ids, flags));
        }
        capacity *= 4;
    }
}

/// Hook attach flags only (upstream `queryCgroupHookFlags`):
/// `prog_cnt = 0` returns just count + flags on every kernel with
/// `BPF_PROG_QUERY`.
fn query_hook_flags(cgroup_fd: RawFd, attach_type: u32) -> io::Result<u32> {
    let mut attr = [0u8; 128];
    put_u32(&mut attr, 0, cgroup_fd as u32);
    put_u32(&mut attr, 4, attach_type);
    bpf(BPF_PROG_QUERY, &mut attr)?;
    Ok(get_u32(&attr, 12))
}

fn prog_fd_by_id(id: u32) -> io::Result<OwnedFd> {
    let mut attr = [0u8; 128];
    put_u32(&mut attr, 0, id);
    let fd = bpf(BPF_PROG_GET_FD_BY_ID, &mut attr)?;
    // SAFETY: success returns a new program fd.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

struct ProgInfo {
    id: u32,
    name: String,
    /// Translated instructions, when the kernel disclosed them and
    /// the program is short enough to judge (see
    /// [`inspect_pass_through`]).
    insns: Option<Vec<[u8; 8]>>,
    /// Total translated instruction count (0 = withheld entirely).
    total_insns: usize,
}

/// `BPF_OBJ_GET_INFO_BY_FD` read straight from the syscall:
/// cilium/ebpf's equivalent also parses BTF and fails on vendor
/// BTF; aya has no equivalent at all. `struct bpf_prog_info`
/// offsets: id@4, xlated_prog_len@20, xlated_prog_insns@32,
/// name[16]@64.
fn prog_info(fd: RawFd) -> io::Result<ProgInfo> {
    let mut insn_buf = [0u8; MAX_PASS_THROUGH_INSNS * 8];
    let mut info = [0u8; 256];
    put_u32(&mut info, 20, insn_buf.len() as u32);
    put_u64(&mut info, 32, insn_buf.as_mut_ptr() as u64);
    let mut attr = [0u8; 128];
    put_u32(&mut attr, 0, fd as u32);
    put_u32(&mut attr, 4, info.len() as u32);
    put_u64(&mut attr, 8, info.as_mut_ptr() as u64);
    bpf(BPF_OBJ_GET_INFO_BY_FD, &mut attr)?;
    let total_insns = get_u32(&info, 20) as usize / 8;
    let insns_ptr = u64::from_ne_bytes(info[32..40].try_into().unwrap_or([0; 8]));
    let insns = if total_insns == 0 || total_insns > MAX_PASS_THROUGH_INSNS || insns_ptr == 0 {
        None
    } else {
        Some(
            insn_buf[..total_insns * 8]
                .chunks_exact(8)
                .map(|chunk| chunk.try_into().unwrap_or([0; 8]))
                .collect(),
        )
    };
    let name_bytes = &info[64..80];
    let name_end = name_bytes.iter().position(|b| *b == 0).unwrap_or(16);
    Ok(ProgInfo {
        id: get_u32(&info, 4),
        name: String::from_utf8_lossy(&name_bytes[..name_end]).into_owned(),
        insns,
        total_insns,
    })
}

fn prog_name_by_id(id: u32) -> io::Result<String> {
    let fd = prog_fd_by_id(id)?;
    Ok(prog_info(fd.as_raw_fd())?.name)
}

/// Whether straight-line code made only of register moves ends in
/// `exit` with r0 = 1 — "return BPF_ALLOW" in both ALU widths,
/// plus the zero-extension the verifier inserts after a 32-bit
/// move on some architectures. Any load, store, call or branch
/// means the program does real work (upstream
/// `instructionsAlwaysAllow`).
fn instructions_always_allow(insns: &[[u8; 8]]) -> bool {
    // bpf_insn: code, regs (dst low nibble, src high), offset i16,
    // imm i32. Classes: ALU=4, JMP=5, ALU64=7; MOV op=0xb0,
    // EXIT op=0x90, source-X bit=0x08.
    let mut known = [false; 11];
    let mut value = [0u64; 11];
    for (index, insn) in insns.iter().enumerate() {
        let code = insn[0];
        let dst = (insn[1] & 0x0f) as usize;
        let src = (insn[1] >> 4) as usize;
        let offset = i16::from_ne_bytes([insn[2], insn[3]]);
        let imm = i32::from_ne_bytes([insn[4], insn[5], insn[6], insn[7]]);
        match code & 0x07 {
            0x04 | 0x07 => {
                if code & 0xf0 != 0xb0 || offset != 0 || dst > 9 {
                    return false;
                }
                let (mut result, result_known) = if code & 0x08 == 0 {
                    (imm as i64 as u64, true)
                } else {
                    if src > 10 {
                        return false;
                    }
                    (value[src], known[src])
                };
                if code & 0x07 == 0x04 {
                    result = u64::from(result as u32);
                }
                value[dst] = result;
                known[dst] = result_known;
            }
            0x05 => {
                return code & 0xf0 == 0x90
                    && index == insns.len() - 1
                    && known[0]
                    && value[0] == 1;
            }
            _ => return false,
        }
    }
    false
}

enum PassThrough {
    Yes,
    /// Instructions disclosed and they do more than allow.
    No(String),
    /// Kernel withheld the instructions (constant blinding without
    /// raw-dump access, or no permission to read them).
    Unknown,
}

fn inspect_pass_through(info: &ProgInfo) -> PassThrough {
    if info.total_insns == 0 {
        return PassThrough::Unknown;
    }
    if info.total_insns > MAX_PASS_THROUGH_INSNS {
        return PassThrough::No(format!("{} translated instructions", info.total_insns));
    }
    match &info.insns {
        None => PassThrough::Unknown,
        Some(insns) if instructions_always_allow(insns) => PassThrough::Yes,
        Some(insns) => PassThrough::No(format!(
            "instructions [{}]",
            insns
                .iter()
                .map(|insn| insn
                    .iter()
                    .map(|byte| format!("{byte:02x}"))
                    .collect::<String>())
                .collect::<Vec<_>>()
                .join("; ")
        )),
    }
}

/// Open a pinned program (`BPF_OBJ_GET`, read-only).
fn open_pinned(path: &std::path::Path) -> io::Result<OwnedFd> {
    let cpath = CString::new(path.as_os_str().as_encoded_bytes())
        .map_err(|_| io::Error::from_raw_os_error(libc::EINVAL))?;
    let mut attr = [0u8; 128];
    put_u64(&mut attr, 0, cpath.as_ptr() as u64);
    // file_flags@12: BPF_F_RDONLY = 1<<3.
    put_u32(&mut attr, 12, 1 << 3);
    let fd = bpf(BPF_OBJ_GET, &mut attr)?;
    // SAFETY: success returns a new fd for the pinned object.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

/// Visit every pinned program whose name starts with `prefix` until
/// `visit` returns true. Pins that cannot be opened (or are not
/// programs) are skipped — they are not candidates.
fn for_each_pinned_program(prefix: &str, mut visit: impl FnMut(RawFd) -> bool) {
    for root in NETD_PIN_ROOTS {
        let Ok(entries) = std::fs::read_dir(root) else {
            continue;
        };
        for entry in entries.flatten() {
            let name = entry.file_name();
            let Some(name) = name.to_str() else { continue };
            if !name.starts_with(prefix) {
                continue;
            }
            let Ok(fd) = open_pinned(&entry.path()) else {
                continue;
            };
            if visit(fd.as_raw_fd()) {
                return;
            }
        }
    }
}

/// Whether a program pinned by Android's BPF loaders is program
/// `id` — the identity fallback when the kernel withholds the
/// owner's instructions. Note upstream checks *any* `prog_` pin,
/// not only this hook's: the pin proves netd ownership, and the
/// single-program-mode + sole-owner conditions already pin down
/// which hook it can be serving.
fn netd_pinned_program_with_id(id: u32) -> bool {
    let mut found = false;
    for_each_pinned_program("prog_", |fd| {
        found = prog_info(fd).is_ok_and(|info| info.id == id);
        found
    });
    found
}

/// Open the program netd pinned for `attach_type`, if a pin
/// directory holds one.
fn open_netd_pinned_program(attach_type: u32) -> Option<OwnedFd> {
    let prefix = netd_pin_prefix(attach_type)?;
    let mut result = None;
    for_each_pinned_program(prefix, |fd| {
        // Dup so the fd outlives the visit.
        // SAFETY: fd is a valid program fd for the visit's duration.
        let dup = unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 0) };
        if dup < 0 {
            return false;
        }
        // SAFETY: dup is a fresh fd we own.
        result = Some(unsafe { OwnedFd::from_raw_fd(dup) });
        true
    });
    result
}

/// Whether this looks like an Android 13+ device whose netd owns
/// cgroup hooks. Gates only the stale-placeholder restore.
fn netd_present() -> bool {
    std::fs::metadata("/sys/fs/bpf/netd_shared").is_ok_and(|meta| meta.is_dir())
}

/// Load a `return 1` socket-address program — the same behaviour
/// as netd's own placeholder — for when netd's pinned program is
/// not at hand.
fn load_placeholder(attach_type: u32) -> io::Result<OwnedFd> {
    // mov64 r0, 1 ; exit
    let insns: [[u8; 8]; 2] = [
        [0xb7, 0x00, 0, 0, 1, 0, 0, 0],
        [0x95, 0x00, 0, 0, 0, 0, 0, 0],
    ];
    let license = CString::new("GPL").unwrap();
    let mut attr = [0u8; 128];
    put_u32(&mut attr, 0, BPF_PROG_TYPE_CGROUP_SOCK_ADDR);
    put_u32(&mut attr, 4, insns.len() as u32);
    put_u64(&mut attr, 8, insns.as_ptr() as u64);
    put_u64(&mut attr, 16, license.as_ptr() as u64);
    // prog_name[16]@48, expected_attach_type@68.
    attr[48..48 + PLACEHOLDER_NAME.len()].copy_from_slice(PLACEHOLDER_NAME.as_bytes());
    put_u32(&mut attr, 68, attach_type);
    let fd = bpf(BPF_PROG_LOAD, &mut attr)?;
    // SAFETY: success returns a new program fd.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

/// A program replaced on a single-program hook, held open so it can
/// be swapped back on detach.
struct Displaced {
    fd: OwnedFd,
    /// The hook's attach mode (0 or `BPF_F_ALLOW_OVERRIDE`);
    /// replacing and restoring must both use it.
    flags: u32,
    name: String,
}

enum OwnerVerdict {
    Displaceable(Box<Displaced>),
    /// Examined and kept; the string says why.
    Kept(String),
    /// Not a takeover candidate at all (multi-program hook, several
    /// owners, untakeable hook) — no specific reason to report.
    NotCandidate,
}

/// Decide whether the owners of a hook that rejected multi-program
/// attachment may be replaced (upstream `displaceableCgroupOwner` +
/// `findDisplaceableOwner`).
fn displaceable_owner(
    cgroup_fd: RawFd,
    attach_type: u32,
    owners: &[u32],
) -> Result<OwnerVerdict, String> {
    if owners.len() != 1 || netd_pin_prefix(attach_type).is_none() {
        return Ok(OwnerVerdict::NotCandidate);
    }
    let flags = match query_hook_flags(cgroup_fd, attach_type) {
        Ok(flags) if flags & BPF_F_ALLOW_MULTI == 0 => flags,
        _ => return Ok(OwnerVerdict::NotCandidate),
    };
    let owner_id = owners[0];
    let fd = prog_fd_by_id(owner_id).map_err(|e| format!("open the program on this hook: {e}"))?;
    let info = prog_info(fd.as_raw_fd());
    let verdict = match &info {
        Ok(info) => inspect_pass_through(info),
        Err(_) => PassThrough::Unknown,
    };
    match verdict {
        PassThrough::Yes => {}
        PassThrough::No(detail) => {
            return Ok(OwnerVerdict::Kept(format!(
                "the program on this hook does more than allow, so it is kept ({detail})"
            )));
        }
        PassThrough::Unknown if netd_pinned_program_with_id(owner_id) => {}
        PassThrough::Unknown => {
            return Ok(OwnerVerdict::Kept(
                "the kernel withholds the instructions of the program on this hook \
                 and it is not Android netd's pinned program for it, so it is kept"
                    .to_string(),
            ));
        }
    }
    Ok(OwnerVerdict::Displaceable(Box::new(Displaced {
        fd,
        flags,
        name: info.map(|info| info.name).unwrap_or_default(),
    })))
}

/// One attached cgroup program and everything needed to undo it.
/// Dropping detaches (best effort, warned) and restores a displaced
/// netd placeholder.
///
/// `prog_fd`/`cgroup_fd` are borrowed: the aya object and the
/// cgroup directory `File` in `CgroupBackend` outlive every
/// attachment (field drop order there guarantees it).
pub(crate) struct CgroupAttachment {
    prog_name: String,
    prog_fd: RawFd,
    cgroup_fd: RawFd,
    attach_type: u32,
    mode: AttachMode,
    link_fd: Option<OwnedFd>,
    displaced: Option<Displaced>,
    detached: bool,
}

impl CgroupAttachment {
    pub(crate) fn mode(&self) -> AttachMode {
        self.mode
    }

    /// `hook (displaced program name)` when this attachment took a
    /// hook over, for the upstream-parity warning log.
    pub(crate) fn displaced_hook(&self) -> Option<String> {
        self.displaced.as_ref().map(|displaced| {
            let name = if displaced.name.is_empty() {
                "unnamed"
            } else {
                &displaced.name
            };
            format!("{} ({name})", hook_name(self.attach_type))
        })
    }

    /// Detach now, restoring any displaced owner. Errors are
    /// returned (and the attachment stays retryable) — a failed
    /// placeholder restore must not be silently dropped, or netd
    /// finds a multi-program/empty hook on restart and aborts.
    pub(crate) fn detach(&mut self) -> Result<(), String> {
        if self.detached {
            return Ok(());
        }
        if let Some(link) = self.link_fd.take() {
            drop(link); // closing the link fd detaches
            self.detached = true;
            return Ok(());
        }
        if let Some(displaced) = self.displaced.take() {
            match restore_displaced(self.cgroup_fd, self.prog_fd, &displaced, self.attach_type) {
                Ok(()) => {
                    self.detached = true;
                    Ok(())
                }
                Err(e) => {
                    self.displaced = Some(displaced);
                    Err(e)
                }
            }
        } else {
            match prog_detach(self.cgroup_fd, self.prog_fd, self.attach_type) {
                Ok(()) => {
                    self.detached = true;
                    Ok(())
                }
                Err(e) if matches!(errno_of(&e), libc::ENOENT | libc::ESRCH) => {
                    self.detached = true;
                    Ok(())
                }
                Err(e) => Err(format!(
                    "detach {} from {}: {e}",
                    self.prog_name,
                    hook_name(self.attach_type)
                )),
            }
        }
    }
}

impl Drop for CgroupAttachment {
    fn drop(&mut self) {
        if let Err(e) = self.detach() {
            warn!(
                "ebpf local: {} (placeholder restore failed; if this is Android, \
                 netd may abort on restart until reboot)",
                e
            );
        }
    }
}

/// Put the displaced program back on the hook ours currently
/// holds. Swaps atomically when ours is still the owner, attaches
/// to an empty hook, and leaves any other owner alone: a program
/// that replaced ours meanwhile (netd's own after a netd restart)
/// is not ours to displace (upstream
/// `restoreDisplacedCgroupOwner`).
fn restore_displaced(
    cgroup_fd: RawFd,
    our_prog_fd: RawFd,
    displaced: &Displaced,
    attach_type: u32,
) -> Result<(), String> {
    match query_hook(cgroup_fd, attach_type) {
        Err(_) => {
            // No view of the hook: two-step detach + attach.
            if let Err(e) = prog_detach(cgroup_fd, our_prog_fd, attach_type) {
                if errno_of(&e) != libc::ENOENT {
                    return Err(format!("detach before placeholder restore: {e}"));
                }
            }
        }
        Ok((owners, _)) if owners.is_empty() => {}
        Ok((owners, _)) if owners.len() == 1 && prog_has_id(our_prog_fd, owners[0]) => {}
        Ok(_) => return Ok(()), // someone else's hook now; leave it
    }
    prog_attach(
        cgroup_fd,
        displaced.fd.as_raw_fd(),
        attach_type,
        displaced.flags,
    )
    .map_err(|e| format!("restore displaced cgroup program: {e}"))
}

/// Whether `prog_fd` is kernel program `id`. An unreadable id is
/// assumed to match — the caller only asks about a hook it
/// attached to (upstream `programHasID`).
fn prog_has_id(prog_fd: RawFd, id: u32) -> bool {
    prog_info(prog_fd).map_or(true, |info| info.id == id)
}

/// Attach one interception program: link-create, then legacy
/// multi, then — only for a provable pass-through owner — netd
/// placeholder replacement, else a loud refusal naming the owner.
/// Mirrors upstream `CgroupBackend.Attach` +
/// `attachProgramRawWithMode(replacePassThrough=true)`.
pub(crate) fn attach_cgroup_program(
    cgroup_fd: RawFd,
    prog_name: &str,
    prog_fd: RawFd,
    attach_type: u32,
) -> Result<CgroupAttachment, String> {
    let base = |mode, link_fd, displaced| CgroupAttachment {
        prog_name: prog_name.to_string(),
        prog_fd,
        cgroup_fd,
        attach_type,
        mode,
        link_fd,
        displaced,
        detached: false,
    };
    let link_err = match link_create(cgroup_fd, prog_fd, attach_type) {
        Ok(link) => return Ok(base(AttachMode::LinkCreate, Some(link), None)),
        Err(e) => e,
    };
    if !link_unavailable(errno_of(&link_err)) {
        return Err(format!("BPF_LINK_CREATE: {link_err}"));
    }
    // Legacy path. An unflagged attach replaces the current
    // exclusive owner, so it is attempted only after errors known
    // to mean multi is unavailable, and only once the hook is
    // known empty or its owner is a displaceable placeholder.
    // Kernels without BPF_PROG_QUERY keep the historical fallback:
    // there is no safe way to distinguish empty from unqueryable.
    let multi_err = match prog_attach(cgroup_fd, prog_fd, attach_type, BPF_F_ALLOW_MULTI) {
        Ok(()) => return Ok(base(AttachMode::LegacyMulti, None, None)),
        Err(e) => e,
    };
    if !multi_unavailable(errno_of(&multi_err)) {
        return Err(format!(
            "BPF_LINK_CREATE: {link_err}; legacy multi attach: {multi_err}"
        ));
    }
    if let Ok((owners, _)) = query_hook(cgroup_fd, attach_type) {
        if !owners.is_empty() {
            // Re-query: at attach time another live backend may own
            // every program reported; act only on a stable view.
            let (owners, _) = query_hook(cgroup_fd, attach_type)
                .map_err(|e| format!("query cgroup hook owners: {e}"))?;
            if !owners.is_empty() {
                match displaceable_owner(cgroup_fd, attach_type, &owners)? {
                    OwnerVerdict::Displaceable(displaced) => {
                        prog_attach(cgroup_fd, prog_fd, attach_type, displaced.flags).map_err(
                            |e| {
                                format!(
                                    "replace netd placeholder on {}: {e}",
                                    hook_name(attach_type)
                                )
                            },
                        )?;
                        return Ok(base(AttachMode::LegacyNetdReplace, None, Some(*displaced)));
                    }
                    verdict => {
                        let kept_reason = match verdict {
                            OwnerVerdict::Kept(reason) => Some(reason),
                            _ => None,
                        };
                        let names = owners
                            .iter()
                            .map(|id| {
                                prog_name_by_id(*id).map(|name| {
                                    if name.is_empty() {
                                        format!("program-{id}")
                                    } else {
                                        name
                                    }
                                })
                            })
                            .collect::<io::Result<Vec<_>>>()
                            .map_err(|e| {
                                format!(
                                    "refusing to replace existing cgroup program owner \
                                     (unable to identify existing program): {e}"
                                )
                            })?;
                        let mut message = format!(
                            "refusing to replace existing cgroup program owner(s) on {}: {}",
                            hook_name(attach_type),
                            names.join(", ")
                        );
                        if let Some(reason) = kept_reason {
                            message = format!("{message}: {reason}");
                        }
                        return Err(message);
                    }
                }
            }
        }
    }
    prog_attach(cgroup_fd, prog_fd, attach_type, 0)
        .map_err(|e| format!("legacy exclusive attach: {e}"))?;
    Ok(base(AttachMode::LegacyExclusive, None, None))
}

/// Programs a previous sing-ebpf generation left behind are
/// recognised by name prefix (current `sb_ebpf_`, older
/// `sing_ebpf_`). Never detach an unknown owner.
fn owned_program_name(name: &str) -> bool {
    name.starts_with("sb_ebpf_") || name.starts_with("sing_ebpf_")
}

/// Reclaim stale owned programs on one hook before attaching
/// (upstream `detachOwnedCgroupProgramsForAttach`, minus the
/// multi-instance slot filter — this port runs one local backend
/// per cgroup, guarded by the caller's flock). A stale sole owner
/// on a takeable hook may be a previous backend that took the hook
/// over from netd and exited without handing it back: swap a netd
/// placeholder back in instead of emptying the hook, or the next
/// attach would put it in multi-program mode and a restarting
/// netd would abort. Our attach then displaces the placeholder
/// through the normal path.
pub(crate) fn reclaim_stale_programs(cgroup_fd: RawFd, attach_type: u32) -> Result<(), String> {
    let (first, _) = query_hook(cgroup_fd, attach_type)
        .map_err(|e| format!("query {} for stale programs: {e}", hook_name(attach_type)))?;
    let (second, _) = query_hook(cgroup_fd, attach_type)
        .map_err(|e| format!("query {} for stale programs: {e}", hook_name(attach_type)))?;
    if first != second {
        return Err(format!(
            "cgroup hook {} changed while reclaiming stale programs (ESTALE); retry startup",
            hook_name(attach_type)
        ));
    }
    for id in &first {
        let name = prog_name_by_id(*id)
            .map_err(|e| format!("identify program {id} on {}: {e}", hook_name(attach_type)))?;
        if !owned_program_name(&name) {
            continue;
        }
        if first.len() == 1 && restore_netd_owner_for_stale(cgroup_fd, attach_type)? {
            continue;
        }
        let fd = prog_fd_by_id(*id).map_err(|e| format!("open stale program {name}: {e}"))?;
        prog_detach(cgroup_fd, fd.as_raw_fd(), attach_type)
            .map_err(|e| format!("detach stale program {name}: {e}"))?;
    }
    Ok(())
}

/// Swap netd's placeholder (pinned, or an equivalent `return 1`)
/// back onto a hook whose sole owner is a stale interception
/// program. False when there is no netd, the hook is untakeable,
/// or it is not known single-program — the caller then detaches
/// as usual (upstream `restoreNetdOwnerForStaleProgram`).
fn restore_netd_owner_for_stale(cgroup_fd: RawFd, attach_type: u32) -> Result<bool, String> {
    if netd_pin_prefix(attach_type).is_none() || !netd_present() {
        return Ok(false);
    }
    let flags = match query_hook_flags(cgroup_fd, attach_type) {
        Ok(flags) if flags & BPF_F_ALLOW_MULTI == 0 => flags,
        _ => return Ok(false),
    };
    let program = match open_netd_pinned_program(attach_type) {
        Some(fd) => fd,
        None => load_placeholder(attach_type)
            .map_err(|e| format!("load pass-through cgroup program: {e}"))?,
    };
    prog_attach(cgroup_fd, program.as_raw_fd(), attach_type, flags)
        .map_err(|e| format!("restore netd cgroup program: {e}"))?;
    Ok(true)
}

/// Root of the cgroup v2 hierarchy visible to this process, from
/// `/proc/self/mountinfo` (upstream `DetectCgroup2Root`). On
/// Android this finds the netd hierarchy mount wherever the ROM
/// put it, instead of assuming `/sys/fs/cgroup`.
pub(crate) fn detect_cgroup2_root() -> Option<String> {
    let mountinfo = std::fs::read_to_string("/proc/self/mountinfo").ok()?;
    parse_cgroup2_root(&mountinfo)
}

fn parse_cgroup2_root(mountinfo: &str) -> Option<String> {
    let mut best: Option<(String, String)> = None; // (root, path)
    for line in mountinfo.lines() {
        let Some((left, right)) = line.split_once(" - ") else {
            continue;
        };
        let left_fields: Vec<&str> = left.split_whitespace().collect();
        let right_fields: Vec<&str> = right.split_whitespace().collect();
        if left_fields.len() < 5 || right_fields.first() != Some(&"cgroup2") {
            continue;
        }
        let root = unescape_mountinfo_path(left_fields[3]);
        let path = unescape_mountinfo_path(left_fields[4]);
        let better = match &best {
            None => true,
            Some((best_root, best_path)) => {
                (root == "/" && best_root != "/")
                    || (root == *best_root && path.len() < best_path.len())
            }
        };
        if better {
            best = Some((root, path));
        }
    }
    best.map(|(_, path)| path)
}

fn unescape_mountinfo_path(path: &str) -> String {
    path.replace("\\040", " ")
        .replace("\\011", "\t")
        .replace("\\012", "\n")
        .replace("\\134", "\\")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn insn(code: u8, dst: u8, src: u8, imm: i32) -> [u8; 8] {
        let mut insn = [0u8; 8];
        insn[0] = code;
        insn[1] = dst | (src << 4);
        insn[4..8].copy_from_slice(&imm.to_ne_bytes());
        insn
    }

    #[test]
    fn pass_through_shapes() {
        // mov64 r0, 1; exit — netd's placeholder.
        assert!(instructions_always_allow(&[
            insn(0xb7, 0, 0, 1),
            insn(0x95, 0, 0, 0)
        ]));
        // mov32 r0, 1; exit.
        assert!(instructions_always_allow(&[
            insn(0xb4, 0, 0, 1),
            insn(0x95, 0, 0, 0)
        ]));
        // mov32 + verifier zero-extension mov32 r0, r0.
        assert!(instructions_always_allow(&[
            insn(0xb4, 0, 0, 1),
            insn(0xbc, 0, 0, 0),
            insn(0x95, 0, 0, 0)
        ]));
        // Register shuffle ending in r0 = 1.
        assert!(instructions_always_allow(&[
            insn(0xb7, 1, 0, 1),
            insn(0xbf, 0, 1, 0),
            insn(0x95, 0, 0, 0)
        ]));
    }

    #[test]
    fn non_pass_through_shapes() {
        // return 0 (would block sockets — real work).
        assert!(!instructions_always_allow(&[
            insn(0xb7, 0, 0, 0),
            insn(0x95, 0, 0, 0)
        ]));
        // r0 never set.
        assert!(!instructions_always_allow(&[insn(0x95, 0, 0, 0)]));
        // A call (helper) before exit.
        assert!(!instructions_always_allow(&[
            insn(0x85, 0, 0, 1),
            insn(0xb7, 0, 0, 1),
            insn(0x95, 0, 0, 0)
        ]));
        // A load (LDX) — reads the sockaddr.
        assert!(!instructions_always_allow(&[
            insn(0x61, 1, 1, 0),
            insn(0xb7, 0, 0, 1),
            insn(0x95, 0, 0, 0)
        ]));
        // Exit not last.
        assert!(!instructions_always_allow(&[
            insn(0xb7, 0, 0, 1),
            insn(0x95, 0, 0, 0),
            insn(0x95, 0, 0, 0)
        ]));
        // Conditional branch.
        assert!(!instructions_always_allow(&[
            insn(0xb7, 0, 0, 1),
            insn(0x15, 0, 0, 0),
            insn(0x95, 0, 0, 0)
        ]));
        // ALU op other than mov.
        assert!(!instructions_always_allow(&[
            insn(0x07, 0, 0, 1),
            insn(0x95, 0, 0, 0)
        ]));
        // Empty.
        assert!(!instructions_always_allow(&[]));
    }

    #[test]
    fn error_classification() {
        // netd single-program hook: EPERM on both link and multi.
        assert!(link_unavailable(libc::EPERM));
        assert!(multi_unavailable(libc::EPERM));
        assert!(link_unavailable(libc::EINVAL));
        assert!(multi_unavailable(libc::EINVAL));
        assert!(multi_unavailable(ENOTSUPP_LINUX));
        // Fatal errors never fall back.
        assert!(!link_unavailable(libc::ENOMEM));
        assert!(!multi_unavailable(libc::ENOMEM));
        assert!(!multi_unavailable(libc::EACCES));
        assert!(!multi_unavailable(libc::EBADF));
    }

    #[test]
    fn program_hook_mapping() {
        assert_eq!(
            attach_type_for_program("sb_ebpf_conn4_cookie_tcp"),
            Some(ATTACH_INET4_CONNECT)
        );
        assert_eq!(
            attach_type_for_program("sb_ebpf_conn6_mapped_cookie"),
            Some(ATTACH_INET6_CONNECT)
        );
        assert_eq!(
            attach_type_for_program("sb_ebpf_udp6_mapped_cookie"),
            Some(ATTACH_UDP6_SENDMSG)
        );
        assert_eq!(
            attach_type_for_program("sb_ebpf_urcv4_c"),
            Some(ATTACH_UDP4_RECVMSG)
        );
        assert_eq!(
            attach_type_for_program("sb_ebpf_rel_cookie"),
            Some(ATTACH_INET_SOCK_RELEASE)
        );
        assert_eq!(attach_type_for_program("singbox_shared_ingress"), None);
    }

    #[test]
    fn takeable_hooks_exclude_sock_release() {
        for attach in [
            ATTACH_INET4_CONNECT,
            ATTACH_INET6_CONNECT,
            ATTACH_UDP4_SENDMSG,
            ATTACH_UDP6_SENDMSG,
            ATTACH_UDP4_RECVMSG,
            ATTACH_UDP6_RECVMSG,
        ] {
            assert!(netd_pin_prefix(attach).is_some(), "{attach}");
        }
        // netd's sock_release does accounting cleanup: never taken.
        assert!(netd_pin_prefix(ATTACH_INET_SOCK_RELEASE).is_none());
        assert_eq!(
            netd_pin_prefix(ATTACH_INET4_CONNECT),
            Some("prog_netd_connect4_")
        );
    }

    #[test]
    fn owned_names_and_placeholder_not_reclaimed() {
        assert!(owned_program_name("sb_ebpf_conn4_cookie"));
        assert!(owned_program_name("sing_ebpf_conn4"));
        assert!(!owned_program_name("sb_hook_allow"));
        assert!(!owned_program_name("netd_connect4"));
    }

    #[test]
    fn mountinfo_root_detection() {
        let mountinfo = "\
24 18 0:22 / /sys/fs/cgroup rw,nosuid,nodev,noexec - cgroup2 cgroup rw
25 24 0:23 / /sys/fs/cgroup/unified rw - cgroup2 cgroup rw
26 18 0:24 / /proc rw - proc proc rw\n";
        assert_eq!(
            parse_cgroup2_root(mountinfo).as_deref(),
            Some("/sys/fs/cgroup")
        );
        // Subtree mount only: still the visible root.
        let mountinfo = "24 18 0:22 /apps /mnt/cg rw - cgroup2 cgroup rw\n";
        assert_eq!(parse_cgroup2_root(mountinfo).as_deref(), Some("/mnt/cg"));
        assert_eq!(
            parse_cgroup2_root("26 18 0:24 / /proc rw - proc proc rw\n"),
            None
        );
    }
}
