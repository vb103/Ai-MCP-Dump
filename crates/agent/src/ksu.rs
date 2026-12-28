use ai_dump_protocol::KsuStatus;
#[cfg(target_os = "android")]
use anyhow::ensure;
use anyhow::Result;

#[cfg(target_os = "android")]
pub const MIN_KSU: u32 = 32525;

#[cfg(target_os = "android")]
const GET_INFO: libc::c_ulong = 0x80104b02;
#[cfg(target_os = "android")]
const DISABLE_ESCAPE: libc::c_ulong = 0x4b15;

#[cfg(target_os = "android")]
#[repr(C)]
#[derive(Default)]
struct KsuInfo {
    version: u32,
    flags: u32,
    features: u32,
    uapi_version: u32,
}

#[cfg(target_os = "android")]
fn open_driver() -> Result<std::os::fd::OwnedFd> {
    use std::os::fd::FromRawFd;
    let mut fd: i32 = -1;
    unsafe {
        libc::syscall(libc::SYS_reboot, 0xdeadbeefu32, 0xcafebabeu32, 0, &mut fd);
    }
    ensure!(fd >= 0, "KernelSU driver unavailable");
    let owned = unsafe { std::os::fd::OwnedFd::from_raw_fd(fd) };
    ensure!(
        unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) } == 0,
        "cannot mark KernelSU descriptor CLOEXEC"
    );
    Ok(owned)
}

#[cfg(target_os = "android")]
pub fn prevent_escalation() -> Result<()> {
    use std::os::fd::AsRawFd;
    let fd = open_driver()?;
    ensure!(
        unsafe {
            libc::ioctl(
                fd.as_raw_fd(),
                DISABLE_ESCAPE as _,
                std::ptr::null::<libc::c_void>(),
            )
        } == 0,
        "KSU_IOCTL_DISABLE_ESCAPE_TO_ROOT unavailable"
    );
    Ok(())
}

#[cfg(not(target_os = "android"))]
pub fn prevent_escalation() -> Result<()> {
    Ok(())
}

pub fn query_status(run_probe: bool) -> KsuStatus {
    #[cfg(target_os = "android")]
    {
        use std::os::fd::AsRawFd;
        let fd = match open_driver() {
            Ok(fd) => fd,
            Err(e) => {
                return KsuStatus {
                    available: false,
                    version: None,
                    uapi_version: None,
                    no_new_privs_probe: None,
                    detail: e.to_string(),
                };
            }
        };
        let mut info = KsuInfo::default();
        if unsafe { libc::ioctl(fd.as_raw_fd(), GET_INFO as _, &mut info) } != 0 {
            return KsuStatus {
                available: false,
                version: None,
                uapi_version: None,
                no_new_privs_probe: None,
                detail: "KernelSU GET_INFO ioctl failed".into(),
            };
        }
        let probe = if run_probe {
            std::env::current_exe()
                .ok()
                .and_then(|exe| std::process::Command::new(exe).arg("probe-ksu").status().ok())
                .map(|s| s.success())
        } else {
            None
        };
        let meets = info.version >= MIN_KSU && info.uapi_version >= 2;
        let detail = if meets {
            format!("KernelSU {} (UAPI {}) ready", info.version, info.uapi_version)
        } else {
            format!(
                "KernelSU {} (UAPI {}) below recommended minimum ({MIN_KSU}, UAPI >= 2)",
                info.version, info.uapi_version
            )
        };
        KsuStatus {
            available: true,
            version: Some(info.version),
            uapi_version: Some(info.uapi_version),
            no_new_privs_probe: probe,
            detail,
        }
    }
    #[cfg(not(target_os = "android"))]
    {
        let _ = run_probe;
        KsuStatus {
            available: false,
            version: None,
            uapi_version: None,
            no_new_privs_probe: None,
            detail: "Non-Android build; KernelSU checks skipped".into(),
        }
    }
}

pub fn current_uid() -> u32 {
    #[cfg(unix)]
    {
        unsafe { libc::geteuid() }
    }
    #[cfg(not(unix))]
    {
        0
    }
}

/// Drops the RPC parsing worker process to an unprivileged identity modeled after AltDusB.
#[cfg(target_os = "android")]
pub fn restrict_worker() -> Result<()> {
    prevent_escalation()?;
    // Drop capability bounding set before relinquishing CAP_SETPCAP.
    for cap in 0..64 {
        let present = unsafe { libc::prctl(libc::PR_CAPBSET_READ, cap, 0, 0, 0) };
        if present < 0 {
            ensure!(
                std::io::Error::last_os_error().raw_os_error() == Some(libc::EINVAL),
                "capability bounding query failed"
            );
            break;
        }
        ensure!(
            unsafe { libc::prctl(libc::PR_CAPBSET_DROP, cap, 0, 0, 0) } == 0,
            "capability bounding drop failed"
        );
    }
    ensure!(unsafe { libc::setgroups(0, std::ptr::null()) } == 0, "setgroups failed");
    ensure!(
        unsafe { libc::setresgid(2000, 2000, 2000) } == 0
            && unsafe { libc::setresuid(2000, 2000, 2000) } == 0,
        "worker uid/gid drop failed"
    );
    #[repr(C)]
    struct CapHeader {
        version: u32,
        pid: i32,
    }
    #[repr(C)]
    #[derive(Clone, Copy)]
    struct CapData {
        effective: u32,
        permitted: u32,
        inheritable: u32,
    }
    let header = CapHeader {
        version: 0x20080522,
        pid: 0,
    };
    let data = [CapData {
        effective: 0,
        permitted: 0,
        inheritable: 0,
    }; 2];
    ensure!(
        unsafe { libc::syscall(libc::SYS_capset, &header, data.as_ptr()) } == 0,
        "capset zero failed"
    );
    // Transition into dedicated worker SELinux domain when loaded by module sepolicy.rule.
    let _ = std::fs::write("/proc/thread-self/attr/current", "u:r:aimcpdump_worker:s0");
    ensure!(
        unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) } == 0,
        "PR_SET_NO_NEW_PRIVS failed"
    );
    ensure!(
        unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) } == 0,
        "PR_SET_DUMPABLE failed"
    );
    Ok(())
}

#[cfg(all(unix, not(target_os = "android")))]
pub fn restrict_worker() -> Result<()> {
    Ok(())
}

#[cfg(target_os = "android")]
pub fn doctor() -> Result<()> {
    let uid = current_uid();
    let ksu = query_status(true);
    let sdk = android_property("ro.build.version.sdk").unwrap_or_else(|_| "unknown".into());
    let abi = android_property("ro.product.cpu.abi").unwrap_or_else(|_| "unknown".into());
    let report = serde_json::json!({
        "uid": uid,
        "arch": std::env::consts::ARCH,
        "android_sdk": sdk,
        "abi": abi,
        "ksu": ksu,
    });
    println!("{}", serde_json::to_string_pretty(&report)?);
    ensure!(uid == 0, "doctor: daemon requires root");
    Ok(())
}

#[cfg(not(target_os = "android"))]
pub fn doctor() -> Result<()> {
    let report = serde_json::json!({
        "uid": current_uid(),
        "os": std::env::consts::OS,
        "arch": std::env::consts::ARCH,
        "ksu": query_status(false),
    });
    println!("{}", serde_json::to_string_pretty(&report)?);
    Ok(())
}

#[cfg(target_os = "android")]
unsafe extern "C" {
    fn __system_property_get(name: *const libc::c_char, value: *mut libc::c_char) -> libc::c_int;
}

#[cfg(target_os = "android")]
pub fn android_property(name: &str) -> Result<String> {
    let cname = std::ffi::CString::new(name)?;
    let mut buf = [0 as libc::c_char; 92];
    let n = unsafe { __system_property_get(cname.as_ptr(), buf.as_mut_ptr()) };
    ensure!(n >= 0, "property read failed");
    Ok(unsafe { std::ffi::CStr::from_ptr(buf.as_ptr()) }
        .to_str()?
        .to_owned())
}

pub struct DeviceIdentity {
    pub id: String,
    pub model: String,
    pub android_release: String,
}

#[cfg(target_os = "android")]
pub fn device_identity(override_name: Option<&str>) -> DeviceIdentity {
    let mfr = android_property("ro.product.manufacturer").unwrap_or_default();
    let model = android_property("ro.product.model").unwrap_or_default();
    let full_model = if let Some(name) = override_name.filter(|s| !s.trim().is_empty()) {
        name.trim().to_owned()
    } else {
        let joined = format!("{mfr} {model}").trim().to_owned();
        if joined.is_empty() {
            "Android Device".to_owned()
        } else {
            joined
        }
    };
    let android_release = android_property("ro.build.version.release").unwrap_or_else(|_| "unknown".into());
    let serial = android_property("ro.serialno")
        .ok()
        .filter(|s| !s.trim().is_empty() && s != "unknown")
        .or_else(|| {
            android_property("ro.boot.serialno")
                .ok()
                .filter(|s| !s.trim().is_empty() && s != "unknown")
        })
        .unwrap_or_else(|| format!("android-{:x}", std::process::id()));
    DeviceIdentity {
        id: serial,
        model: full_model,
        android_release,
    }
}

#[cfg(not(target_os = "android"))]
pub fn device_identity(override_name: Option<&str>) -> DeviceIdentity {
    let host = std::env::var("COMPUTERNAME")
        .or_else(|_| std::env::var("HOSTNAME"))
        .unwrap_or_else(|_| "host-agent".to_owned());
    let model = override_name
        .filter(|s| !s.trim().is_empty())
        .map(str::to_owned)
        .unwrap_or_else(|| format!("{} ({})", host, std::env::consts::OS));
    DeviceIdentity {
        id: format!("host-{host}"),
        model,
        android_release: std::env::consts::OS.to_owned(),
    }
}
