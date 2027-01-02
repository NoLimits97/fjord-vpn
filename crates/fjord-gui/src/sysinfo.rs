//! Список запущенных процессов Windows (`CreateToolhelp32Snapshot`) и системный диалог выбора `.exe`
//! (`GetOpenFileNameW`) без внешних крейтов и без запуска shell.

#[cfg(windows)]
pub fn windows_dark() -> Option<bool> {
    let key = winreg::RegKey::predef(winreg::enums::HKEY_CURRENT_USER)
        .open_subkey(r"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize")
        .ok()?;
    key.get_value::<u32, _>("AppsUseLightTheme")
        .ok()
        .map(|n| n == 0)
}

#[cfg(not(windows))]
pub fn windows_dark() -> Option<bool> {
    None
}

#[cfg(windows)]
pub fn acquire_instance(dir: &std::path::Path) -> Result<std::fs::File, String> {
    use std::os::windows::fs::OpenOptionsExt;
    std::fs::OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(false)
        .share_mode(0)
        .open(dir.join("instance.lock"))
        .map_err(|e| {
            format!("Не удалось открыть Fjord. Проверьте, не запущена ли другая копия в трее. {e}")
        })
}

#[derive(Debug, Clone)]
pub struct RunningProcess {
    pub name: String,
    pub pid: u32,
}

#[cfg(windows)]
#[allow(unsafe_code)]
pub fn list_running_processes() -> Vec<RunningProcess> {
    use std::collections::BTreeMap;
    use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W,
        TH32CS_SNAPPROCESS,
    };

    let mut by_name: BTreeMap<String, RunningProcess> = BTreeMap::new();
    unsafe {
        let snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if snap == INVALID_HANDLE_VALUE || snap == 0 {
            return Vec::new();
        }
        let mut entry: PROCESSENTRY32W = std::mem::zeroed();
        entry.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
        if Process32FirstW(snap, &mut entry) != 0 {
            loop {
                let len = entry
                    .szExeFile
                    .iter()
                    .position(|&c| c == 0)
                    .unwrap_or(entry.szExeFile.len());
                let name = String::from_utf16_lossy(&entry.szExeFile[..len]);
                let low = name.to_ascii_lowercase();
                if low.ends_with(".exe")
                    && !matches!(
                        low.as_str(),
                        "svchost.exe"
                            | "system"
                            | "registry"
                            | "csrss.exe"
                            | "wininit.exe"
                            | "services.exe"
                            | "lsass.exe"
                            | "smss.exe"
                            | "dwm.exe"
                            | "conhost.exe"
                            | "runtimebroker.exe"
                            | "taskhostw.exe"
                            | "sihost.exe"
                            | "ctfmon.exe"
                            | "fontdrvhost.exe"
                            | "wmiprvse.exe"
                            | "dllhost.exe"
                    )
                {
                    by_name.entry(low).or_insert(RunningProcess {
                        name,
                        pid: entry.th32ProcessID,
                    });
                }
                if Process32NextW(snap, &mut entry) == 0 {
                    break;
                }
            }
        }
        CloseHandle(snap);
    }
    by_name.into_values().collect()
}

#[cfg(not(windows))]
pub fn list_running_processes() -> Vec<RunningProcess> {
    Vec::new()
}

#[cfg(windows)]
#[allow(unsafe_code)]
pub fn local_hms() -> String {
    use windows_sys::Win32::Foundation::SYSTEMTIME;
    #[link(name = "kernel32")]
    extern "system" {
        fn GetLocalTime(time: *mut SYSTEMTIME);
    }
    let mut time = std::mem::MaybeUninit::<SYSTEMTIME>::uninit();
    // SAFETY: GetLocalTime always fills the caller's SYSTEMTIME.
    let time = unsafe {
        GetLocalTime(time.as_mut_ptr());
        time.assume_init()
    };
    format!("{:02}:{:02}:{:02}", time.wHour, time.wMinute, time.wSecond)
}

/// Открывает стандартный диалог Windows выбора `.exe` файла и возвращает полный путь.
#[cfg(windows)]
#[allow(unsafe_code)]
pub fn pick_exe_dialog(en: bool) -> Option<String> {
    use windows_sys::Win32::System::Com::{
        CoInitializeEx, CoUninitialize, COINIT_APARTMENTTHREADED,
    };
    use windows_sys::Win32::UI::Controls::Dialogs::{
        GetOpenFileNameW, OFN_FILEMUSTEXIST, OFN_NOCHANGEDIR, OFN_PATHMUSTEXIST, OPENFILENAMEW,
    };

    // Shell Common Dialogs требуют инициализированного STA COM на потоке.
    let com_hr = unsafe { CoInitializeEx(std::ptr::null(), COINIT_APARTMENTTHREADED as u32) };
    struct ComGuard(bool);
    impl Drop for ComGuard {
        fn drop(&mut self) {
            if self.0 {
                unsafe { CoUninitialize() };
            }
        }
    }
    let _com_guard = ComGuard(com_hr >= 0);

    let mut file_buf = vec![0u16; 1024];
    let filter: Vec<u16> = "Applications (*.exe)\0*.exe\0All files (*.*)\0*.*\0\0"
        .encode_utf16()
        .collect();
    let title: Vec<u16> = (if en {
        "Choose application (.exe)\0"
    } else {
        "Выберите приложение (.exe)\0"
    })
    .encode_utf16()
    .collect();

    let mut ofn: OPENFILENAMEW = unsafe { std::mem::zeroed() };
    ofn.lStructSize = std::mem::size_of::<OPENFILENAMEW>() as u32;
    ofn.lpstrFilter = filter.as_ptr();
    ofn.lpstrFile = file_buf.as_mut_ptr();
    ofn.nMaxFile = file_buf.len() as u32;
    ofn.lpstrTitle = title.as_ptr();
    ofn.Flags = OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST | OFN_NOCHANGEDIR;

    let ok = unsafe { GetOpenFileNameW(&mut ofn) };
    if ok == 0 {
        return None;
    }
    let len = file_buf
        .iter()
        .position(|&c| c == 0)
        .unwrap_or(file_buf.len());
    let path = String::from_utf16_lossy(&file_buf[..len]);
    if path.is_empty() {
        None
    } else {
        Some(path)
    }
}

#[derive(Debug)]
pub enum TunError {
    Adapter(String),
    Route(String),
}

impl std::fmt::Display for TunError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Adapter(message) | Self::Route(message) => f.write_str(message),
        }
    }
}

#[cfg(not(windows))]
pub fn tun_status(_: &str, _: &[std::net::Ipv4Addr]) -> Result<(u64, u64), TunError> {
    Err(TunError::Route(
        "Проверка маршрутов доступна только в Windows".into(),
    ))
}
#[cfg(not(windows))]
pub fn pick_exe_dialog(en: bool) -> Option<String> {
    None
}

/// Проверяет, запущен ли текущий процесс Windows с правами администратора (UAC Elevated).
#[cfg(windows)]
#[allow(unsafe_code)]
pub fn is_elevated() -> bool {
    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
    use windows_sys::Win32::Security::{
        GetTokenInformation, TokenElevation, TOKEN_ELEVATION, TOKEN_QUERY,
    };
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    unsafe {
        let mut token: HANDLE = 0;
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            return false;
        }
        let mut elev: TOKEN_ELEVATION = std::mem::zeroed();
        let mut ret_len: u32 = 0;
        let ok = GetTokenInformation(
            token,
            TokenElevation,
            (&mut elev as *mut TOKEN_ELEVATION).cast(),
            std::mem::size_of::<TOKEN_ELEVATION>() as u32,
            &mut ret_len,
        );
        CloseHandle(token);
        ok != 0 && elev.TokenIsElevated != 0
    }
}

#[cfg(not(windows))]
pub fn is_elevated() -> bool {
    false
}

/// Перезапускает текущий `fjord-vpn.exe` с запросом прав администратора Windows (UAC `runas`).
#[cfg(windows)]
#[allow(unsafe_code)]
pub fn relaunch_as_admin() -> Result<(), String> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::UI::Shell::ShellExecuteW;
    use windows_sys::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;

    let exe =
        std::env::current_exe().map_err(|e| format!("не удалось определить путь exe: {e}"))?;
    let workdir = exe.parent().map(|p| p.to_path_buf());

    let to_wide =
        |s: &std::ffi::OsStr| -> Vec<u16> { s.encode_wide().chain(std::iter::once(0)).collect() };
    let verb: Vec<u16> = "runas\0".encode_utf16().collect();
    let file_w = to_wide(exe.as_os_str());
    let args = to_wide(std::ffi::OsStr::new(&format!(
        "--wait-for-fjord={}",
        std::process::id()
    )));
    let dir_w = workdir.as_ref().map(|d| to_wide(d.as_os_str()));

    let res = unsafe {
        ShellExecuteW(
            0,
            verb.as_ptr(),
            file_w.as_ptr(),
            args.as_ptr(),
            dir_w.as_ref().map_or(std::ptr::null(), |v| v.as_ptr()),
            SW_SHOWNORMAL,
        )
    };
    // ShellExecuteW возвращает HINSTANCE > 32 при успехе.
    if res > 32 {
        Ok(())
    } else {
        Err("Запрос прав администратора (UAC) отменён или отклонен".into())
    }
}

#[cfg(not(windows))]
pub fn relaunch_as_admin() -> Result<(), String> {
    Err("Перезапуск с UAC доступен только на Windows".into())
}

#[cfg(windows)]
fn desktop_action(action: &str, request: &str) -> Result<(), String> {
    use std::os::windows::process::CommandExt;
    let ps = std::path::PathBuf::from(std::env::var_os("SystemRoot").ok_or("Windows")?)
        .join(r"System32\WindowsPowerShell\v1.0\powershell.exe");
    let result = std::process::Command::new(ps)
        .creation_flags(0x08000000)
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            include_str!("desktop.ps1"),
        ])
        .env("FJORD_DESKTOP_ACTION", action)
        .env("FJORD_DESKTOP_REQUEST", request)
        .env(
            "FJORD_DESKTOP_EXE",
            std::env::current_exe().map_err(|e| e.to_string())?,
        )
        .output()
        .map_err(|e| e.to_string())?;
    if result.status.success() {
        Ok(())
    } else {
        Err("Не удалось выполнить действие через Проводник Windows.".into())
    }
}

pub fn relaunch_standard() -> Result<(), String> {
    #[cfg(windows)]
    return desktop_action("standard", &crate::service::generate_session_secret());
    #[cfg(not(windows))]
    Err("Windows only".into())
}

pub fn admin_shortcut() -> Result<(), String> {
    #[cfg(windows)]
    return desktop_action("shortcut", "");
    #[cfg(not(windows))]
    Err("Windows only".into())
}

// A standard process may not have permission to wait on an elevated PID.
// Signal readiness, then wait for the instance lock to be released instead.
#[cfg(windows)]
#[allow(unsafe_code)]
pub fn acquire_or_resume(dir: &std::path::Path) -> Result<std::fs::File, String> {
    use windows_sys::Win32::{Foundation::CloseHandle, System::Threading::CreateEventW};
    let Some(request) = std::env::args_os().nth(1).and_then(|a| {
        a.to_str()?
            .strip_prefix("--fjord-standard=")
            .map(str::to_owned)
    }) else {
        return acquire_instance(dir);
    };
    if is_elevated() || request.len() != 32 || !request.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("Standard user restart failed".into());
    }
    let name: Vec<u16> = format!("Local\\FjordStandard-{request}\0")
        .encode_utf16()
        .collect();
    // SAFETY: name is NUL terminated. This process owns and closes the event once.
    let ready = unsafe { CreateEventW(std::ptr::null(), 1, 1, name.as_ptr()) };
    if ready == 0 {
        return Err(std::io::Error::last_os_error().to_string());
    }
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(15);
    let result = loop {
        let lock = acquire_instance(dir);
        if lock.is_ok() || std::time::Instant::now() >= deadline {
            break lock;
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    };
    unsafe {
        CloseHandle(ready);
    }
    result
}

/// Let the previous process restore proxy settings and release its ports before auto-connect.
#[cfg(windows)]
#[allow(unsafe_code)]
pub fn wait_for_previous_instance() -> bool {
    use windows_sys::Win32::{
        Foundation::{CloseHandle, WAIT_OBJECT_0},
        System::Threading::{OpenProcess, WaitForSingleObject, PROCESS_SYNCHRONIZE},
    };
    let Some(pid) = std::env::args_os().nth(1).and_then(|arg| {
        arg.to_str()?
            .strip_prefix("--wait-for-fjord=")?
            .parse::<u32>()
            .ok()
    }) else {
        return true;
    };
    // SAFETY: the handle is used for waiting only and closed exactly once.
    unsafe {
        let handle = OpenProcess(PROCESS_SYNCHRONIZE, 0, pid);
        if handle == 0 {
            return std::io::Error::last_os_error().raw_os_error() == Some(87);
        }
        let stopped = WaitForSingleObject(handle, 8000) == WAIT_OBJECT_0;
        CloseHandle(handle);
        stopped
    }
}

/// Query Windows' routing table, without sending probes or using the system proxy.
/// The byte counters belong to the adapter, not to the core's mixed listener.
#[cfg(windows)]
#[allow(unsafe_code)]
pub fn tun_status(name: &str, destinations: &[std::net::Ipv4Addr]) -> Result<(u64, u64), TunError> {
    use windows_sys::Win32::NetworkManagement::{
        IpHelper::{ConvertInterfaceAliasToLuid, GetBestInterface, GetIfEntry2, MIB_IF_ROW2},
        Ndis::IfOperStatusUp,
    };
    let alias: Vec<u16> = name.encode_utf16().chain([0]).collect();
    // SAFETY: alias is NUL terminated, row and index are writable for each call.
    unsafe {
        let mut row: MIB_IF_ROW2 = std::mem::zeroed();
        let err = ConvertInterfaceAliasToLuid(alias.as_ptr(), &mut row.InterfaceLuid);
        if err != 0 {
            return Err(TunError::Adapter(format!(
                "Адаптер {name} не найден (Windows {err})"
            )));
        }
        let err = GetIfEntry2(&mut row);
        if err != 0 || row.OperStatus != IfOperStatusUp {
            return Err(TunError::Adapter(format!(
                "Адаптер {name} не готов (Windows {err}, статус {})",
                row.OperStatus
            )));
        }
        for dest in destinations {
            let mut index = 0;
            let err = GetBestInterface(u32::from_ne_bytes(dest.octets()), &mut index);
            if err != 0 || index != row.InterfaceIndex {
                return Err(TunError::Route(format!("Маршрут к {dest} не через {name} (интерфейс {index}, ожидался {}, Windows {err})", row.InterfaceIndex)));
            }
        }
        Ok((row.InOctets, row.OutOctets))
    }
}

/// Query a public IPv6 route without sending any traffic. Absence of a route
/// is normal on IPv4-only systems.
#[cfg(windows)]
#[allow(unsafe_code)]
pub fn ipv6_outside_tun() -> bool {
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        ConvertInterfaceAliasToLuid, GetBestInterfaceEx, GetIfEntry2, MIB_IF_ROW2,
    };
    use windows_sys::Win32::Networking::WinSock::{AF_INET6, SOCKADDR_IN6};
    let alias: Vec<_> = "FjordTUN".encode_utf16().chain([0]).collect();
    // SAFETY: IPv6 address and output pointers are properly aligned and valid for each call.
    unsafe {
        let mut row: MIB_IF_ROW2 = std::mem::zeroed();
        if ConvertInterfaceAliasToLuid(alias.as_ptr(), &mut row.InterfaceLuid) != 0
            || GetIfEntry2(&mut row) != 0
        {
            return true;
        }
        let mut addr: SOCKADDR_IN6 = std::mem::zeroed();
        addr.sin6_family = AF_INET6;
        addr.sin6_addr.u.Byte =
            std::net::Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111).octets();
        let mut idx = 0u32;
        GetBestInterfaceEx((&addr as *const SOCKADDR_IN6).cast(), &mut idx) == 0
            && idx != row.InterfaceIndex
    }
}
#[cfg(not(windows))]
pub fn ipv6_outside_tun() -> bool {
    false
}

#[cfg(windows)]
#[allow(unsafe_code)]
pub fn size_for_work_area(window: &slint::Window) {
    use windows_sys::Win32::{
        Foundation::RECT,
        UI::WindowsAndMessaging::{SystemParametersInfoW, SPI_GETWORKAREA},
    };
    let mut area = RECT {
        left: 0,
        top: 0,
        right: 0,
        bottom: 0,
    };
    // SAFETY: SPI_GETWORKAREA writes a single RECT.
    if unsafe { SystemParametersInfoW(SPI_GETWORKAREA, 0, (&mut area as *mut RECT).cast(), 0) } == 0
    {
        return;
    }
    let scale = window.scale_factor().max(1.0);
    let w = ((area.right - area.left) as f32 / scale - 24.0).clamp(680.0, 1240.0);
    let h = ((area.bottom - area.top) as f32 / scale - 50.0).clamp(360.0, 800.0);
    window.set_size(slint::LogicalSize::new(w, h));
}

/// Применяет тёмную/светлую тему и цвета заголовка Windows (DWM Titlebar) к окну Fjord VPN.
#[cfg(windows)]
#[allow(unsafe_code)]
pub fn apply_window_titlebar_theme(dark: bool) {
    use windows_sys::Win32::Foundation::{BOOL, HWND, LPARAM};
    use windows_sys::Win32::Graphics::Dwm::{
        DwmSetWindowAttribute, DWMWA_BORDER_COLOR, DWMWA_CAPTION_COLOR, DWMWA_TEXT_COLOR,
        DWMWA_USE_IMMERSIVE_DARK_MODE,
    };
    use windows_sys::Win32::System::Threading::GetCurrentProcessId;
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        EnumWindows, GetWindowTextW, GetWindowThreadProcessId,
    };

    struct Ctx {
        pid: u32,
        dark: bool,
    }

    unsafe extern "system" fn enum_cb(hwnd: HWND, lparam: LPARAM) -> BOOL {
        let ctx = &*(lparam as *const Ctx);
        let mut wpid: u32 = 0;
        GetWindowThreadProcessId(hwnd, &mut wpid);
        if wpid != ctx.pid {
            return 1;
        }
        let mut title = [0u16; 64];
        let len = GetWindowTextW(hwnd, title.as_mut_ptr(), title.len() as i32);
        if len <= 0 {
            return 1;
        }
        let text = String::from_utf16_lossy(&title[..len as usize]);
        if !text.starts_with("Fjord VPN") {
            return 1;
        }

        let dark_val: u32 = u32::from(ctx.dark);
        let _ = DwmSetWindowAttribute(
            hwnd,
            DWMWA_USE_IMMERSIVE_DARK_MODE as u32,
            (&dark_val as *const u32).cast(),
            std::mem::size_of::<u32>() as u32,
        );
        // Fallback attribute ID (19) for older Windows 10 builds (1903/1909).
        let _ = DwmSetWindowAttribute(
            hwnd,
            19,
            (&dark_val as *const u32).cast(),
            std::mem::size_of::<u32>() as u32,
        );

        // Windows COLORREF is 0x00BBGGRR, matching Theme.side / Theme.ink / Theme.line.
        let caption_color: u32 = if ctx.dark { 0x0029_1E13 } else { 0x00FE_FEFB };
        let text_color: u32 = if ctx.dark { 0x00FC_F7F2 } else { 0x0036_2A10 };
        let border_color: u32 = if ctx.dark { 0x0049_3A28 } else { 0x00E8_E3D3 };

        let _ = DwmSetWindowAttribute(
            hwnd,
            DWMWA_CAPTION_COLOR as u32,
            (&caption_color as *const u32).cast(),
            std::mem::size_of::<u32>() as u32,
        );
        let _ = DwmSetWindowAttribute(
            hwnd,
            DWMWA_TEXT_COLOR as u32,
            (&text_color as *const u32).cast(),
            std::mem::size_of::<u32>() as u32,
        );
        let _ = DwmSetWindowAttribute(
            hwnd,
            DWMWA_BORDER_COLOR as u32,
            (&border_color as *const u32).cast(),
            std::mem::size_of::<u32>() as u32,
        );
        1
    }

    let ctx = Ctx {
        pid: unsafe { GetCurrentProcessId() },
        dark,
    };
    unsafe {
        EnumWindows(Some(enum_cb), (&ctx as *const Ctx) as LPARAM);
    }
}

#[cfg(not(windows))]
pub fn apply_window_titlebar_theme(_dark: bool) {}

/// Windows Job Object с `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`: гарантирует, что при
/// аварийном завершении GUI ядро (`mihomo` / `clash-rs`) автоматически завершится ОС.
#[cfg(windows)]
pub struct ChildJobGuard {
    handle: windows_sys::Win32::Foundation::HANDLE,
}

#[cfg(windows)]
#[allow(unsafe_code)]
unsafe impl Send for ChildJobGuard {}

#[cfg(windows)]
#[allow(unsafe_code)]
impl ChildJobGuard {
    pub fn attach_child(raw_process_handle: *mut std::ffi::c_void) -> Option<Self> {
        use windows_sys::Win32::Foundation::CloseHandle;
        use windows_sys::Win32::System::JobObjects::{
            AssignProcessToJobObject, CreateJobObjectW, JobObjectExtendedLimitInformation,
            SetInformationJobObject, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
            JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
        };

        if raw_process_handle.is_null() {
            return None;
        }
        unsafe {
            let job = CreateJobObjectW(std::ptr::null(), std::ptr::null());
            if job == 0 {
                return None;
            }
            let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = std::mem::zeroed();
            info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
            let set_ok = SetInformationJobObject(
                job,
                JobObjectExtendedLimitInformation,
                (&info as *const JOBOBJECT_EXTENDED_LIMIT_INFORMATION).cast(),
                std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
            );
            if set_ok == 0 {
                CloseHandle(job);
                return None;
            }
            let assign_ok = AssignProcessToJobObject(job, raw_process_handle as isize);
            if assign_ok == 0 {
                CloseHandle(job);
                return None;
            }
            Some(Self { handle: job })
        }
    }
}

#[cfg(windows)]
#[allow(unsafe_code)]
impl Drop for ChildJobGuard {
    fn drop(&mut self) {
        if self.handle != 0 {
            unsafe {
                windows_sys::Win32::Foundation::CloseHandle(self.handle);
            }
        }
    }
}

#[cfg(not(windows))]
pub struct ChildJobGuard;

#[cfg(not(windows))]
impl ChildJobGuard {
    pub fn attach_child(_raw_process_handle: *mut std::ffi::c_void) -> Option<Self> {
        None
    }
}

#[cfg(all(test, windows))]
#[test]
#[allow(unsafe_code)]
fn route_check_recognizes_windows_loopback_without_network_io() {
    use std::net::Ipv4Addr;
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GetBestInterface, GetIfEntry2, MIB_IF_ROW2,
    };
    // SAFETY: the OS writes to initialized storage, and Alias is read in bounds.
    let alias = unsafe {
        let mut row: MIB_IF_ROW2 = std::mem::zeroed();
        let addr = u32::from_ne_bytes(Ipv4Addr::LOCALHOST.octets());
        assert_eq!(GetBestInterface(addr, &mut row.InterfaceIndex), 0);
        assert_eq!(GetIfEntry2(&mut row), 0);
        let n = row.Alias.iter().position(|&c| c == 0).unwrap();
        String::from_utf16(&row.Alias[..n]).unwrap()
    };
    tun_status(&alias, &[Ipv4Addr::LOCALHOST]).unwrap();
}
