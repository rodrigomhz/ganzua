//! Icono en la bandeja del sistema con Win32 puro: una ventana oculta, un
//! temporizador y un hilo que lee las baterías. Sin frameworks de GUI, así el
//! proceso se queda en unos pocos MB de RAM y ~0 % de CPU.

use std::cell::RefCell;
use std::ffi::c_void;
use std::ptr::{null, null_mut};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::mpsc::{self, Sender};

use windows_sys::Win32::Foundation::*;
use windows_sys::Win32::Graphics::Gdi::*;
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::System::SystemInformation::GetLocalTime;
use windows_sys::Win32::System::Threading::CreateMutexW;
use windows_sys::Win32::UI::HiDpi::{
    DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2, SetProcessDpiAwarenessContext,
};
use windows_sys::Win32::UI::Shell::*;
use windows_sys::Win32::UI::WindowsAndMessaging::*;

use super::hid::HidScanner;
use super::{autostart, wide};
use crate::alerts::{self, Alerts};
use crate::device::{self, Charge, Device};
use crate::icon;

const WM_TRAY: u32 = WM_APP + 1;
const WM_SCAN_DONE: u32 = WM_APP + 2;

const TIMER_POLL: usize = 1;
const TIMER_SOON: usize = 2;
/// Cada cuánto se leen las baterías. Bajan despacio: no hace falta más.
const POLL_MS: u32 = 2 * 60 * 1000;
/// Espera tras conectar/desconectar algo (agrupa ráfagas de eventos).
const SOON_MS: u32 = 4 * 1000;

const ID_REFRESH: usize = 1;
const ID_AUTOSTART: usize = 2;
const ID_EXIT: usize = 3;
const ID_DEVICE_BASE: usize = 100;

const PBT_APMRESUMEAUTOMATIC: usize = 0x12;
const TRAY_UID: u32 = 1;

static TASKBAR_CREATED: AtomicU32 = AtomicU32::new(0);

struct App {
    hwnd: HWND,
    icon: HICON,
    devices: Vec<Device>,
    last_scan: Option<String>,
    alerts: Alerts,
    scan_tx: Sender<()>,
}

thread_local! {
    static APP: RefCell<Option<App>> = const { RefCell::new(None) };
}

/// Acceso al estado. `try_borrow_mut` evita pánicos si un mensaje llega
/// mientras ya estamos dentro (bucles modales de Windows).
fn with_app<R>(f: impl FnOnce(&mut App) -> R) -> Option<R> {
    APP.with(|a| a.try_borrow_mut().ok()?.as_mut().map(f))
}

fn copy_wide(dst: &mut [u16], s: &str) {
    let max = dst.len() - 1;
    let mut n = 0;
    for (d, c) in dst[..max].iter_mut().zip(s.encode_utf16()) {
        *d = c;
        n += 1;
    }
    dst[n] = 0;
}

fn now_hhmm() -> String {
    let mut t: SYSTEMTIME = unsafe { std::mem::zeroed() };
    unsafe { GetLocalTime(&mut t) };
    format!("{:02}:{:02}", t.wHour, t.wMinute)
}

/// Crea un HICON a partir de los píxeles de `icon::render`.
fn make_icon(level: Option<u8>, charging: bool) -> HICON {
    unsafe {
        let size = GetSystemMetrics(SM_CXSMICON).clamp(16, 64) as u32;
        let px = icon::render(size, level, charging);

        let mut bmi: BITMAPINFO = std::mem::zeroed();
        bmi.bmiHeader.biSize = size_of::<BITMAPINFOHEADER>() as u32;
        bmi.bmiHeader.biWidth = size as i32;
        bmi.bmiHeader.biHeight = -(size as i32); // de arriba abajo
        bmi.bmiHeader.biPlanes = 1;
        bmi.bmiHeader.biBitCount = 32;
        bmi.bmiHeader.biCompression = BI_RGB;

        let mut bits: *mut c_void = null_mut();
        let hdc = GetDC(null_mut());
        let color = CreateDIBSection(hdc, &bmi, DIB_RGB_COLORS, &mut bits, null_mut(), 0);
        ReleaseDC(null_mut(), hdc);
        if color.is_null() || bits.is_null() {
            return null_mut();
        }
        std::ptr::copy_nonoverlapping(px.as_ptr(), bits.cast::<u32>(), px.len());

        // Máscara monocromo a ceros: la transparencia la da el canal alfa.
        let stride = size.div_ceil(16) as usize * 2;
        let zeros = vec![0u8; stride * size as usize];
        let mask = CreateBitmap(size as i32, size as i32, 1, 1, zeros.as_ptr().cast());

        let info = ICONINFO {
            fIcon: 1,
            xHotspot: 0,
            yHotspot: 0,
            hbmMask: mask,
            hbmColor: color,
        };
        let h = CreateIconIndirect(&info);
        DeleteObject(color);
        DeleteObject(mask);
        h
    }
}

impl App {
    fn nid(&self) -> NOTIFYICONDATAW {
        let mut n: NOTIFYICONDATAW = unsafe { std::mem::zeroed() };
        n.cbSize = size_of::<NOTIFYICONDATAW>() as u32;
        n.hWnd = self.hwnd;
        n.uID = TRAY_UID;
        n
    }

    fn tooltip(&self) -> String {
        if self.last_scan.is_none() {
            return "Batería de periféricos\nLeyendo…".to_string();
        }
        device::tooltip(&self.devices, 127)
    }

    fn add_icon(&self) -> bool {
        let mut n = self.nid();
        n.uFlags = NIF_MESSAGE | NIF_ICON | NIF_TIP;
        n.uCallbackMessage = WM_TRAY;
        n.hIcon = self.icon;
        copy_wide(&mut n.szTip, &self.tooltip());
        unsafe { Shell_NotifyIconW(NIM_ADD, &n) != 0 }
    }

    fn update_icon(&self) {
        let mut n = self.nid();
        n.uFlags = NIF_ICON | NIF_TIP;
        n.hIcon = self.icon;
        copy_wide(&mut n.szTip, &self.tooltip());
        // Si Explorer aún no estaba listo al arrancar, el icono no existe: se crea.
        if unsafe { Shell_NotifyIconW(NIM_MODIFY, &n) } == 0 {
            self.add_icon();
        }
    }

    fn remove_icon(&self) {
        let n = self.nid();
        unsafe { Shell_NotifyIconW(NIM_DELETE, &n) };
    }

    fn balloon(&self, title: &str, body: &str) {
        let mut n = self.nid();
        n.uFlags = NIF_INFO;
        n.dwInfoFlags = NIIF_WARNING;
        copy_wide(&mut n.szInfoTitle, title);
        copy_wide(&mut n.szInfo, body);
        unsafe { Shell_NotifyIconW(NIM_MODIFY, &n) };
    }

    fn request_scan(&self) {
        let _ = self.scan_tx.send(());
    }

    fn on_scan(&mut self, devices: Vec<Device>) {
        self.devices = devices;
        self.last_scan = Some(now_hhmm());

        let urgent = device::most_urgent(&self.devices);
        let level = urgent.map(|d| d.level);
        let charging =
            urgent.is_some_and(|d| d.charge == Charge::Charging || d.charge == Charge::Full);
        let new_icon = make_icon(level, charging);
        if !new_icon.is_null() {
            let old = std::mem::replace(&mut self.icon, new_icon);
            self.update_icon();
            if !old.is_null() {
                unsafe { DestroyIcon(old) };
            }
        } else {
            self.update_icon();
        }

        let low = self.alerts.update(&self.devices);
        if !low.is_empty() {
            let (title, body) = alerts::message(&low);
            self.balloon(&title, &body);
        }
    }

    fn build_menu(&self) -> HMENU {
        unsafe {
            let menu = CreatePopupMenu();
            let add = |flags: u32, id: usize, text: &str| {
                let w = wide(text);
                AppendMenuW(menu, flags, id, w.as_ptr());
            };
            let header = match &self.last_scan {
                Some(t) => format!("Batería de periféricos · {t}"),
                None => "Batería de periféricos · leyendo…".to_string(),
            };
            add(MF_STRING | MF_GRAYED, 0, &header);
            AppendMenuW(menu, MF_SEPARATOR, 0, null());
            if self.devices.is_empty() && self.last_scan.is_some() {
                add(
                    MF_STRING | MF_GRAYED,
                    0,
                    "No se ha encontrado ningún periférico con batería",
                );
            }
            for (i, d) in self.devices.iter().enumerate() {
                add(MF_STRING, ID_DEVICE_BASE + i, &d.menu_line());
            }
            AppendMenuW(menu, MF_SEPARATOR, 0, null());
            add(MF_STRING, ID_REFRESH, "Actualizar ahora");
            let checked = if autostart::is_enabled() {
                MF_CHECKED
            } else {
                MF_UNCHECKED
            };
            add(MF_STRING | checked, ID_AUTOSTART, "Iniciar con Windows");
            AppendMenuW(menu, MF_SEPARATOR, 0, null());
            add(MF_STRING, ID_EXIT, "Salir");
            menu
        }
    }
}

fn show_menu(hwnd: HWND) {
    let Some(menu) = with_app(|a| a.build_menu()) else {
        return;
    };
    unsafe {
        let mut pt = POINT { x: 0, y: 0 };
        GetCursorPos(&mut pt);
        // Necesario para que el menú se cierre al hacer clic fuera.
        SetForegroundWindow(hwnd);
        let cmd = TrackPopupMenu(
            menu,
            TPM_RETURNCMD | TPM_RIGHTBUTTON | TPM_NONOTIFY,
            pt.x,
            pt.y,
            0,
            hwnd,
            null(),
        );
        DestroyMenu(menu);
        PostMessageW(hwnd, WM_NULL, 0, 0);
        match cmd as usize {
            ID_REFRESH => {
                with_app(|a| a.request_scan());
            }
            ID_AUTOSTART => autostart::set(!autostart::is_enabled()),
            ID_EXIT => {
                DestroyWindow(hwnd);
            }
            _ => {}
        }
    }
}

unsafe extern "system" fn wndproc(hwnd: HWND, msg: u32, wp: WPARAM, lp: LPARAM) -> LRESULT {
    match msg {
        WM_TRAY => {
            let event = (lp as u32) & 0xFFFF;
            if event == WM_LBUTTONUP || event == WM_RBUTTONUP {
                show_menu(hwnd);
            }
            0
        }
        WM_SCAN_DONE => {
            // SAFETY: el puntero lo creó el hilo lector con Box::into_raw.
            let devices = *unsafe { Box::from_raw(lp as *mut Vec<Device>) };
            with_app(|a| a.on_scan(devices));
            0
        }
        WM_TIMER => {
            if wp == TIMER_SOON {
                unsafe { KillTimer(hwnd, TIMER_SOON) };
            }
            with_app(|a| a.request_scan());
            0
        }
        WM_DEVICECHANGE => {
            unsafe { SetTimer(hwnd, TIMER_SOON, SOON_MS, None) };
            1
        }
        WM_POWERBROADCAST => {
            if wp == PBT_APMRESUMEAUTOMATIC {
                unsafe { SetTimer(hwnd, TIMER_SOON, SOON_MS * 3, None) };
            }
            1
        }
        WM_DESTROY => {
            with_app(|a| a.remove_icon());
            unsafe { PostQuitMessage(0) };
            0
        }
        m if m != 0 && m == TASKBAR_CREATED.load(Ordering::Relaxed) => {
            // Explorer se ha reiniciado: hay que volver a poner el icono.
            with_app(|a| a.add_icon());
            0
        }
        _ => unsafe { DefWindowProcW(hwnd, msg, wp, lp) },
    }
}

pub fn run() {
    unsafe {
        // Una sola instancia a la vez.
        let mutex_name = wide("Local\\BateriaTray-instancia-unica");
        let _mutex = CreateMutexW(null(), 1, mutex_name.as_ptr());
        if GetLastError() == ERROR_ALREADY_EXISTS {
            return;
        }

        SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);

        let hinst = GetModuleHandleW(null());
        let class = wide("BateriaTrayWnd");
        let wc = WNDCLASSW {
            lpfnWndProc: Some(wndproc),
            hInstance: hinst,
            lpszClassName: class.as_ptr(),
            ..std::mem::zeroed()
        };
        RegisterClassW(&wc);
        // Ventana normal pero nunca visible: las "message-only" no reciben
        // los avisos de dispositivos conectados (WM_DEVICECHANGE).
        let hwnd = CreateWindowExW(
            0,
            class.as_ptr(),
            class.as_ptr(),
            WS_OVERLAPPED,
            0,
            0,
            0,
            0,
            null_mut(),
            null_mut(),
            hinst,
            null(),
        );
        if hwnd.is_null() {
            return;
        }
        TASKBAR_CREATED.store(
            RegisterWindowMessageW(wide("TaskbarCreated").as_ptr()),
            Ordering::Relaxed,
        );

        // Hilo lector: las lecturas HID pueden tardar y no deben congelar el menú.
        let (tx, rx) = mpsc::channel::<()>();
        let target = hwnd as usize;
        std::thread::spawn(move || {
            let mut hid = HidScanner::new();
            while rx.recv().is_ok() {
                while rx.try_recv().is_ok() {} // agrupar peticiones repetidas
                let devices = super::scan_all(&mut hid);
                let ptr = Box::into_raw(Box::new(devices));
                if PostMessageW(target as HWND, WM_SCAN_DONE, 0, ptr as LPARAM) == 0 {
                    drop(Box::from_raw(ptr));
                }
            }
        });

        autostart::refresh_path();

        let app = App {
            hwnd,
            icon: make_icon(None, false),
            devices: Vec::new(),
            last_scan: None,
            alerts: Alerts::default(),
            scan_tx: tx,
        };
        app.add_icon();
        app.request_scan();
        APP.with(|a| *a.borrow_mut() = Some(app));
        SetTimer(hwnd, TIMER_POLL, POLL_MS, None);

        let mut msg: MSG = std::mem::zeroed();
        while GetMessageW(&mut msg, null_mut(), 0, 0) > 0 {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }

        if let Some(app) = APP.with(|a| a.borrow_mut().take())
            && !app.icon.is_null()
        {
            DestroyIcon(app.icon);
        }
    }
}
