//! Todo lo específico de Windows.

mod autostart;
mod bluetooth;
mod hid;
mod tray;
mod xinput;

use crate::device::{Device, merge};

pub use tray::run;

/// Cadena terminada en NUL para las APIs "W".
pub(crate) fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

pub(crate) fn from_wide(buf: &[u16]) -> String {
    let end = buf.iter().position(|c| *c == 0).unwrap_or(buf.len());
    String::from_utf16_lossy(&buf[..end])
}

/// Lee todas las fuentes. Puede tardar unos cientos de ms si algún
/// dispositivo no contesta, por eso se llama desde un hilo aparte.
pub fn scan_all(hid: &mut hid::HidScanner) -> Vec<Device> {
    let mut all = bluetooth::scan();
    all.extend(xinput::scan());
    all.extend(hid.scan());
    merge(all)
}

/// `bateria-tray --list`: imprime lo que encuentra y sale.
pub fn list() {
    use windows_sys::Win32::System::Console::{ATTACH_PARENT_PROCESS, AllocConsole, AttachConsole};
    unsafe {
        if AttachConsole(ATTACH_PARENT_PROCESS) == 0 {
            AllocConsole();
        }
    }
    let devices = scan_all(&mut hid::HidScanner::new());
    if devices.is_empty() {
        println!("No se ha encontrado ningún periférico con batería.");
    }
    for d in &devices {
        println!(
            "{:<12} {:<40} {:>10}   [{:?}]",
            d.kind.label(),
            d.name,
            d.level_text(),
            d.source
        );
    }
}
