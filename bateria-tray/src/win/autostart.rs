//! "Iniciar con Windows": una entrada en HKCU\...\Run (no necesita permisos de administrador).

use std::ptr::null_mut;

use windows_sys::Win32::System::Registry::*;

use super::wide;

const RUN_KEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";
const VALUE: &str = "BateriaTray";

fn command() -> Option<String> {
    let exe = std::env::current_exe().ok()?;
    Some(format!("\"{}\"", exe.display()))
}

fn current_value() -> Option<String> {
    let key = wide(RUN_KEY);
    let name = wide(VALUE);
    let mut buf = [0u16; 1024];
    let mut size = (buf.len() * 2) as u32;
    let r = unsafe {
        RegGetValueW(
            HKEY_CURRENT_USER,
            key.as_ptr(),
            name.as_ptr(),
            RRF_RT_REG_SZ,
            null_mut(),
            buf.as_mut_ptr().cast(),
            &mut size,
        )
    };
    (r == 0).then(|| super::from_wide(&buf))
}

pub fn is_enabled() -> bool {
    current_value().is_some()
}

pub fn set(enabled: bool) {
    let key = wide(RUN_KEY);
    let name = wide(VALUE);
    unsafe {
        if enabled {
            let Some(cmd) = command() else { return };
            let data = wide(&cmd);
            RegSetKeyValueW(
                HKEY_CURRENT_USER,
                key.as_ptr(),
                name.as_ptr(),
                REG_SZ,
                data.as_ptr().cast(),
                (data.len() * 2) as u32,
            );
        } else {
            RegDeleteKeyValueW(HKEY_CURRENT_USER, key.as_ptr(), name.as_ptr());
        }
    }
}

/// Si el .exe se ha movido de sitio, actualiza la ruta guardada.
pub fn refresh_path() {
    if let (Some(saved), Some(cmd)) = (current_value(), command())
        && saved != cmd
    {
        set(true);
    }
}
