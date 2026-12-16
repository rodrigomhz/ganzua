//! Batería de periféricos en la bandeja del sistema de Windows:
//! cascos, ratones, teclados y mandos (Bluetooth, Logitech, Xbox y PlayStation).

// Sin ventana de consola en la versión final.
#![cfg_attr(all(windows, not(debug_assertions)), windows_subsystem = "windows")]
#![cfg_attr(not(windows), allow(dead_code))]

mod alerts;
mod device;
mod hidpp;
mod icon;
mod sony;
#[cfg(windows)]
mod win;

fn main() {
    #[cfg(windows)]
    {
        if std::env::args().any(|a| a == "--list" || a == "-l") {
            win::list();
        } else {
            win::run();
        }
    }
    #[cfg(not(windows))]
    {
        eprintln!(
            "bateria-tray es una aplicación para Windows. En otros sistemas solo se compilan las pruebas (`cargo test`)."
        );
        std::process::exit(1);
    }
}
