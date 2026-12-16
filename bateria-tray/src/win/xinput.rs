//! Mandos de Xbox (y compatibles XInput) y los cascos de Xbox conectados al mando.
//! XInput solo da 4 niveles (vacío / bajo / medio / lleno), así que el % es aproximado.

use windows_sys::Win32::UI::Input::XboxController::*;

use crate::device::{Charge, Device, Kind, Source};

fn level(info: &XINPUT_BATTERY_INFORMATION) -> Option<u8> {
    if matches!(
        info.BatteryType,
        BATTERY_TYPE_DISCONNECTED | BATTERY_TYPE_WIRED | BATTERY_TYPE_UNKNOWN
    ) {
        return None;
    }
    Some(match info.BatteryLevel {
        BATTERY_LEVEL_EMPTY => 5,
        BATTERY_LEVEL_LOW => 20,
        BATTERY_LEVEL_MEDIUM => 55,
        _ => 100,
    })
}

pub fn scan() -> Vec<Device> {
    let mut out = Vec::new();
    for slot in 0..4u32 {
        let mut state = unsafe { std::mem::zeroed::<XINPUT_STATE>() };
        if unsafe { XInputGetState(slot, &mut state) } != 0 {
            continue; // no hay mando en este hueco
        }
        for (devtype, kind, label) in [
            (BATTERY_DEVTYPE_GAMEPAD, Kind::Controller, "Mando Xbox"),
            (
                BATTERY_DEVTYPE_HEADSET,
                Kind::Headset,
                "Cascos del mando Xbox",
            ),
        ] {
            let mut info = XINPUT_BATTERY_INFORMATION {
                BatteryType: 0,
                BatteryLevel: 0,
            };
            if unsafe { XInputGetBatteryInformation(slot, devtype, &mut info) } != 0 {
                continue;
            }
            let Some(level) = level(&info) else { continue };
            out.push(Device {
                id: format!("xinput:{slot}:{devtype}"),
                name: format!("{label} {}", slot + 1),
                kind,
                level,
                approximate: true,
                charge: Charge::Unknown,
                source: Source::XInput,
            });
        }
    }
    out
}
