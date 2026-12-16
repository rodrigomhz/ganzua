//! Periféricos que hablan protocolos propios por HID: Logitech (HID++) y
//! mandos de PlayStation. Solo se enumeran esos fabricantes, para no abrir
//! dispositivos que no nos interesan.

use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use hidapi::{DeviceInfo, HidApi, HidDevice};

use crate::device::{Charge, Device, Kind, Source, kind_from_name};
use crate::hidpp::{self, DIRECT, Hidpp, LOGITECH_VID, Transport, interface_key};
use crate::sony::{self, Model, Parsed, SONY_VID};

pub struct HidScanner {
    api: Option<HidApi>,
}

impl HidScanner {
    pub fn new() -> Self {
        // Sin enumeración automática: solo se buscan los fabricantes que nos interesan.
        HidApi::disable_device_discovery();
        Self {
            api: HidApi::new().ok(),
        }
    }

    pub fn scan(&mut self) -> Vec<Device> {
        let Some(api) = self.api.as_mut() else {
            return Vec::new();
        };
        let _ = api.reset_devices();
        let _ = api.add_devices(LOGITECH_VID, 0);
        let _ = api.add_devices(SONY_VID, 0);
        let infos: Vec<DeviceInfo> = api.device_list().cloned().collect();
        let mut out = logitech(api, &infos);
        out.extend(playstation(api, &infos));
        out
    }
}

struct WinTransport {
    long: Option<HidDevice>,
    short: Option<HidDevice>,
}

impl Transport for WinTransport {
    fn write(&mut self, report: &[u8]) -> Result<(), hidpp::Error> {
        let dev = if report[0] == 0x11 {
            &self.long
        } else {
            &self.short
        };
        let dev = dev.as_ref().ok_or(hidpp::Error::Io)?;
        dev.write(report).map(|_| ()).map_err(|_| hidpp::Error::Io)
    }

    fn read(&mut self, buf: &mut [u8], timeout: Duration) -> Result<usize, hidpp::Error> {
        let ms = |d: Duration| d.as_millis().min(i32::MAX as u128) as i32;
        let io = |_| hidpp::Error::Io;
        match (&self.long, &self.short) {
            (Some(d), None) | (None, Some(d)) => d.read_timeout(buf, ms(timeout)).map_err(io),
            // Las respuestas pueden llegar por cualquiera de las dos colecciones
            // (p. ej. los errores del receptor siempre son informes cortos).
            (Some(l), Some(s)) => {
                let deadline = Instant::now() + timeout;
                loop {
                    let n = l.read_timeout(buf, 4).map_err(io)?;
                    if n > 0 {
                        return Ok(n);
                    }
                    let n = s.read_timeout(buf, 0).map_err(io)?;
                    if n > 0 {
                        return Ok(n);
                    }
                    if Instant::now() >= deadline {
                        return Ok(0);
                    }
                }
            }
            (None, None) => Err(hidpp::Error::Io),
        }
    }
}

fn logitech(api: &HidApi, infos: &[DeviceInfo]) -> Vec<Device> {
    // interfaz → (colección larga, colección corta). Los receptores usan la
    // usage page 0xFF00; los dispositivos Logitech G, la 0xFF43.
    let mut ifaces: BTreeMap<String, (Option<&DeviceInfo>, Option<&DeviceInfo>)> = BTreeMap::new();
    for d in infos
        .iter()
        .filter(|d| d.vendor_id() == LOGITECH_VID && matches!(d.usage_page(), 0xFF00 | 0xFF43))
    {
        let key = interface_key(&d.path().to_string_lossy());
        let e = ifaces.entry(key).or_default();
        match d.usage() {
            0x0002 | 0x0202 => e.0 = Some(d),
            0x0001 | 0x0201 => e.1 = Some(d),
            _ => {}
        }
    }

    let mut out = Vec::new();
    for (key, (long, short)) in ifaces {
        let open = |d: Option<&DeviceInfo>| d.and_then(|d| api.open_path(d.path()).ok());
        let t = WinTransport {
            long: open(long),
            short: open(short),
        };
        let has_long = t.long.is_some();
        if !has_long && t.short.is_none() {
            continue;
        }
        let product = long
            .or(short)
            .and_then(|d| d.product_string())
            .unwrap_or("")
            .to_string();
        for info in Hidpp::new(t, has_long).scan() {
            let name = info
                .name
                .clone()
                .or_else(|| (info.index == DIRECT && !product.is_empty()).then(|| product.clone()))
                .unwrap_or_else(|| "Dispositivo Logitech".to_string());
            let kind = info
                .kind
                .or_else(|| kind_from_name(&name))
                .unwrap_or(Kind::Other);
            out.push(Device {
                id: format!("logi:{key}:{}", info.index),
                name,
                kind,
                level: info.battery.level,
                approximate: info.battery.approximate,
                charge: info.battery.charge,
                source: Source::Logitech,
            });
        }
    }
    out
}

fn read_sony(dev: &HidDevice, model: Model) -> Option<(u8, Charge)> {
    let mut buf = [0u8; 128];
    let mut asked_full = false;
    for _ in 0..6 {
        let n = dev.read_timeout(&mut buf, 150).ok()?;
        if n == 0 {
            continue;
        }
        match sony::parse(model, &buf[..n]) {
            Parsed::Battery { level, charge } => return Some((level, charge)),
            Parsed::NeedFullReports if !asked_full => {
                asked_full = true;
                let (id, len) = model.full_mode_feature();
                let mut f = vec![0u8; len];
                f[0] = id;
                let _ = dev.get_feature_report(&mut f);
            }
            _ => {}
        }
    }
    None
}

fn playstation(api: &HidApi, infos: &[DeviceInfo]) -> Vec<Device> {
    let mut out: Vec<Device> = Vec::new();
    let mut seen = std::collections::HashSet::new();
    for d in infos.iter().filter(|d| d.vendor_id() == SONY_VID) {
        let Some(model) = Model::from_pid(d.product_id()) else {
            continue;
        };
        let key = interface_key(&d.path().to_string_lossy());
        if !seen.insert(key.clone()) {
            continue;
        }
        let Ok(dev) = api.open_path(d.path()) else {
            continue;
        };
        let Some((level, charge)) = read_sony(&dev, model) else {
            continue;
        };
        // Nombres únicos para que no se fusionen dos mandos iguales.
        let same = out
            .iter()
            .filter(|o| o.name.starts_with(model.name()))
            .count();
        let name = if same == 0 {
            model.name().to_string()
        } else {
            format!("{} {}", model.name(), same + 1)
        };
        out.push(Device {
            id: format!("sony:{key}"),
            name,
            kind: Kind::Controller,
            level,
            approximate: true, // el mando solo informa en pasos de 10 %
            charge,
            source: Source::Sony,
        });
    }
    out
}
