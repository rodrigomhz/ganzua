//! Protocolo Logitech HID++ 2.0 (ratones, teclados y cascos Logitech/Logitech G,
//! tanto por receptor Unifying/Bolt/Lightspeed como por cable o Bluetooth).
//!
//! Solo la lógica del protocolo: el acceso al hardware va detrás de [`Transport`],
//! así se puede probar sin dispositivos.

use std::time::{Duration, Instant};

use crate::device::{Charge, Kind};

pub const LOGITECH_VID: u16 = 0x046D;

const SHORT: u8 = 0x10;
const LONG: u8 = 0x11;
const SW_ID: u8 = 0x0A;
/// Índice del propio dispositivo cuando no hay receptor de por medio.
pub const DIRECT: u8 = 0xFF;
const TIMEOUT: Duration = Duration::from_millis(400);

const F_ROOT: u16 = 0x0000;
const F_DEVICE_NAME: u16 = 0x0005;
const F_BATTERY_STATUS: u16 = 0x1000;
const F_BATTERY_VOLTAGE: u16 = 0x1001;
const F_UNIFIED_BATTERY: u16 = 0x1004;
const F_ADC_MEASUREMENT: u16 = 0x1F20;

#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    Io,
    Timeout,
    /// Código de error devuelto por el dispositivo o el receptor.
    Device(u8),
    Unsupported,
}

/// Canal de informes HID hacia un interfaz HID++.
pub trait Transport {
    fn write(&mut self, report: &[u8]) -> Result<(), Error>;
    /// Lee un informe de entrada. `Ok(0)` si se agota el tiempo.
    fn read(&mut self, buf: &mut [u8], timeout: Duration) -> Result<usize, Error>;
}

#[derive(Debug, PartialEq)]
pub struct Battery {
    pub level: u8,
    pub approximate: bool,
    pub charge: Charge,
}

#[derive(Debug, PartialEq)]
pub struct Info {
    pub index: u8,
    pub name: Option<String>,
    pub kind: Option<Kind>,
    pub battery: Battery,
}

pub struct Hidpp<T: Transport> {
    t: T,
    long: bool,
}

impl<T: Transport> Hidpp<T> {
    /// `long`: si el interfaz acepta informes largos (0x11). Si no, se usan cortos.
    pub fn new(t: T, long: bool) -> Self {
        Self { t, long }
    }

    fn request(&mut self, idx: u8, feat: u8, func: u8, params: &[u8]) -> Result<[u8; 16], Error> {
        let mut msg = [0u8; 20];
        let len = if self.long { 20 } else { 7 };
        msg[0] = if self.long { LONG } else { SHORT };
        msg[1] = idx;
        msg[2] = feat;
        msg[3] = (func << 4) | SW_ID;
        let n = params.len().min(len - 4);
        msg[4..4 + n].copy_from_slice(&params[..n]);
        self.t.write(&msg[..len])?;

        let deadline = Instant::now() + TIMEOUT;
        let mut buf = [0u8; 64];
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Err(Error::Timeout);
            }
            let n = self.t.read(&mut buf, left)?;
            if let Some(r) = classify(&buf[..n], idx, feat, msg[3]) {
                return r;
            }
        }
    }

    /// Versión del protocolo HID++ del dispositivo en `idx`, si responde.
    pub fn ping(&mut self, idx: u8) -> Result<u8, Error> {
        let r = self.request(idx, 0, 1, &[0, 0, 0x5A])?;
        Ok(r[0])
    }

    fn feature(&mut self, idx: u8, id: u16) -> Result<u8, Error> {
        if id == F_ROOT {
            return Ok(0);
        }
        let r = self.request(idx, 0, 0, &id.to_be_bytes())?;
        if r[0] == 0 {
            Err(Error::Unsupported)
        } else {
            Ok(r[0])
        }
    }

    pub fn name(&mut self, idx: u8) -> Option<String> {
        let f = self.feature(idx, F_DEVICE_NAME).ok()?;
        let len = self.request(idx, f, 0, &[]).ok()?[0] as usize;
        let mut bytes = Vec::with_capacity(len);
        while bytes.len() < len {
            let r = self.request(idx, f, 1, &[bytes.len() as u8]).ok()?;
            let chunk = if self.long { 16 } else { 3 };
            let take = chunk.min(len - bytes.len());
            bytes.extend_from_slice(&r[..take]);
        }
        let s = String::from_utf8_lossy(&bytes)
            .trim_matches(char::from(0))
            .trim()
            .to_string();
        (!s.is_empty()).then_some(s)
    }

    pub fn kind(&mut self, idx: u8) -> Option<Kind> {
        let f = self.feature(idx, F_DEVICE_NAME).ok()?;
        let t = self.request(idx, f, 2, &[]).ok()?[0];
        match t {
            0 | 2 => Some(Kind::Keyboard),
            3..=5 => Some(Kind::Mouse),
            8 => Some(Kind::Headset),
            _ => None,
        }
    }

    /// Lee la batería probando, por orden, las distintas "features" que usa Logitech.
    /// Devuelve también si la lectura vino de la feature de los cascos.
    pub fn battery(&mut self, idx: u8) -> Option<(Battery, bool)> {
        if let Ok(f) = self.feature(idx, F_UNIFIED_BATTERY) {
            let caps = self.request(idx, f, 0, &[]).ok()?;
            let st = self.request(idx, f, 1, &[]).ok()?;
            return Some((decode_unified(&caps, &st), false));
        }
        if let Ok(f) = self.feature(idx, F_BATTERY_STATUS) {
            let r = self.request(idx, f, 0, &[]).ok()?;
            return decode_status(&r).map(|b| (b, false));
        }
        if let Ok(f) = self.feature(idx, F_BATTERY_VOLTAGE) {
            let r = self.request(idx, f, 0, &[]).ok()?;
            return Some((decode_voltage(&r), false));
        }
        if let Ok(f) = self.feature(idx, F_ADC_MEASUREMENT) {
            let r = self.request(idx, f, 0, &[]).ok()?;
            return decode_adc(&r).map(|b| (b, true));
        }
        None
    }

    /// Lo que se puede saber del dispositivo en `idx`, si es HID++ 2.0 y tiene batería.
    pub fn probe(&mut self, idx: u8) -> Result<Option<Info>, Error> {
        if self.ping(idx)? < 2 {
            return Ok(None);
        }
        let Some((battery, headset)) = self.battery(idx) else {
            return Ok(None);
        };
        let name = self.name(idx);
        let kind = self.kind(idx).or(headset.then_some(Kind::Headset));
        Ok(Some(Info {
            index: idx,
            name,
            kind,
            battery,
        }))
    }

    /// Recorre el interfaz: primero como dispositivo directo y, si no contesta
    /// como HID++ 2.0, como receptor con hasta 6 dispositivos emparejados.
    pub fn scan(&mut self) -> Vec<Info> {
        match self.probe(DIRECT) {
            Ok(Some(info)) => return vec![info],
            // Ni siquiera un error: no es un interfaz HID++.
            Err(Error::Timeout) | Err(Error::Io) => return Vec::new(),
            // Un dispositivo HID++ 2.0 sin batería (p. ej. con cable).
            Ok(None) => return Vec::new(),
            // Error HID++ 1.0: es un receptor.
            Err(_) => {}
        }
        (1..=6)
            .filter_map(|i| self.probe(i).unwrap_or_default())
            .collect()
    }
}

/// En Windows cada "colección" HID de un mismo interfaz tiene su propia ruta
/// (`...&Col01#...&0000#{...}` / `...&Col02#...&0001#{...}`). Quitando el
/// `&ColNN` y el último número de instancia queda una clave del interfaz físico.
pub fn interface_key(path: &str) -> String {
    let mut s = path.to_ascii_lowercase();
    if let Some(i) = s.find("&col")
        && s.len() >= i + 6
    {
        s.replace_range(i..i + 6, "");
        if let Some(end) = s.rfind("#{") {
            let head = &s[..end];
            if let (Some(amp), Some(hash)) = (head.rfind('&'), head.rfind('#'))
                && amp > hash
            {
                s.replace_range(amp..end, "");
            }
        }
    }
    s
}

/// ¿Es este informe la respuesta a nuestra petición?
fn classify(r: &[u8], idx: u8, feat: u8, fnsw: u8) -> Option<Result<[u8; 16], Error>> {
    if r.len() < 7 || (r[0] != SHORT && r[0] != LONG) || r[1] != idx {
        return None;
    }
    // Error HID++ 1.0 (receptores) o 2.0: [id, idx, 8F|FF, feat, fnsw, código]
    if (r[2] == 0x8F || r[2] == 0xFF) && r[3] == feat && r[4] == fnsw {
        return Some(Err(Error::Device(r[5])));
    }
    if r[2] == feat && r[3] == fnsw {
        let mut p = [0u8; 16];
        let n = (r.len() - 4).min(16);
        p[..n].copy_from_slice(&r[4..4 + n]);
        return Some(Ok(p));
    }
    None
}

/// Curva voltaje (mV) → % de una batería Li-ion, la misma que usa Solaar.
const LION_CURVE: [(u16, u8); 13] = [
    (4186, 100),
    (4067, 90),
    (3989, 80),
    (3922, 70),
    (3859, 60),
    (3811, 50),
    (3778, 40),
    (3751, 30),
    (3717, 20),
    (3671, 10),
    (3646, 5),
    (3579, 2),
    (3500, 0),
];

pub fn voltage_to_percent(mv: u16) -> u8 {
    if mv >= LION_CURVE[0].0 {
        return 100;
    }
    for w in LION_CURVE.windows(2) {
        let (hv, hp) = w[0];
        let (lv, lp) = w[1];
        if mv >= lv {
            let frac = f32::from(mv - lv) / f32::from(hv - lv);
            return (f32::from(lp) + frac * f32::from(hp - lp)).round() as u8;
        }
    }
    0
}

/// Feature 0x1004 UNIFIED_BATTERY.
fn decode_unified(caps: &[u8; 16], st: &[u8; 16]) -> Battery {
    let soc_supported = caps[1] & 0x02 != 0;
    let charge = match st[2] {
        0 => Charge::Discharging,
        1 | 2 => Charge::Charging,
        3 => Charge::Full,
        _ => Charge::Unknown,
    };
    let (level, approximate) = if charge == Charge::Full {
        (100, false)
    } else if soc_supported || st[0] > 0 {
        (st[0].min(100), false)
    } else {
        let lvl = st[1];
        let pct = if lvl & 0x08 != 0 {
            90
        } else if lvl & 0x04 != 0 {
            50
        } else if lvl & 0x02 != 0 {
            20
        } else {
            5
        };
        (pct, true)
    };
    Battery {
        level,
        approximate,
        charge,
    }
}

/// Feature 0x1000 BATTERY_STATUS.
fn decode_status(r: &[u8; 16]) -> Option<Battery> {
    let charge = match r[2] {
        0 => Charge::Discharging,
        1 | 2 | 4 => Charge::Charging,
        3 => Charge::Full,
        _ => Charge::Unknown,
    };
    let level = if charge == Charge::Full {
        100
    } else {
        r[0].min(100)
    };
    if level == 0 && charge != Charge::Discharging {
        return None; // nivel desconocido mientras carga
    }
    Some(Battery {
        level,
        approximate: false,
        charge,
    })
}

/// Feature 0x1001 BATTERY_VOLTAGE.
fn decode_voltage(r: &[u8; 16]) -> Battery {
    let mv = u16::from_be_bytes([r[0], r[1]]);
    let flags = r[2];
    let charge = if flags & 0x80 != 0 {
        match flags & 0x07 {
            1 => Charge::Full,
            7 => Charge::Unknown,
            _ => Charge::Charging,
        }
    } else {
        Charge::Discharging
    };
    let level = if charge == Charge::Full {
        100
    } else {
        voltage_to_percent(mv)
    };
    Battery {
        level,
        approximate: true,
        charge,
    }
}

/// Feature 0x1F20 ADC_MEASUREMENT (cascos Logitech G). `None` si está apagado.
fn decode_adc(r: &[u8; 16]) -> Option<Battery> {
    let mv = u16::from_be_bytes([r[0], r[1]]);
    let flags = r[2];
    if flags & 0x01 == 0 {
        return None;
    }
    let charge = if flags & 0x02 != 0 {
        Charge::Charging
    } else {
        Charge::Discharging
    };
    Some(Battery {
        level: voltage_to_percent(mv),
        approximate: true,
        charge,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::{HashMap, VecDeque};

    /// Respuestas de un dispositivo simulado: (features, datos por (feature, función), versión).
    type FakeDevice = (Vec<u16>, HashMap<(u16, u8), Vec<u8>>, u8);

    #[derive(Default)]
    struct Fake {
        devices: HashMap<u8, FakeDevice>,
        receiver: bool,
        silent: bool,
        queue: VecDeque<Vec<u8>>,
    }

    impl Fake {
        fn add(&mut self, idx: u8, proto: u8, feats: &[(u16, u8, &[u8])]) {
            let mut list = vec![F_ROOT];
            let mut resp = HashMap::new();
            for (f, func, data) in feats {
                if !list.contains(f) {
                    list.push(*f);
                }
                resp.insert((*f, *func), data.to_vec());
            }
            self.devices.insert(idx, (list, resp, proto));
        }
    }

    impl Transport for Fake {
        fn write(&mut self, m: &[u8]) -> Result<(), Error> {
            if self.silent {
                return Ok(());
            }
            let (idx, feat, fnsw) = (m[1], m[2], m[3]);
            let func = fnsw >> 4;
            let err = |code| vec![SHORT, idx, 0x8F, feat, fnsw, code, 0];
            // Un "ruido" de notificación antes de cada respuesta.
            self.queue
                .push_back(vec![LONG, idx, 0x04, 0x00, 0, 0, 0, 0]);
            let Some((feats, resp, proto)) = self.devices.get(&idx) else {
                self.queue
                    .push_back(err(if self.receiver { 0x08 } else { 0x01 }));
                return Ok(());
            };
            let mut out = vec![LONG, idx, feat, fnsw];
            if feat == 0 && func == 1 {
                out.extend([*proto, 0, m[6]]);
            } else if feat == 0 && func == 0 {
                let id = u16::from_be_bytes([m[4], m[5]]);
                let pos = feats.iter().position(|f| *f == id).unwrap_or(0);
                out.push(pos as u8);
            } else {
                let fid = feats[feat as usize];
                let mut data = resp.get(&(fid, func)).cloned().unwrap_or_default();
                if fid == F_DEVICE_NAME && func == 1 {
                    data = data[m[4] as usize..].to_vec();
                }
                out.extend(data);
            }
            out.resize(20, 0);
            self.queue.push_back(out);
            Ok(())
        }

        fn read(&mut self, buf: &mut [u8], _t: Duration) -> Result<usize, Error> {
            match self.queue.pop_front() {
                Some(r) => {
                    buf[..r.len()].copy_from_slice(&r);
                    Ok(r.len())
                }
                None => {
                    std::thread::sleep(Duration::from_millis(5));
                    Ok(0)
                }
            }
        }
    }

    #[test]
    fn voltage_curve() {
        assert_eq!(voltage_to_percent(4300), 100);
        assert_eq!(voltage_to_percent(3811), 50);
        assert_eq!(voltage_to_percent(3400), 0);
        let mid = voltage_to_percent(3835);
        assert!((54..=56).contains(&mid), "{mid}");
    }

    #[test]
    fn receiver_with_unified_battery_mouse() {
        let mut f = Fake {
            receiver: true,
            ..Default::default()
        };
        let name = b"\x09G305 Mouse";
        f.add(
            2,
            4,
            &[
                (F_DEVICE_NAME, 0, &[10]),
                (F_DEVICE_NAME, 1, &name[1..]),
                (F_DEVICE_NAME, 2, &[3]),
                (F_UNIFIED_BATTERY, 0, &[0x0F, 0x02]),
                (F_UNIFIED_BATTERY, 1, &[37, 0x04, 0, 0]),
            ],
        );
        let infos = Hidpp::new(f, true).scan();
        assert_eq!(infos.len(), 1);
        let i = &infos[0];
        assert_eq!(i.index, 2);
        assert_eq!(i.name.as_deref(), Some("G305 Mouse"));
        assert_eq!(i.kind, Some(Kind::Mouse));
        assert_eq!(
            i.battery,
            Battery {
                level: 37,
                approximate: false,
                charge: Charge::Discharging
            }
        );
    }

    #[test]
    fn direct_headset_with_adc() {
        let mut f = Fake::default();
        f.add(DIRECT, 4, &[(F_ADC_MEASUREMENT, 0, &[0x0E, 0xE3, 0x03])]); // 3811 mV, cargando
        let infos = Hidpp::new(f, true).scan();
        assert_eq!(infos.len(), 1);
        assert_eq!(infos[0].kind, Some(Kind::Headset));
        assert_eq!(infos[0].name, None);
        assert_eq!(infos[0].battery.level, 50);
        assert_eq!(infos[0].battery.charge, Charge::Charging);
    }

    #[test]
    fn headset_off_is_skipped() {
        let mut f = Fake::default();
        f.add(DIRECT, 4, &[(F_ADC_MEASUREMENT, 0, &[0, 0, 0])]);
        assert!(Hidpp::new(f, true).scan().is_empty());
    }

    #[test]
    fn short_reports_and_battery_status() {
        let mut f = Fake::default();
        f.add(DIRECT, 2, &[(F_BATTERY_STATUS, 0, &[0, 0, 3])]);
        let infos = Hidpp::new(f, false).scan();
        assert_eq!(
            infos[0].battery,
            Battery {
                level: 100,
                approximate: false,
                charge: Charge::Full
            }
        );
    }

    #[test]
    fn silent_interface_gives_up_fast() {
        let f = Fake {
            silent: true,
            ..Default::default()
        };
        let t = Instant::now();
        assert!(Hidpp::new(f, true).scan().is_empty());
        assert!(t.elapsed() < Duration::from_millis(900));
    }

    #[test]
    fn decoders() {
        let mut r = [0u8; 16];
        r[..3].copy_from_slice(&[0x0F, 0xD8, 0x80]); // 4056 mV, cargando
        let b = decode_voltage(&r);
        assert_eq!(b.charge, Charge::Charging);
        assert!(b.level >= 85 && b.level <= 90);

        let mut caps = [0u8; 16];
        let mut st = [0u8; 16];
        st[1] = 0x02; // solo nivel "bajo"
        caps[1] = 0;
        let b = decode_unified(&caps, &st);
        assert_eq!((b.level, b.approximate), (20, true));
    }

    #[test]
    fn collection_paths_share_a_key() {
        let a = r"\\?\HID#VID_046D&PID_C539&MI_02&Col01#8&2b1f8e2&0&0000#{4d1e55b2-f16f-11cf-88cb-001111000030}";
        let b = r"\\?\HID#VID_046D&PID_C539&MI_02&Col02#8&2b1f8e2&0&0001#{4d1e55b2-f16f-11cf-88cb-001111000030}";
        let other = r"\\?\HID#VID_046D&PID_C539&MI_02&Col01#8&99aa00&0&0000#{4d1e55b2-f16f-11cf-88cb-001111000030}";
        assert_eq!(interface_key(a), interface_key(b));
        assert_ne!(interface_key(a), interface_key(other));
        // Rutas de Linux (sin colecciones) quedan igual.
        assert_eq!(interface_key("/dev/hidraw3"), "/dev/hidraw3");
    }
}
