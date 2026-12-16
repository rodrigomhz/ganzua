//! Modelo común de dispositivo y utilidades independientes de la plataforma.

use std::fmt::Write as _;

/// Tipo de periférico.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Kind {
    Headset,
    Mouse,
    Controller,
    Keyboard,
    Other,
}

impl Kind {
    pub fn emoji(self) -> &'static str {
        match self {
            Kind::Headset => "🎧",
            Kind::Mouse => "🖱",
            Kind::Controller => "🎮",
            Kind::Keyboard => "⌨",
            Kind::Other => "🔋",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Kind::Headset => "Cascos",
            Kind::Mouse => "Ratón",
            Kind::Controller => "Mando",
            Kind::Keyboard => "Teclado",
            Kind::Other => "Dispositivo",
        }
    }
}

/// Estado de carga.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Charge {
    Discharging,
    Charging,
    Full,
    Unknown,
}

impl Charge {
    pub fn is_plugged(self) -> bool {
        matches!(self, Charge::Charging | Charge::Full)
    }
}

/// De dónde sale la lectura. El orden es la prioridad al eliminar duplicados
/// (la primera gana): los protocolos del fabricante dan más información.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Source {
    Logitech,
    Sony,
    Bluetooth,
    XInput,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Device {
    /// Identificador estable entre lecturas (para no repetir avisos).
    pub id: String,
    pub name: String,
    pub kind: Kind,
    /// 0..=100
    pub level: u8,
    /// `true` si el nivel es una estimación gruesa (XInput, voltaje…).
    pub approximate: bool,
    pub charge: Charge,
    pub source: Source,
}

impl Device {
    /// "80 %", "≈60 %", "45 % (cargando)"…
    pub fn level_text(&self) -> String {
        let mut s = String::new();
        if self.approximate {
            s.push('≈');
        }
        let _ = write!(s, "{} %", self.level);
        match self.charge {
            Charge::Charging => s.push_str(" ⚡"),
            Charge::Full => s.push_str(" ✔"),
            _ => {}
        }
        s
    }

    /// Línea para el menú: "🎧 WH-1000XM4 — 80 %".
    pub fn menu_line(&self) -> String {
        format!(
            "{}  {} — {}",
            self.kind.emoji(),
            self.name,
            self.level_text()
        )
    }

    /// Línea corta para el tooltip.
    pub fn tooltip_line(&self) -> String {
        format!("{} {} {}", self.kind.emoji(), self.name, self.level_text())
    }
}

/// Adivina el tipo a partir del nombre (último recurso).
pub fn kind_from_name(name: &str) -> Option<Kind> {
    let n = name.to_lowercase();
    let has = |words: &[&str]| words.iter().any(|w| n.contains(w));

    if has(&[
        "controller",
        "gamepad",
        "mando",
        "dualsense",
        "dualshock",
        "wireless controller",
        "joy-con",
        "8bitdo",
        "xbox",
    ]) {
        return Some(Kind::Controller);
    }
    if has(&[
        "headset",
        "headphone",
        "auricular",
        "casco",
        "buds",
        "airpods",
        "earbud",
        "arctis",
        "hyperx cloud",
        "wh-",
        "wf-",
        "jabra",
        "quietcomfort",
        "hands-free",
        "pulse 3d",
    ]) {
        return Some(Kind::Headset);
    }
    if has(&[
        "mouse",
        "ratón",
        "raton",
        "mx master",
        "mx anywhere",
        "trackball",
        "viper",
        "deathadder",
    ]) {
        return Some(Kind::Mouse);
    }
    if has(&["keyboard", "teclado", "keys"]) {
        return Some(Kind::Keyboard);
    }
    None
}

/// Tipo según el "Class of Device" de Bluetooth clásico.
pub fn kind_from_class_of_device(cod: u32) -> Option<Kind> {
    let major = (cod >> 8) & 0x1F;
    let minor = (cod >> 2) & 0x3F;
    match major {
        // Audio/Vídeo: auriculares, manos libres, cascos…
        0x04 => Some(Kind::Headset),
        // Periférico: bits 6-7 del minor = teclado/apuntador, bits 2-5 = subtipo.
        0x05 => {
            let pointing = (minor >> 4) & 0x03;
            let sub = minor & 0x0F;
            match (pointing, sub) {
                (_, 0x01) | (_, 0x02) => Some(Kind::Controller), // joystick / gamepad
                (0x02, _) | (0x03, _) => Some(Kind::Mouse),
                (0x01, _) => Some(Kind::Keyboard),
                _ => None,
            }
        }
        _ => None,
    }
}

/// Limpia los sufijos que Windows añade a los nodos de perfil Bluetooth.
pub fn clean_bt_name(name: &str) -> String {
    const SUFFIXES: [&str; 6] = [
        " Hands-Free AG Audio",
        " Hands-Free AG",
        " Hands-Free",
        " Avrcp Transport",
        " Stereo",
        " Audio",
    ];
    let mut s = name.trim();
    for suf in SUFFIXES {
        if let Some(stripped) = s.strip_suffix(suf) {
            s = stripped.trim_end();
            break;
        }
    }
    s.to_string()
}

fn normalize(name: &str) -> String {
    name.chars()
        .filter(|c| c.is_alphanumeric())
        .flat_map(char::to_lowercase)
        .collect()
}

/// Junta las lecturas de todas las fuentes: quita duplicados (el mismo
/// dispositivo visto por Bluetooth y por su protocolo propio) y ordena.
pub fn merge(mut devices: Vec<Device>) -> Vec<Device> {
    devices.sort_by_key(|d| d.source);

    let mut out: Vec<Device> = Vec::with_capacity(devices.len());
    for d in devices {
        let key = normalize(&d.name);
        if !key.is_empty()
            && let Some(kept) = out.iter_mut().find(|k| normalize(&k.name) == key)
        {
            if kept.kind == Kind::Other {
                kept.kind = d.kind;
            }
            if kept.charge == Charge::Unknown {
                kept.charge = d.charge;
            }
            continue;
        }
        out.push(d);
    }

    // Un mando de Xbox por Bluetooth aparece también en XInput con un nombre
    // genérico: por cada uno visto por Bluetooth descartamos una entrada XInput.
    let mut bt_xbox = out
        .iter()
        .filter(|d| {
            d.source == Source::Bluetooth
                && d.kind == Kind::Controller
                && d.name.to_lowercase().contains("xbox")
        })
        .count();
    out.retain(|d| {
        if bt_xbox > 0 && d.source == Source::XInput && d.kind == Kind::Controller {
            bt_xbox -= 1;
            false
        } else {
            true
        }
    });

    out.sort_by(|a, b| a.kind.cmp(&b.kind).then_with(|| a.name.cmp(&b.name)));
    out
}

/// El dispositivo más urgente: el de menor batería entre los que no están
/// enchufados (si todos lo están, el menor de todos).
pub fn most_urgent(devices: &[Device]) -> Option<&Device> {
    devices
        .iter()
        .filter(|d| !d.charge.is_plugged())
        .min_by_key(|d| d.level)
        .or_else(|| devices.iter().min_by_key(|d| d.level))
}

/// Texto del tooltip, recortado a `max_utf16` unidades UTF-16 sin cortar líneas.
pub fn tooltip(devices: &[Device], max_utf16: usize) -> String {
    let mut s = String::from("Batería de periféricos");
    if devices.is_empty() {
        s.push_str("\nNingún dispositivo encontrado");
    }
    let mut used = s.encode_utf16().count();
    for (i, d) in devices.iter().enumerate() {
        let line = format!("\n{}", d.tooltip_line());
        let len = line.encode_utf16().count();
        let more = format!("\n(+{} más)", devices.len() - i);
        let reserve = if i + 1 < devices.len() {
            more.encode_utf16().count()
        } else {
            0
        };
        if used + len + reserve > max_utf16 {
            if used + more.encode_utf16().count() <= max_utf16 {
                s.push_str(&more);
            }
            break;
        }
        s.push_str(&line);
        used += len;
    }
    s
}

#[cfg(test)]
pub(crate) fn dev(name: &str, kind: Kind, level: u8, charge: Charge, source: Source) -> Device {
    Device {
        id: format!("{source:?}:{name}"),
        name: name.into(),
        kind,
        level,
        approximate: false,
        charge,
        source,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kinds_from_names() {
        assert_eq!(kind_from_name("WH-1000XM4"), Some(Kind::Headset));
        assert_eq!(
            kind_from_name("Xbox Wireless Controller"),
            Some(Kind::Controller)
        );
        assert_eq!(kind_from_name("MX Master 3S"), Some(Kind::Mouse));
        assert_eq!(kind_from_name("MX Keys"), Some(Kind::Keyboard));
        assert_eq!(kind_from_name("Galaxy Buds2 Pro"), Some(Kind::Headset));
        assert_eq!(kind_from_name("Cosa rara"), None);
    }

    #[test]
    fn kinds_from_cod() {
        assert_eq!(kind_from_class_of_device(0x240404), Some(Kind::Headset)); // auriculares
        assert_eq!(kind_from_class_of_device(0x002580), Some(Kind::Mouse));
        assert_eq!(kind_from_class_of_device(0x002540), Some(Kind::Keyboard));
        assert_eq!(kind_from_class_of_device(0x002508), Some(Kind::Controller));
        assert_eq!(kind_from_class_of_device(0x5a020c), None); // teléfono
    }

    #[test]
    fn cleans_bt_names() {
        assert_eq!(clean_bt_name("WH-1000XM4 Hands-Free AG"), "WH-1000XM4");
        assert_eq!(clean_bt_name("Buds Avrcp Transport"), "Buds");
        assert_eq!(clean_bt_name("MX Master 3"), "MX Master 3");
    }

    #[test]
    fn merge_dedups_and_prefers_vendor_protocol() {
        let list = vec![
            dev(
                "MX Master 3",
                Kind::Other,
                50,
                Charge::Unknown,
                Source::Bluetooth,
            ),
            dev(
                "MX Master 3",
                Kind::Mouse,
                55,
                Charge::Discharging,
                Source::Logitech,
            ),
            dev(
                "Xbox Wireless Controller",
                Kind::Controller,
                70,
                Charge::Unknown,
                Source::Bluetooth,
            ),
            dev(
                "Mando Xbox 1",
                Kind::Controller,
                60,
                Charge::Unknown,
                Source::XInput,
            ),
            dev(
                "Mando Xbox 2",
                Kind::Controller,
                30,
                Charge::Unknown,
                Source::XInput,
            ),
            dev(
                "WH-1000XM4",
                Kind::Headset,
                80,
                Charge::Unknown,
                Source::Bluetooth,
            ),
        ];
        let out = merge(list);
        let names: Vec<_> = out.iter().map(|d| d.name.as_str()).collect();
        assert_eq!(
            names,
            [
                "WH-1000XM4",
                "MX Master 3",
                "Mando Xbox 2",
                "Xbox Wireless Controller"
            ]
        );
        assert_eq!(out[1].level, 55);
        assert_eq!(out[1].source, Source::Logitech);
    }

    #[test]
    fn urgent_skips_plugged() {
        let list = vec![
            dev("A", Kind::Mouse, 10, Charge::Charging, Source::Logitech),
            dev(
                "B",
                Kind::Headset,
                40,
                Charge::Discharging,
                Source::Bluetooth,
            ),
        ];
        assert_eq!(most_urgent(&list).unwrap().name, "B");
        assert_eq!(most_urgent(&list[..1]).unwrap().name, "A");
        assert!(most_urgent(&[]).is_none());
    }

    #[test]
    fn tooltip_fits() {
        let list: Vec<_> = (0..10)
            .map(|i| {
                dev(
                    &format!("Dispositivo largo número {i}"),
                    Kind::Headset,
                    50,
                    Charge::Unknown,
                    Source::Bluetooth,
                )
            })
            .collect();
        let t = tooltip(&list, 127);
        assert!(t.encode_utf16().count() <= 127, "{t}");
        assert!(t.contains("más)"));
        let t = tooltip(&list[..1], 127);
        assert!(t.contains("50 %"));
    }

    #[test]
    fn level_text() {
        let mut d = dev("x", Kind::Mouse, 42, Charge::Charging, Source::Logitech);
        assert_eq!(d.level_text(), "42 % ⚡");
        d.approximate = true;
        d.charge = Charge::Discharging;
        assert_eq!(d.level_text(), "≈42 %");
    }
}
