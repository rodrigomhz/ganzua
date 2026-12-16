//! Avisos de batería baja: uno por cada umbral cruzado, sin repetirse en cada
//! lectura. Se rearman al cargar el dispositivo.

use std::collections::HashMap;

use crate::device::Device;

/// Umbrales de aviso, de mayor a menor.
pub const THRESHOLDS: [u8; 3] = [20, 10, 5];
/// Por encima de esto (sin cargar) se olvida el aviso, para evitar rebotes.
const REARM_ABOVE: u8 = 30;

#[derive(Default)]
pub struct Alerts {
    /// id del dispositivo → umbral más bajo ya avisado.
    notified: HashMap<String, u8>,
}

impl Alerts {
    /// Devuelve los dispositivos que merecen aviso ahora.
    pub fn update<'a>(&mut self, devices: &'a [Device]) -> Vec<&'a Device> {
        let mut out = Vec::new();
        for d in devices {
            if d.charge.is_plugged() || d.level > REARM_ABOVE {
                self.notified.remove(&d.id);
                continue;
            }
            let Some(t) = THRESHOLDS.iter().copied().filter(|t| d.level <= *t).min() else {
                continue;
            };
            let prev = self.notified.get(&d.id).copied().unwrap_or(u8::MAX);
            if t < prev {
                self.notified.insert(d.id.clone(), t);
                out.push(d);
            }
        }
        out
    }
}

/// Texto del globo de aviso.
pub fn message(devices: &[&Device]) -> (String, String) {
    let title = if devices.len() == 1 {
        format!("Batería baja: {}", devices[0].name)
    } else {
        "Batería baja".to_string()
    };
    let body = devices
        .iter()
        .map(|d| {
            format!(
                "{} {} al {}. ¡Cárgalo pronto!",
                d.kind.emoji(),
                d.name,
                d.level_text()
            )
        })
        .collect::<Vec<_>>()
        .join("\n");
    (title, body)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::device::{Charge, Kind, Source, dev};

    fn at(level: u8, charge: Charge) -> Vec<Device> {
        vec![dev(
            "Cascos",
            Kind::Headset,
            level,
            charge,
            Source::Bluetooth,
        )]
    }

    #[test]
    fn notifies_once_per_threshold() {
        let mut a = Alerts::default();
        assert!(a.update(&at(50, Charge::Discharging)).is_empty());
        assert_eq!(a.update(&at(19, Charge::Discharging)).len(), 1);
        assert!(a.update(&at(18, Charge::Discharging)).is_empty());
        assert!(a.update(&at(22, Charge::Discharging)).is_empty()); // rebote, sin aviso
        assert!(a.update(&at(17, Charge::Discharging)).is_empty());
        assert_eq!(a.update(&at(9, Charge::Discharging)).len(), 1);
        assert_eq!(a.update(&at(4, Charge::Discharging)).len(), 1);
        assert!(a.update(&at(3, Charge::Discharging)).is_empty());
    }

    #[test]
    fn rearms_after_charging() {
        let mut a = Alerts::default();
        assert_eq!(a.update(&at(15, Charge::Discharging)).len(), 1);
        assert!(a.update(&at(16, Charge::Charging)).is_empty());
        assert_eq!(a.update(&at(15, Charge::Discharging)).len(), 1);
    }

    #[test]
    fn first_reading_already_low_uses_lowest_threshold() {
        let mut a = Alerts::default();
        assert_eq!(a.update(&at(7, Charge::Discharging)).len(), 1);
        assert!(a.update(&at(6, Charge::Discharging)).is_empty());
    }

    #[test]
    fn message_text() {
        let list = at(12, Charge::Discharging);
        let (t, b) = message(&[&list[0]]);
        assert_eq!(t, "Batería baja: Cascos");
        assert!(b.contains("12 %"));
    }
}
