//! Mandos de Sony (DualShock 4 y DualSense): la batería viene en el informe
//! de entrada normal, así que basta con leer uno.
//! Offsets tomados del driver `hid-playstation` de Linux.

use crate::device::Charge;

pub const SONY_VID: u16 = 0x054C;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Model {
    DualShock4,
    DualSense,
}

impl Model {
    pub fn from_pid(pid: u16) -> Option<Model> {
        match pid {
            0x05C4 | 0x09CC | 0x0BA0 => Some(Model::DualShock4),
            0x0CE6 | 0x0DF2 => Some(Model::DualSense),
            _ => None,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Model::DualShock4 => "DualShock 4",
            Model::DualSense => "DualSense",
        }
    }

    /// Informe de característica que, al leerse, hace que el mando pase de los
    /// informes "simples" a los completos por Bluetooth. Devuelve (id, longitud).
    pub fn full_mode_feature(self) -> (u8, usize) {
        match self {
            Model::DualShock4 => (0x02, 37),
            Model::DualSense => (0x05, 41),
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum Parsed {
    Battery {
        level: u8,
        charge: Charge,
    },
    /// Por Bluetooth el mando manda informes reducidos sin batería.
    NeedFullReports,
    Unknown,
}

pub fn parse(model: Model, r: &[u8]) -> Parsed {
    match (model, r.first()) {
        (Model::DualSense, Some(0x01)) if r.len() >= 64 => dualsense(r[53]),
        (Model::DualSense, Some(0x31)) if r.len() >= 78 => dualsense(r[54]),
        (Model::DualShock4, Some(0x01)) if r.len() >= 64 => dualshock4(r[30]),
        (Model::DualShock4, Some(0x11)) if r.len() >= 78 => dualshock4(r[32]),
        (_, Some(0x01)) => Parsed::NeedFullReports,
        _ => Parsed::Unknown,
    }
}

fn dualsense(status: u8) -> Parsed {
    let data = status & 0x0F;
    let level = (data * 10 + 5).min(100);
    match status >> 4 {
        0 => Parsed::Battery {
            level,
            charge: Charge::Discharging,
        },
        1 => Parsed::Battery {
            level,
            charge: Charge::Charging,
        },
        2 => Parsed::Battery {
            level: 100,
            charge: Charge::Full,
        },
        _ => Parsed::Unknown,
    }
}

fn dualshock4(status: u8) -> Parsed {
    let data = status & 0x0F;
    let cable = status & 0x10 != 0;
    if cable {
        match data {
            0..=9 => Parsed::Battery {
                level: data * 10 + 5,
                charge: Charge::Charging,
            },
            10 => Parsed::Battery {
                level: 100,
                charge: Charge::Charging,
            },
            11 => Parsed::Battery {
                level: 100,
                charge: Charge::Full,
            },
            _ => Parsed::Unknown,
        }
    } else {
        let level = if data < 10 { data * 10 + 5 } else { 100 };
        Parsed::Battery {
            level,
            charge: Charge::Discharging,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dualsense_usb_and_bt() {
        let mut usb = [0u8; 64];
        usb[0] = 0x01;
        usb[53] = 0x07; // descargando, 75 %
        assert_eq!(
            parse(Model::DualSense, &usb),
            Parsed::Battery {
                level: 75,
                charge: Charge::Discharging
            }
        );
        usb[53] = 0x14;
        assert_eq!(
            parse(Model::DualSense, &usb),
            Parsed::Battery {
                level: 45,
                charge: Charge::Charging
            }
        );
        usb[53] = 0x2A;
        assert_eq!(
            parse(Model::DualSense, &usb),
            Parsed::Battery {
                level: 100,
                charge: Charge::Full
            }
        );

        let mut bt = [0u8; 78];
        bt[0] = 0x31;
        bt[54] = 0x0A;
        assert_eq!(
            parse(Model::DualSense, &bt),
            Parsed::Battery {
                level: 100,
                charge: Charge::Discharging
            }
        );
        assert_eq!(
            parse(Model::DualSense, &[0x01; 10]),
            Parsed::NeedFullReports
        );
    }

    #[test]
    fn dualshock4() {
        let mut usb = [0u8; 64];
        usb[0] = 0x01;
        usb[30] = 0x1B; // cable + 11 = lleno
        assert_eq!(
            parse(Model::DualShock4, &usb),
            Parsed::Battery {
                level: 100,
                charge: Charge::Full
            }
        );
        let mut bt = [0u8; 78];
        bt[0] = 0x11;
        bt[32] = 0x03;
        assert_eq!(
            parse(Model::DualShock4, &bt),
            Parsed::Battery {
                level: 35,
                charge: Charge::Discharging
            }
        );
        assert_eq!(parse(Model::DualShock4, &[0x05; 10]), Parsed::Unknown);
    }

    #[test]
    fn pids() {
        assert_eq!(Model::from_pid(0x0CE6), Some(Model::DualSense));
        assert_eq!(Model::from_pid(0x09CC), Some(Model::DualShock4));
        assert_eq!(Model::from_pid(0x1234), None);
    }
}
