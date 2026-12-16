//! Batería de dispositivos Bluetooth tal como la publica Windows (la misma que
//! se ve en Configuración → Bluetooth): propiedad PnP `DEVPKEY_Bluetooth_Battery`.
//! Cubre cascos con perfil manos libres (HFP) y dispositivos BLE con el
//! servicio de batería estándar (ratones, teclados, mandos…).

use std::collections::{HashMap, HashSet};
use std::ptr::null;

use windows_sys::Win32::Devices::Bluetooth::*;
use windows_sys::Win32::Devices::DeviceAndDriverInstallation::*;
use windows_sys::Win32::Devices::Properties::*;
use windows_sys::Win32::Foundation::{DEVPROPKEY, INVALID_HANDLE_VALUE};
use windows_sys::core::GUID;

use super::from_wide;
use crate::device::{
    Charge, Device, Kind, Source, clean_bt_name, kind_from_class_of_device, kind_from_name,
};

const DEVPKEY_BLUETOOTH_BATTERY: DEVPROPKEY = DEVPROPKEY {
    fmtid: GUID::from_u128(0x104ea319_6ee2_4701_bd47_8ddbf425bbe5),
    pid: 2,
};

#[derive(Default)]
struct Node {
    instance: String,
    container: Option<u128>,
    class: Option<String>,
    friendly: Option<String>,
    battery: Option<u8>,
}

impl Node {
    fn is_bt(&self) -> bool {
        self.instance.starts_with("BTH")
    }
    /// Nodo raíz del dispositivo remoto (su nombre es el que puso el usuario).
    fn is_root(&self) -> bool {
        self.instance.starts_with("BTHENUM\\DEV_") || self.instance.starts_with("BTHLE\\DEV_")
    }
    /// Dirección MAC si el id es del tipo BTHENUM\DEV_001122334455\...
    fn address(&self) -> Option<u64> {
        let rest = self.instance.split_once("\\DEV_")?.1;
        u64::from_str_radix(rest.get(..12)?, 16).ok()
    }
}

/// Info de Bluetooth clásico (no cubre BLE): dirección → (conectado, clase).
fn classic_devices() -> HashMap<u64, (bool, u32)> {
    let mut map = HashMap::new();
    let params = BLUETOOTH_DEVICE_SEARCH_PARAMS {
        dwSize: size_of::<BLUETOOTH_DEVICE_SEARCH_PARAMS>() as u32,
        fReturnAuthenticated: 1,
        fReturnRemembered: 1,
        fReturnUnknown: 0,
        fReturnConnected: 1,
        fIssueInquiry: 0,
        cTimeoutMultiplier: 0,
        hRadio: std::ptr::null_mut(),
    };
    let mut info = BLUETOOTH_DEVICE_INFO {
        dwSize: size_of::<BLUETOOTH_DEVICE_INFO>() as u32,
        ..Default::default()
    };
    unsafe {
        let find = BluetoothFindFirstDevice(&params, &mut info);
        if find.is_null() {
            return map;
        }
        loop {
            map.insert(
                info.Address.Anonymous.ullLong,
                (info.fConnected != 0, info.ulClassofDevice),
            );
            if BluetoothFindNextDevice(find, &mut info) == 0 {
                break;
            }
        }
        BluetoothFindDeviceClose(find);
    }
    map
}

fn prop(set: HDEVINFO, data: &SP_DEVINFO_DATA, key: &DEVPROPKEY) -> Option<(DEVPROPTYPE, Vec<u8>)> {
    let mut ty: DEVPROPTYPE = 0;
    let mut buf = vec![0u8; 256];
    let mut need = 0u32;
    unsafe {
        if SetupDiGetDevicePropertyW(
            set,
            data,
            key,
            &mut ty,
            buf.as_mut_ptr(),
            buf.len() as u32,
            &mut need,
            0,
        ) == 0
        {
            if need as usize <= buf.len() {
                return None;
            }
            buf.resize(need as usize, 0);
            if SetupDiGetDevicePropertyW(
                set,
                data,
                key,
                &mut ty,
                buf.as_mut_ptr(),
                need,
                &mut need,
                0,
            ) == 0
            {
                return None;
            }
        }
    }
    buf.truncate(need as usize);
    Some((ty, buf))
}

fn prop_string(set: HDEVINFO, data: &SP_DEVINFO_DATA, key: &DEVPROPKEY) -> Option<String> {
    let (ty, b) = prop(set, data, key)?;
    if ty != DEVPROP_TYPE_STRING {
        return None;
    }
    let wide: Vec<u16> = b
        .as_chunks::<2>()
        .0
        .iter()
        .map(|c| u16::from_le_bytes(*c))
        .collect();
    let s = from_wide(&wide);
    (!s.is_empty()).then_some(s)
}

fn prop_guid(set: HDEVINFO, data: &SP_DEVINFO_DATA, key: &DEVPROPKEY) -> Option<u128> {
    let (ty, b) = prop(set, data, key)?;
    if ty != DEVPROP_TYPE_GUID || b.len() != 16 {
        return None;
    }
    let d1 = u32::from_le_bytes(b[0..4].try_into().ok()?) as u128;
    let d2 = u16::from_le_bytes(b[4..6].try_into().ok()?) as u128;
    let d3 = u16::from_le_bytes(b[6..8].try_into().ok()?) as u128;
    let d4 = u64::from_be_bytes(b[8..16].try_into().ok()?) as u128;
    Some((d1 << 96) | (d2 << 80) | (d3 << 64) | d4)
}

fn instance_id(set: HDEVINFO, data: &SP_DEVINFO_DATA) -> Option<String> {
    let mut buf = [0u16; 512];
    let mut need = 0u32;
    let ok = unsafe {
        SetupDiGetDeviceInstanceIdW(set, data, buf.as_mut_ptr(), buf.len() as u32, &mut need)
    };
    (ok != 0).then(|| from_wide(&buf).to_uppercase())
}

fn enumerate_nodes() -> Vec<Node> {
    let mut nodes = Vec::new();
    unsafe {
        let set = SetupDiGetClassDevsW(
            null(),
            null(),
            std::ptr::null_mut(),
            DIGCF_ALLCLASSES | DIGCF_PRESENT,
        );
        if set == INVALID_HANDLE_VALUE as HDEVINFO || set == 0 {
            return nodes;
        }
        let mut data = SP_DEVINFO_DATA {
            cbSize: size_of::<SP_DEVINFO_DATA>() as u32,
            ..Default::default()
        };
        let mut i = 0;
        while SetupDiEnumDeviceInfo(set, i, &mut data) != 0 {
            i += 1;
            let Some(instance) = instance_id(set, &data) else {
                continue;
            };
            let mut node = Node {
                instance,
                ..Default::default()
            };
            node.container = prop_guid(set, &data, &DEVPKEY_Device_ContainerId);
            node.class = prop_string(set, &data, &DEVPKEY_Device_Class);
            // Las propiedades caras solo para nodos Bluetooth.
            if node.is_bt() {
                node.friendly = prop_string(set, &data, &DEVPKEY_Device_FriendlyName)
                    .or_else(|| prop_string(set, &data, &DEVPKEY_Device_DeviceDesc));
                node.battery = prop(set, &data, &DEVPKEY_BLUETOOTH_BATTERY)
                    .filter(|(ty, b)| *ty == DEVPROP_TYPE_BYTE && b.len() == 1)
                    .map(|(_, b)| b[0].min(100));
            }
            nodes.push(node);
        }
        SetupDiDestroyDeviceInfoList(set);
    }
    nodes
}

fn kind_from_classes<'a>(classes: impl Iterator<Item = &'a str>) -> Option<Kind> {
    let set: HashSet<String> = classes.map(|c| c.to_ascii_lowercase()).collect();
    if set.contains("mouse") {
        Some(Kind::Mouse)
    } else if set.contains("xnacomposite") || set.contains("xboxcomposite") {
        Some(Kind::Controller)
    } else if set.contains("audioendpoint") || set.contains("media") {
        Some(Kind::Headset)
    } else if set.contains("keyboard") {
        Some(Kind::Keyboard)
    } else {
        None
    }
}

pub fn scan() -> Vec<Device> {
    let nodes = enumerate_nodes();
    if !nodes.iter().any(|n| n.battery.is_some()) {
        return Vec::new();
    }
    let classic = classic_devices();

    // Agrupar por "contenedor": todos los nodos de un mismo aparato físico.
    let mut groups: HashMap<u128, Vec<&Node>> = HashMap::new();
    for (i, n) in nodes.iter().enumerate() {
        let key = n.container.unwrap_or(i as u128);
        groups.entry(key).or_default().push(n);
    }

    let mut out = Vec::new();
    for (container, group) in groups {
        let Some(battery_node) = group.iter().find(|n| n.battery.is_some()) else {
            continue;
        };
        let level = battery_node.battery.unwrap_or(0);

        // Bluetooth clásico: Windows deja el último nivel aunque esté apagado.
        let addr = group.iter().filter(|n| n.is_bt()).find_map(|n| n.address());
        let bt_info = addr.and_then(|a| classic.get(&a));
        if let Some((connected, _)) = bt_info
            && !connected
        {
            continue;
        }

        let name = group
            .iter()
            .find(|n| n.is_root())
            .and_then(|n| n.friendly.clone())
            .or_else(|| battery_node.friendly.as_deref().map(clean_bt_name))
            .unwrap_or_else(|| "Dispositivo Bluetooth".to_string());

        let kind = bt_info
            .and_then(|(_, cod)| kind_from_class_of_device(*cod))
            .or_else(|| kind_from_classes(group.iter().filter_map(|n| n.class.as_deref())))
            .or_else(|| kind_from_name(&name))
            .unwrap_or(Kind::Other);

        out.push(Device {
            id: format!("bt:{container:032x}"),
            name,
            kind,
            level,
            approximate: false,
            charge: Charge::Unknown,
            source: Source::Bluetooth,
        });
    }
    out
}
