# bateria-tray

Un icono en la bandeja del sistema de Windows que muestra **la batería de tus
cascos, ratones, teclados y mandos** para que no te quedes sin batería justo
cuando los necesitas.

![Iconos a 16, 24 y 32 px](docs/iconos.png)

- El icono muestra el **% del periférico con menos batería** (verde > 50 %,
  ámbar ≤ 50 %, rojo ≤ 20 %, azul si está cargando, gris si no hay ninguno).
- Al pasar el ratón por encima: la lista de dispositivos. Con un clic aparece
  el menú con todos, "Actualizar ahora", "Iniciar con Windows" y "Salir".
- **Aviso** de Windows cuando un dispositivo baja del 20 %, 10 % y 5 % (una
  sola vez por umbral; se rearma al cargarlo).

## Qué dispositivos detecta

| Fuente | Dispositivos | Cómo |
|---|---|---|
| Bluetooth | Cascos y auriculares BT, ratones/teclados/mandos BLE | La misma batería que enseña Configuración → Bluetooth (propiedad `DEVPKEY_Bluetooth_Battery`) |
| Logitech HID++ 2.0 | Ratones y teclados Logitech (receptor Unifying, Bolt, Lightspeed, cable o BT) y cascos Logitech G inalámbricos (G533, G733, G935, Pro X…) | Protocolo HID++ (features 0x1004, 0x1000, 0x1001 y 0x1F20) |
| XInput | Mandos de Xbox y cascos conectados al mando | `XInputGetBatteryInformation` (solo da 4 niveles: el % sale con `≈`) |
| PlayStation | DualSense, DualSense Edge y DualShock 4 (USB y BT) | Byte de estado del informe HID de entrada |

Si un mismo aparato aparece por dos vías (p. ej. un ratón Logitech por
Bluetooth), se muestra una sola vez, con la lectura más completa.

**No soportados todavía:** cascos con dongle de protocolo propio de otras
marcas (SteelSeries, HyperX, Corsair, Razer…). Para añadir uno se escribe un
módulo como `src/sony.rs` (parseo puro + pruebas) y se llama desde
`src/win/hid.rs`.

## Consumo

Pensado para gastar lo mínimo:

- Win32 puro (`windows-sys`), sin frameworks de GUI ni runtime: ~440 KB de
  ejecutable y unos pocos MB de RAM.
- Duerme casi todo el tiempo: lee las baterías **cada 2 minutos** y cuando
  conectas o desconectas algo (o el PC vuelve de suspensión).
- Las lecturas van en un hilo aparte, así el menú nunca se congela.
- Solo abre dispositivos HID de Logitech y Sony; el resto ni se tocan.

## Instalar

1. Descarga `bateria-tray.exe` del artefacto de la última ejecución de la
   GitHub Action *bateria-tray* (pestaña **Actions** del repositorio), o
   compílalo tú (abajo).
2. Ponlo donde quieras (p. ej. `%LOCALAPPDATA%\bateria-tray\`) y ábrelo.
3. En el menú del icono, marca **Iniciar con Windows**.

Si el icono queda escondido en la flecha `^`, arrástralo a la barra de tareas.

## Compilar

Requiere [Rust](https://rustup.rs) en Windows:

```bash
cd bateria-tray
cargo build --release
```

El ejecutable queda en `target\release\bateria-tray.exe`.

Para ver lo que detecta sin icono (útil para depurar):

```bash
target\release\bateria-tray.exe --list
```

Desde Linux se pueden pasar las pruebas (`cargo test`) y comprobar que
compila para Windows (`cargo check --target x86_64-pc-windows-msvc`).

## Estructura

```
src/
  main.rs       arranque
  device.rs     modelo común, deduplicado, tooltip
  alerts.rs     avisos de batería baja
  icon.rs       dibujo del icono (píxeles, sin fuentes ni recursos)
  hidpp.rs      protocolo Logitech HID++ 2.0
  sony.rs       informes de DualShock 4 / DualSense
  win/
    tray.rs       icono, menú, temporizadores, hilo lector
    bluetooth.rs  batería Bluetooth vía SetupAPI
    xinput.rs     mandos Xbox
    hid.rs        acceso HID (hidapi) para Logitech y Sony
    autostart.rs  "Iniciar con Windows" (HKCU\…\Run)
```

## Limitaciones conocidas

- Bluetooth: Windows solo publica la batería si el dispositivo la envía
  (perfil manos libres o servicio de batería BLE). Si Configuración no la
  muestra, esta app tampoco podrá.
- En dispositivos BLE no se comprueba si están conectados ahora mismo: se
  muestra el último valor que publicó Windows.
- Si G HUB, Logitech Options+ o DS4Windows tienen el dispositivo en modo
  exclusivo, puede que no se pueda leer.
