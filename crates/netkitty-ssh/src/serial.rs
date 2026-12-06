//! Serial ports as terminal sessions.
//!
//! The line settings and their checks are always here. Listing and opening ports needs the
//! `serial` feature, which brings in the `serialport` crate (IOKit on macOS, termios and
//! sysfs on Linux).

use netkitty_model::{FlowControl, Parity, Serial};

use crate::{Result, SshError};

/// The rates offered in a picker. Any other positive rate can still be typed in.
pub const COMMON_BAUD_RATES: &[u32] = &[
    300, 1200, 2400, 4800, 9600, 19200, 38400, 57600, 115_200, 230_400, 460_800, 921_600,
];

/// How to open a serial port.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SerialConfig {
    pub path: String,
    pub baud_rate: u32,
    /// 5 to 8.
    pub data_bits: u8,
    pub parity: Parity,
    /// 1 or 2.
    pub stop_bits: u8,
    pub flow_control: FlowControl,
    /// Shows typed bytes, for devices that do not echo.
    pub local_echo: bool,
}

impl SerialConfig {
    /// 9600 8N1 with no flow control.
    pub fn new(path: impl Into<String>) -> Self {
        Self {
            path: path.into(),
            baud_rate: 9600,
            data_bits: 8,
            parity: Parity::None,
            stop_bits: 1,
            flow_control: FlowControl::None,
            local_echo: false,
        }
    }

    /// The settings of a saved serial connection. A parity or flow control this build does
    /// not know fails, rather than opening the port another way than the user set.
    pub fn from_saved(saved: &Serial) -> Result<Self> {
        let newer = |what: &str, value: &str| {
            SshError::Serial(format!(
                "the {what} {value:?} needs a newer version of the app"
            ))
        };
        let config = Self {
            path: saved.path.clone(),
            baud_rate: saved.baud_rate,
            data_bits: saved.data_bits,
            parity: saved
                .parity_kind()
                .ok_or_else(|| newer("parity", &saved.parity))?,
            stop_bits: saved.stop_bits,
            flow_control: saved
                .flow_control_kind()
                .ok_or_else(|| newer("flow control", &saved.flow_control))?,
            local_echo: saved.local_echo,
        };
        config.validate()?;
        Ok(config)
    }

    /// Checks what a port could never take.
    pub fn validate(&self) -> Result<()> {
        let invalid = |reason: String| Err(SshError::Serial(reason));
        if self.path.trim().is_empty() {
            return invalid("no device path".to_owned());
        }
        if self.baud_rate == 0 {
            return invalid("the baud rate must be above 0".to_owned());
        }
        if !(5..=8).contains(&self.data_bits) {
            return invalid(format!(
                "{} data bits: a serial line has 5 to 8",
                self.data_bits
            ));
        }
        if !matches!(self.stop_bits, 1 | 2) {
            return invalid(format!(
                "{} stop bits: a serial line has 1 or 2",
                self.stop_bits
            ));
        }
        Ok(())
    }

    /// The usual short form, such as `8N1` or `7E2`.
    pub fn framing(&self) -> String {
        let parity = match self.parity {
            Parity::None => 'N',
            Parity::Odd => 'O',
            Parity::Even => 'E',
        };
        format!("{}{parity}{}", self.data_bits, self.stop_bits)
    }

    /// Sets data bits, parity and stop bits from a short form such as `8N1` or `7e1`.
    pub fn set_framing(&mut self, framing: &str) -> Result<()> {
        let invalid = || SshError::Serial(format!("{framing:?} is not a framing like 8N1"));
        let bytes = framing.trim().as_bytes();
        let [data, parity, stop] = bytes else {
            return Err(invalid());
        };
        let parity = match parity.to_ascii_uppercase() {
            b'N' => Parity::None,
            b'O' => Parity::Odd,
            b'E' => Parity::Even,
            _ => return Err(invalid()),
        };
        let digit = |byte: u8| {
            byte.is_ascii_digit()
                .then(|| byte - b'0')
                .ok_or_else(invalid)
        };
        let mut next = self.clone();
        next.data_bits = digit(*data)?;
        next.parity = parity;
        next.stop_bits = digit(*stop)?;
        next.validate()?;
        *self = next;
        Ok(())
    }
}

/// What kind of device a port is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SerialPortKind {
    Usb,
    Pci,
    Bluetooth,
    Unknown,
}

/// A port found on this machine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SerialPortInfo {
    pub path: String,
    pub kind: SerialPortKind,
    pub vendor_id: Option<u16>,
    pub product_id: Option<u16>,
    pub serial_number: Option<String>,
    pub manufacturer: Option<String>,
    pub product: Option<String>,
}

/// On macOS every device appears twice: `/dev/tty.*` waits for carrier detect when opened,
/// and `/dev/cu.*` does not, which is the one to dial out on. This keeps the `cu` one of
/// each pair, and sorts by path.
pub fn prefer_callout_devices(mut ports: Vec<SerialPortInfo>) -> Vec<SerialPortInfo> {
    let callouts: Vec<String> = ports
        .iter()
        .filter_map(|port| port.path.strip_prefix("/dev/cu.").map(str::to_owned))
        .collect();
    ports.retain(|port| {
        port.path
            .strip_prefix("/dev/tty.")
            .is_none_or(|name| !callouts.iter().any(|callout| callout == name))
    });
    ports.sort_by(|a, b| a.path.cmp(&b.path));
    ports
}

#[cfg(feature = "serial")]
pub use device::{SerialHandle, SerialSession, list_serial_ports, open_serial};

#[cfg(feature = "serial")]
mod device {
    use core::fmt;
    use std::io::{ErrorKind, Read, Write};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    use async_trait::async_trait;
    use netkitty_model::{FlowControl, Parity};
    use serialport::SerialPort;
    use tokio::sync::mpsc;

    use super::{SerialConfig, SerialPortInfo, SerialPortKind, prefer_callout_devices};
    use crate::terminal::{TerminalInput, local_echo};
    use crate::{Result, ShellEvent, SshError};

    const OUTPUT_QUEUE: usize = 256;
    /// How often the reader wakes to see whether the session was closed.
    const READ_TICK: Duration = Duration::from_millis(100);
    /// How long a write may wait, such as for a device holding off with flow control.
    const WRITE_TIMEOUT: Duration = Duration::from_secs(5);

    fn failed(error: serialport::Error) -> SshError {
        SshError::Serial(error.to_string())
    }

    /// The ports on this machine. See [`prefer_callout_devices`].
    pub fn list_serial_ports() -> Result<Vec<SerialPortInfo>> {
        let ports = serialport::available_ports().map_err(failed)?;
        let ports = ports
            .into_iter()
            .map(|port| {
                let mut info = SerialPortInfo {
                    path: port.port_name,
                    kind: SerialPortKind::Unknown,
                    vendor_id: None,
                    product_id: None,
                    serial_number: None,
                    manufacturer: None,
                    product: None,
                };
                match port.port_type {
                    serialport::SerialPortType::UsbPort(usb) => {
                        info.kind = SerialPortKind::Usb;
                        info.vendor_id = Some(usb.vid);
                        info.product_id = Some(usb.pid);
                        info.serial_number = usb.serial_number;
                        info.manufacturer = usb.manufacturer;
                        info.product = usb.product;
                    }
                    serialport::SerialPortType::PciPort => info.kind = SerialPortKind::Pci,
                    serialport::SerialPortType::BluetoothPort => {
                        info.kind = SerialPortKind::Bluetooth;
                    }
                    serialport::SerialPortType::Unknown => {}
                }
                info
            })
            .collect();
        Ok(prefer_callout_devices(ports))
    }

    /// An open port as byte streams, like [`crate::ShellSession`].
    #[derive(Debug)]
    pub struct SerialSession {
        handle: SerialHandle,
        events: mpsc::Receiver<ShellEvent>,
    }

    /// The input side of a serial session. Clones share one port.
    #[derive(Clone)]
    pub struct SerialHandle {
        writer: Arc<Mutex<Box<dyn SerialPort>>>,
        stop: Arc<AtomicBool>,
        local_echo: bool,
        events: mpsc::Sender<ShellEvent>,
    }

    impl fmt::Debug for SerialHandle {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.debug_struct("SerialHandle").finish_non_exhaustive()
        }
    }

    fn open_port(config: &SerialConfig) -> Result<Box<dyn SerialPort>> {
        let builder = serialport::new(config.path.as_str(), config.baud_rate)
            .data_bits(match config.data_bits {
                5 => serialport::DataBits::Five,
                6 => serialport::DataBits::Six,
                7 => serialport::DataBits::Seven,
                _ => serialport::DataBits::Eight,
            })
            .parity(match config.parity {
                Parity::None => serialport::Parity::None,
                Parity::Odd => serialport::Parity::Odd,
                Parity::Even => serialport::Parity::Even,
            })
            .stop_bits(match config.stop_bits {
                2 => serialport::StopBits::Two,
                _ => serialport::StopBits::One,
            })
            .flow_control(match config.flow_control {
                FlowControl::None => serialport::FlowControl::None,
                FlowControl::Software => serialport::FlowControl::Software,
                FlowControl::Hardware => serialport::FlowControl::Hardware,
            })
            .timeout(READ_TICK);
        builder
            .open()
            .map_err(|error| SshError::Serial(format!("could not open {}: {error}", config.path)))
    }

    /// Opens the port, exclusively so that no other program writes to it at the same
    /// time, and starts reading.
    pub async fn open_serial(config: SerialConfig) -> Result<SerialSession> {
        config.validate()?;
        let local_echo = config.local_echo;
        let port = tokio::task::spawn_blocking(move || open_port(&config))
            .await
            .map_err(|_| SshError::Serial("opening the port stopped".to_owned()))??;
        SerialSession::over_port(port, local_echo)
    }

    impl SerialSession {
        /// Runs a session on a port that is already open and set up, such as one end of
        /// a pseudo-terminal pair.
        pub fn over_port(port: Box<dyn SerialPort>, local_echo: bool) -> Result<Self> {
            let mut writer = port.try_clone().map_err(failed)?;
            writer.set_timeout(WRITE_TIMEOUT).map_err(failed)?;
            let mut reader = port;
            reader.set_timeout(READ_TICK).map_err(failed)?;
            let (events_tx, events) = mpsc::channel(OUTPUT_QUEUE);
            let stop = Arc::new(AtomicBool::new(false));
            let reading = (events_tx.clone(), stop.clone());
            std::thread::Builder::new()
                .name("netkitty-serial".to_owned())
                .spawn(move || read_loop(reader, reading.0, &reading.1))
                .map_err(SshError::Io)?;
            Ok(Self {
                handle: SerialHandle {
                    writer: Arc::new(Mutex::new(writer)),
                    stop,
                    local_echo,
                    events: events_tx,
                },
                events,
            })
        }
    }

    fn read_loop(
        mut port: Box<dyn SerialPort>,
        events: mpsc::Sender<ShellEvent>,
        stop: &AtomicBool,
    ) {
        let mut buffer = vec![0u8; 4096];
        while !stop.load(Ordering::SeqCst) {
            match port.read(&mut buffer) {
                Ok(0) => {}
                Ok(count) => {
                    let output = ShellEvent::Output(buffer[..count].to_vec());
                    if events.blocking_send(output).is_err() {
                        return;
                    }
                }
                Err(error)
                    if matches!(error.kind(), ErrorKind::TimedOut | ErrorKind::Interrupted) => {}
                // The device went away, such as an adapter pulled out.
                Err(_) => break,
            }
        }
        stop.store(true, Ordering::SeqCst);
        let _ = events.blocking_send(ShellEvent::Closed { exit_status: None });
    }

    impl SerialSession {
        /// The next output, or `None` after [`ShellEvent::Closed`] has been delivered.
        pub async fn next_event(&mut self) -> Option<ShellEvent> {
            self.events.recv().await
        }

        pub fn handle(&self) -> SerialHandle {
            self.handle.clone()
        }

        /// Splits off the event stream, for forwarding to a delegate.
        pub fn into_parts(self) -> (SerialHandle, mpsc::Receiver<ShellEvent>) {
            (self.handle, self.events)
        }
    }

    impl SerialHandle {
        pub async fn write(&self, bytes: &[u8]) -> Result<()> {
            if self.stop.load(Ordering::SeqCst) {
                return Err(SshError::SessionClosed);
            }
            let writer = self.writer.clone();
            let data = bytes.to_vec();
            tokio::task::spawn_blocking(move || {
                let mut port = writer
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                // No flush: on a tty that is tcdrain, which waits for the line to empty.
                port.write_all(&data)
            })
            .await
            .map_err(|_| SshError::SessionClosed)??;
            if self.local_echo {
                let _ = self
                    .events
                    .send(ShellEvent::Output(local_echo(bytes)))
                    .await;
            }
            Ok(())
        }

        /// Stops reading; the event stream ends within a fraction of a second, and the
        /// port closes once every handle is dropped.
        pub fn close(&self) {
            self.stop.store(true, Ordering::SeqCst);
        }
    }

    #[async_trait]
    impl TerminalInput for SerialHandle {
        async fn write(&self, bytes: &[u8]) -> Result<()> {
            SerialHandle::write(self, bytes).await
        }

        async fn resize(&self, _cols: u32, _rows: u32) -> Result<()> {
            Ok(())
        }

        async fn close(&self) -> Result<()> {
            SerialHandle::close(self);
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checks_what_no_port_takes() {
        let good = SerialConfig::new("/dev/ttyUSB0");
        assert!(good.validate().is_ok());
        for broken in [
            SerialConfig {
                path: " ".to_owned(),
                ..good.clone()
            },
            SerialConfig {
                baud_rate: 0,
                ..good.clone()
            },
            SerialConfig {
                data_bits: 9,
                ..good.clone()
            },
            SerialConfig {
                data_bits: 4,
                ..good.clone()
            },
            SerialConfig {
                stop_bits: 3,
                ..good.clone()
            },
        ] {
            assert!(
                matches!(broken.validate(), Err(SshError::Serial(_))),
                "{broken:?}"
            );
        }
    }

    #[test]
    fn framing_reads_and_writes_the_short_form() {
        let mut config = SerialConfig::new("/dev/x");
        assert_eq!(config.framing(), "8N1");
        config.set_framing("7e2").unwrap();
        assert_eq!(
            (config.data_bits, config.parity, config.stop_bits),
            (7, Parity::Even, 2)
        );
        assert_eq!(config.framing(), "7E2");
        config.set_framing("5O1").unwrap();
        assert_eq!(config.framing(), "5O1");
        for bad in ["", "8N", "8X1", "9N1", "8N3", "8N1x", "ÿN1"] {
            assert!(config.set_framing(bad).is_err(), "{bad}");
        }
        assert_eq!(config.framing(), "5O1", "a bad framing changes nothing");
    }

    #[test]
    fn saved_settings_map_and_unknown_ones_refuse() {
        let mut saved = Serial::new("lab", "/dev/cu.usbserial");
        saved.baud_rate = 115_200;
        saved.parity = "odd".to_owned();
        saved.flow_control = "hardware".to_owned();
        saved.local_echo = true;
        let config = SerialConfig::from_saved(&saved).unwrap();
        assert_eq!(config.baud_rate, 115_200);
        assert_eq!(config.parity, Parity::Odd);
        assert_eq!(config.flow_control, FlowControl::Hardware);
        assert!(config.local_echo);
        saved.parity = "mark".to_owned();
        let error = SerialConfig::from_saved(&saved).unwrap_err().to_string();
        assert!(error.contains("newer version"), "{error}");
        saved.parity = "none".to_owned();
        saved.data_bits = 9;
        assert!(SerialConfig::from_saved(&saved).is_err());
    }

    #[test]
    fn macos_pairs_keep_the_callout_device() {
        let port = |path: &str| SerialPortInfo {
            path: path.to_owned(),
            kind: SerialPortKind::Usb,
            vendor_id: None,
            product_id: None,
            serial_number: None,
            manufacturer: None,
            product: None,
        };
        let listed = prefer_callout_devices(vec![
            port("/dev/tty.usbserial-1"),
            port("/dev/cu.usbserial-1"),
            port("/dev/tty.lonely"),
            port("/dev/ttyUSB0"),
        ]);
        let paths: Vec<&str> = listed.iter().map(|port| port.path.as_str()).collect();
        assert_eq!(
            paths,
            ["/dev/cu.usbserial-1", "/dev/tty.lonely", "/dev/ttyUSB0"]
        );
    }
}
