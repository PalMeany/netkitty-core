//! A serial session against a pseudo-terminal pair, which stands in for a device: the
//! test holds the master side and the session runs on the slave. macOS cannot set a baud
//! rate on a pseudo-terminal, so opening by path is only tried on Linux.
#![cfg(unix)]

mod support;

use std::io::{Read, Write};
use std::time::Duration;

use netkitty_ssh::{SerialConfig, SerialSession, ShellEvent, SshError, TerminalInput, open_serial};
use serialport::{SerialPort, TTYPort};
use support::wait_until;

/// The device side, and a session on the other side.
fn device(local_echo: bool) -> (TTYPort, SerialSession) {
    let (mut master, slave) = TTYPort::pair().expect("a pseudo-terminal pair");
    master.set_timeout(Duration::from_millis(50)).unwrap();
    let session = SerialSession::over_port(Box::new(slave), local_echo).unwrap();
    (master, session)
}

/// Reads from the device side until `wanted` has arrived.
fn device_reads(master: &mut TTYPort, wanted: &[u8]) {
    let mut seen = Vec::new();
    let mut buffer = [0u8; 256];
    for _ in 0..100 {
        if seen.windows(wanted.len()).any(|window| window == wanted) {
            return;
        }
        if let Ok(count) = master.read(&mut buffer) {
            seen.extend_from_slice(&buffer[..count]);
        }
    }
    panic!("the device never got {wanted:?}, only {seen:?}");
}

#[tokio::test]
async fn bytes_go_both_ways_and_close_ends_the_stream() {
    let (mut master, mut session) = device(false);
    let handle = session.handle();

    handle.write(b"AT\r").await.unwrap();
    device_reads(&mut master, b"AT\r");

    master.write_all(b"OK\r\n\xff").unwrap();
    let mut output = Vec::new();
    while !output.ends_with(b"OK\r\n\xff") {
        match tokio::time::timeout(Duration::from_secs(5), session.next_event()).await {
            Ok(Some(ShellEvent::Output(bytes))) => output.extend(bytes),
            other => panic!("unexpected {other:?} after {output:?}"),
        }
    }

    // A serial port has no size, and that is not an error.
    TerminalInput::resize(&handle, 100, 40).await.unwrap();
    TerminalInput::close(&handle).await.unwrap();
    loop {
        match tokio::time::timeout(Duration::from_secs(5), session.next_event()).await {
            Ok(Some(ShellEvent::Closed { exit_status })) => {
                assert_eq!(exit_status, None);
                break;
            }
            Ok(Some(ShellEvent::Output(_))) => {}
            other => panic!("no Closed event: {other:?}"),
        }
    }
    assert!(matches!(
        handle.write(b"late").await,
        Err(SshError::SessionClosed)
    ));
}

#[tokio::test]
async fn local_echo_shows_what_was_typed() {
    let (mut master, mut session) = device(true);
    session.handle().write(b"hi\r").await.unwrap();
    device_reads(&mut master, b"hi\r");
    match session.next_event().await {
        Some(ShellEvent::Output(bytes)) => assert_eq!(bytes, b"hi\r\n"),
        other => panic!("{other:?}"),
    }
}

#[tokio::test]
async fn the_device_going_away_closes_the_session() {
    let (master, mut session) = device(false);
    drop(master);
    let closed = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let seen = closed.clone();
    tokio::spawn(async move {
        while let Some(event) = session.next_event().await {
            if matches!(event, ShellEvent::Closed { .. }) {
                seen.store(true, std::sync::atomic::Ordering::SeqCst);
            }
        }
    });
    wait_until("the session to close", || {
        closed.load(std::sync::atomic::Ordering::SeqCst)
    })
    .await;
}

#[tokio::test]
async fn bad_settings_and_missing_devices_fail_cleanly() {
    let mut config = SerialConfig::new("/dev/netkitty-no-such-device");
    let error = open_serial(config.clone()).await.unwrap_err();
    assert!(matches!(error, SshError::Serial(_)), "{error:?}");
    config.data_bits = 9;
    let error = open_serial(config).await.unwrap_err().to_string();
    assert!(error.contains("data bits"), "{error}");
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn opens_by_path_with_line_settings() {
    let (mut master, slave) = TTYPort::pair().expect("a pseudo-terminal pair");
    master.set_timeout(Duration::from_millis(50)).unwrap();
    let mut config = SerialConfig::new(slave.name().unwrap());
    config.baud_rate = 115_200;
    config.set_framing("7E1").unwrap();
    let session = open_serial(config).await.unwrap();
    session.handle().write(b"ping\r").await.unwrap();
    device_reads(&mut master, b"ping\r");
}
