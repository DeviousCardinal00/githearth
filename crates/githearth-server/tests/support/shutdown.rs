use std::{
    io,
    process::{Child, Command, ExitStatus, Stdio},
    thread,
    time::{Duration, Instant},
};

/// Sends the server's normal shutdown signal and waits for the child to exit.
/// A stalled shutdown is forcibly reaped so it cannot hold the fixture's
/// database or listening ports open after the test fails.
pub fn terminate(child: &mut Child) -> io::Result<ExitStatus> {
    if let Some(status) = child.try_wait()? {
        return Ok(status);
    }

    let signalled = Command::new("kill")
        .args(["-TERM", &child.id().to_string()])
        .stderr(Stdio::null())
        .status();
    if signalled.is_ok_and(|status| status.success()) {
        let deadline = Instant::now() + Duration::from_secs(10);
        while Instant::now() < deadline {
            if let Some(status) = child.try_wait()? {
                return Ok(status);
            }
            thread::sleep(Duration::from_millis(20));
        }
    } else if let Some(status) = child.try_wait()? {
        return Ok(status);
    }

    let _ = child.kill();
    let status = child.wait()?;
    Err(io::Error::other(format!(
        "server did not shut down gracefully (exit status {status})"
    )))
}
