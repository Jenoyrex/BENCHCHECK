use std::io::{self, Read};
use std::process::{Child, Command, Output, Stdio};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use wait_timeout::ChildExt;

#[derive(Debug)]
pub(crate) enum ProcessError {
    Spawn(io::Error),
    Wait(io::Error),
    Timeout,
    Read(io::Error),
    ReaderPanicked,
}

pub(crate) fn run_with_timeout(
    command: &mut Command,
    timeout: Duration,
) -> Result<Output, ProcessError> {
    let mut child = command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(ProcessError::Spawn)?;

    let stdout = child.stdout.take().expect("stdout was configured as piped");
    let stderr = child.stderr.take().expect("stderr was configured as piped");
    let stdout_reader = thread::spawn(move || read_all(stdout));
    let stderr_reader = thread::spawn(move || read_all(stderr));

    let status = match child.wait_timeout(timeout) {
        Ok(Some(status)) => status,
        Ok(None) => {
            terminate_and_wait(&mut child);
            let _ = join_readers(stdout_reader, stderr_reader);
            return Err(ProcessError::Timeout);
        }
        Err(error) => {
            terminate_and_wait(&mut child);
            let _ = join_readers(stdout_reader, stderr_reader);
            return Err(ProcessError::Wait(error));
        }
    };

    let (stdout, stderr) = join_readers(stdout_reader, stderr_reader)?;
    Ok(Output {
        status,
        stdout,
        stderr,
    })
}

fn read_all(mut reader: impl Read) -> io::Result<Vec<u8>> {
    let mut output = Vec::new();
    reader.read_to_end(&mut output)?;
    Ok(output)
}

fn terminate_and_wait(child: &mut Child) {
    let _ = child.kill();
    let _ = child.wait();
}

fn join_readers(
    stdout_reader: JoinHandle<io::Result<Vec<u8>>>,
    stderr_reader: JoinHandle<io::Result<Vec<u8>>>,
) -> Result<(Vec<u8>, Vec<u8>), ProcessError> {
    let stdout_result = stdout_reader.join();
    let stderr_result = stderr_reader.join();

    let stdout = stdout_result.map_err(|_| ProcessError::ReaderPanicked)?;
    let stderr = stderr_result.map_err(|_| ProcessError::ReaderPanicked)?;
    let stdout = stdout.map_err(ProcessError::Read)?;
    let stderr = stderr.map_err(ProcessError::Read)?;
    Ok((stdout, stderr))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::env;
    use std::io::Write;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;
    use std::thread;
    use std::time::Instant;

    const OUTPUT_SIZE: usize = 512 * 1024;

    fn contains_payload(output: &[u8], byte: u8) -> bool {
        output
            .windows(OUTPUT_SIZE)
            .any(|window| window.iter().all(|value| *value == byte))
    }

    fn fixture_command(mode: &str) -> Command {
        let mut command = Command::new(env::current_exe().unwrap());
        command
            .args([
                "--exact",
                "subprocess::tests::subprocess_fixture",
                "--nocapture",
            ])
            .env("BENCHCHECK_SUBPROCESS_FIXTURE", mode);
        command
    }

    fn assert_isolated_fixture_completes(mode: &str) {
        let mut child = Command::new(env::current_exe().unwrap())
            .args([
                "--exact",
                "subprocess::tests::subprocess_fixture",
                "--nocapture",
            ])
            .env("BENCHCHECK_SUBPROCESS_FIXTURE", format!("exercise_{mode}"))
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();

        match child.wait_timeout(Duration::from_secs(10)).unwrap() {
            Some(status) => assert!(status.success(), "isolated fixture failed: {mode}"),
            None => {
                let _ = child.kill();
                let _ = child.wait();
                panic!("isolated fixture hung: {mode}");
            }
        }
    }

    #[test]
    fn subprocess_fixture() {
        let Ok(mode) = env::var("BENCHCHECK_SUBPROCESS_FIXTURE") else {
            return;
        };

        match mode.as_str() {
            "emit_stdout" => io::stdout().write_all(&vec![b'o'; OUTPUT_SIZE]).unwrap(),
            "emit_stderr" => io::stderr().write_all(&vec![b'e'; OUTPUT_SIZE]).unwrap(),
            "emit_both" => thread::scope(|scope| {
                let stdout = scope.spawn(|| io::stdout().write_all(&vec![b'o'; OUTPUT_SIZE]));
                let stderr = scope.spawn(|| io::stderr().write_all(&vec![b'e'; OUTPUT_SIZE]));
                stdout.join().unwrap().unwrap();
                stderr.join().unwrap().unwrap();
            }),
            "emit_fail" => {
                eprintln!("expected failure");
                std::process::exit(7);
            }
            "emit_timeout" => thread::sleep(Duration::from_secs(30)),
            "exercise_stdout" => {
                let output =
                    run_with_timeout(&mut fixture_command("emit_stdout"), Duration::from_secs(5))
                        .unwrap();
                assert!(output.status.success());
                assert!(contains_payload(&output.stdout, b'o'));
            }
            "exercise_stderr" => {
                let output =
                    run_with_timeout(&mut fixture_command("emit_stderr"), Duration::from_secs(5))
                        .unwrap();
                assert!(output.status.success());
                assert!(contains_payload(&output.stderr, b'e'));
            }
            "exercise_both" => {
                let output =
                    run_with_timeout(&mut fixture_command("emit_both"), Duration::from_secs(5))
                        .unwrap();
                assert!(output.status.success());
                assert!(contains_payload(&output.stdout, b'o'));
                assert!(contains_payload(&output.stderr, b'e'));
            }
            "exercise_status" => {
                let success =
                    run_with_timeout(&mut fixture_command("emit_stdout"), Duration::from_secs(5))
                        .unwrap();
                assert!(success.status.success());

                let failure =
                    run_with_timeout(&mut fixture_command("emit_fail"), Duration::from_secs(5))
                        .unwrap();
                assert_eq!(failure.status.code(), Some(7));
                assert!(failure.stderr.ends_with(b"expected failure\n"));
            }
            "exercise_timeout" => {
                let started = Instant::now();
                let result = run_with_timeout(
                    &mut fixture_command("emit_timeout"),
                    Duration::from_millis(100),
                );
                assert!(matches!(result, Err(ProcessError::Timeout)));
                assert!(started.elapsed() < Duration::from_secs(5));
            }
            _ => unreachable!(),
        }
    }

    #[test]
    fn drains_substantial_stdout_and_stderr() {
        assert_isolated_fixture_completes("stdout");
        assert_isolated_fixture_completes("stderr");
    }

    #[test]
    fn drains_both_large_streams_concurrently() {
        assert_isolated_fixture_completes("both");
    }

    #[test]
    fn preserves_success_and_nonzero_exit_statuses() {
        assert_isolated_fixture_completes("status");
    }

    #[test]
    fn timeout_kills_child_and_joins_output_readers() {
        assert_isolated_fixture_completes("timeout");
    }

    #[test]
    fn joins_stderr_reader_when_stdout_reader_returns_io_error() {
        let stderr_joined = Arc::new(AtomicBool::new(false));
        let stdout_reader = thread::spawn(|| Err(io::Error::other("stdout read failed")));
        let stderr_joined_by_reader = Arc::clone(&stderr_joined);
        let stderr_reader = thread::spawn(move || {
            stderr_joined_by_reader.store(true, Ordering::SeqCst);
            Ok(Vec::new())
        });

        let result = join_readers(stdout_reader, stderr_reader);

        assert!(matches!(result, Err(ProcessError::Read(_))));
        assert!(stderr_joined.load(Ordering::SeqCst));
    }

    #[test]
    fn joins_stderr_reader_when_stdout_reader_panics() {
        let stderr_joined = Arc::new(AtomicBool::new(false));
        let stdout_reader =
            thread::spawn(|| -> io::Result<Vec<u8>> { panic!("stdout reader failed") });
        let stderr_joined_by_reader = Arc::clone(&stderr_joined);
        let stderr_reader = thread::spawn(move || {
            stderr_joined_by_reader.store(true, Ordering::SeqCst);
            Ok(Vec::new())
        });

        let result = join_readers(stdout_reader, stderr_reader);

        assert!(matches!(result, Err(ProcessError::ReaderPanicked)));
        assert!(stderr_joined.load(Ordering::SeqCst));
    }
}
