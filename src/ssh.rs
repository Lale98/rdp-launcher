//! ssh support: builds the ssh command line and opens it in Windows Terminal (`launch`), and the
//! askpass side: ssh runs this exe as `SSH_ASKPASS` and we answer its prompt without showing a window.

use crate::{R, vault};
use std::io::{BufRead, BufReader, Write};

pub const ASKPASS_ENV: &str = "RDP_LAUNCHER_ASKPASS";
/// Host passed to ssh; the saved password is only offered to that host's password prompt, not to a jump host's.
pub const ASKPASS_HOST_ENV: &str = "RDP_LAUNCHER_ASKPASS_HOST";

/// DPAPI-protected password as lowercase hex, safe to pass through an environment variable.
pub fn password_blob(password: &str) -> R<String> {
    Ok(vault::protect(password.as_bytes())?.iter().map(|b| format!("{b:02x}")).collect())
}

fn reveal(blob: &str) -> R<String> {
    if !blob.len().is_multiple_of(2) || !blob.is_ascii() {
        return Err("invalid blob".into());
    }
    let bytes = (0..blob.len()).step_by(2).map(|i| u8::from_str_radix(&blob[i..i + 2], 16)).collect::<Result<Vec<u8>, _>>()?;
    Ok(String::from_utf8(vault::unprotect(&bytes)?)?)
}

enum Prompt {
    Password,
    Ask { echo: bool },
}

/// `host` is the ssh target: only its own password prompt (`user@host's password:`) gets the saved password,
/// plus the host-less keyboard-interactive `Password:`.
fn classify(prompt: &str, host: &str) -> Prompt {
    let p = prompt.to_lowercase();
    if p.contains("(yes/no") {
        Prompt::Ask { echo: true }
    } else if ["passphrase", "new password", "one-time", "otp", "verification"].iter().any(|w| p.contains(w)) {
        Prompt::Ask { echo: false }
    } else if p.trim_end() == "password:" || (!host.is_empty() && p.contains(&format!("@{}'s password", host.to_lowercase()))) {
        Prompt::Password
    } else {
        Prompt::Ask { echo: false }
    }
}

/// `None` when not running as askpass; otherwise the exit code. Never writes the secret anywhere but stdout.
pub fn askpass_main() -> Option<i32> {
    let blob = std::env::var_os(ASKPASS_ENV)?;
    let prompt = std::env::args_os().nth(1).map(|a| a.to_string_lossy().into_owned()).unwrap_or_default();
    let host = std::env::var(ASKPASS_HOST_ENV).unwrap_or_default();
    Some(match answer(&blob, &prompt, &host) {
        Ok(()) => 0,
        Err(_) => 1,
    })
}

fn answer(blob: &std::ffi::OsStr, prompt: &str, host: &str) -> R<()> {
    let reply = match classify(prompt, host) {
        Prompt::Password => reveal(blob.to_str().ok_or("invalid blob")?)?,
        Prompt::Ask { echo } => ask_on_console(prompt, echo)?,
    };
    let mut out = std::io::stdout().lock();
    out.write_all(reply.as_bytes())?;
    out.write_all(b"\n")?;
    out.flush()?;
    Ok(())
}

/// Prompts on the console of the parent (ssh) and reads one line.
fn ask_on_console(prompt: &str, echo: bool) -> R<String> {
    use std::os::windows::io::AsRawHandle;
    use windows::Win32::Foundation::HANDLE;
    use windows::Win32::System::Console::{
        ATTACH_PARENT_PROCESS, AttachConsole, CONSOLE_MODE, ENABLE_ECHO_INPUT, ENABLE_LINE_INPUT, ENABLE_PROCESSED_INPUT, GetConsoleMode,
        SetConsoleMode,
    };

    // Fails if we already have a console; either way CONIN$/CONOUT$ below decide.
    unsafe { AttachConsole(ATTACH_PARENT_PROCESS) }.ok();
    let mut con_out = std::fs::OpenOptions::new().write(true).open("CONOUT$")?;
    let con_in = std::fs::OpenOptions::new().read(true).write(true).open("CONIN$")?;
    con_out.write_all(prompt.as_bytes())?;
    con_out.flush()?;

    let handle = HANDLE(con_in.as_raw_handle());
    let mut mode = CONSOLE_MODE(0);
    unsafe { GetConsoleMode(handle, &mut mode) }?;
    // ssh may have left the console in raw mode: force line input explicitly.
    let base = mode.0 | ENABLE_LINE_INPUT.0 | ENABLE_PROCESSED_INPUT.0;
    let line_mode = if echo { base | ENABLE_ECHO_INPUT.0 } else { base & !ENABLE_ECHO_INPUT.0 };
    let set = unsafe { SetConsoleMode(handle, CONSOLE_MODE(line_mode)) };
    let mut line = String::new();
    let read = set.map_err(Into::into).and_then(|()| BufReader::new(&con_in).read_line(&mut line));
    unsafe { SetConsoleMode(handle, mode) }.ok();
    if !echo {
        let _ = con_out.write_all(b"\r\n");
    }
    read?;
    Ok(line.trim_end_matches(['\r', '\n']).to_string())
}

fn bad(s: &str) -> bool {
    // `;` separates subcommands in wt.exe's command line.
    s.contains(|c: char| c.is_control() || c.is_whitespace() || c == ';')
}

/// `host`, `host:port`, `[v6]`, `[v6]:port` or a bare IPv6 address.
fn split_port(address: &str) -> Option<(&str, Option<u16>)> {
    if let Some(rest) = address.strip_prefix('[') {
        let (host, tail) = rest.split_once(']')?;
        return match tail {
            "" => Some((host, None)),
            _ => Some((host, Some(tail.strip_prefix(':')?.parse().ok()?))),
        };
    }
    match address.split_once(':') {
        Some((host, port)) if !port.contains(':') => Some((host, Some(port.parse().ok()?))),
        _ => Some((address, None)),
    }
}

/// Arguments for ssh. The destination is always last; fields starting with `-` are rejected so they cannot become options.
pub fn ssh_args(address: &str, username: &str, options: &[String]) -> Result<Vec<String>, &'static str> {
    let (host, port) = split_port(address).filter(|(h, _)| !h.is_empty() && !h.starts_with('-') && !bad(address)).ok_or("Invalid address")?;
    if username.starts_with('-') || bad(username) {
        return Err("Invalid username");
    }
    if options.iter().any(|o| o.contains(|c: char| c.is_control() || c == ';')) {
        return Err("Invalid option");
    }
    let mut args = vec!["-o".to_string(), "NumberOfPasswordPrompts=1".to_string()];
    if let Some(port) = port {
        args.extend(["-p".to_string(), port.to_string()]);
    }
    args.extend(options.iter().cloned());
    args.push(if username.is_empty() { host.to_string() } else { format!("{username}@{host}") });
    Ok(args)
}

/// Opens ssh in a new Windows Terminal window, or a classic console if `wt.exe` is missing. Not tracked.
pub fn launch(title: &str, address: &str, username: &str, password: Option<&str>, options: &[String]) -> R<()> {
    use std::os::windows::process::CommandExt;
    use std::process::Command;

    let args = ssh_args(address, username, options)?;
    let host = split_port(address).map_or("", |(h, _)| h);
    let apply_env = |cmd: &mut Command| -> R<()> {
        if let Some(pw) = password {
            cmd.env("SSH_ASKPASS", std::env::current_exe()?)
                .env("SSH_ASKPASS_REQUIRE", "force")
                .env(ASKPASS_ENV, password_blob(pw)?)
                .env(ASKPASS_HOST_ENV, host);
        }
        Ok(())
    };
    let mut wt = Command::new("wt.exe");
    wt.args(["-w", "new", "new-tab", "--title", &title.replace(';', " ")]).arg("ssh").args(&args);
    apply_env(&mut wt)?;
    match wt.spawn() {
        Ok(_) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let mut ssh = Command::new("ssh.exe");
            ssh.args(&args).creation_flags(0x0000_0010); // CREATE_NEW_CONSOLE
            apply_env(&mut ssh)?;
            ssh.spawn()?;
            Ok(())
        }
        Err(e) => Err(e.into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classify_prompts() {
        let c = |p: &str| classify(p, "srv");
        assert!(matches!(c("alice@srv's password: "), Prompt::Password));
        assert!(matches!(c("alice@SRV's Password: "), Prompt::Password));
        assert!(matches!(c("Password: "), Prompt::Password)); // keyboard-interactive
        assert!(matches!(c("Password:"), Prompt::Password));
        assert!(matches!(c("alice@bastion's password: "), Prompt::Ask { echo: false })); // jump host
        assert!(matches!(classify("alice's password: ", ""), Prompt::Ask { echo: false }));
        assert!(matches!(c("Are you sure you want to continue connecting (yes/no/[fingerprint])? "), Prompt::Ask { echo: true }));
        assert!(matches!(
            c("The authenticity of host 'passwordstate.corp' can't be established. Continue connecting (yes/no)? "),
            Prompt::Ask { echo: true }
        ));
        assert!(matches!(c("Enter passphrase for key 'C:\\Users\\a/.ssh/id_ed25519': "), Prompt::Ask { echo: false }));
        assert!(matches!(c("Verification code: "), Prompt::Ask { echo: false }));
        assert!(matches!(c("One-time password: "), Prompt::Ask { echo: false }));
        assert!(matches!(c("New password: "), Prompt::Ask { echo: false }));
    }

    #[test]
    fn password_blob_roundtrip() {
        let blob = password_blob("s3cr€t").unwrap();
        assert!(blob.chars().all(|c| c.is_ascii_hexdigit()) && !blob.contains("s3cr"));
        assert_eq!(reveal(&blob).unwrap(), "s3cr€t");
        assert!(reveal("zz").is_err());
    }

    #[test]
    #[ignore = "needs `cargo build` first"]
    fn askpass_prints_password_through_a_pipe() {
        let exe = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("target/debug/rdp-launcher.exe");
        let out = std::process::Command::new(exe).env(ASKPASS_ENV, password_blob("pw").unwrap()).env(ASKPASS_HOST_ENV, "a").arg("u@a's password: ").output().unwrap();
        assert_eq!(String::from_utf8_lossy(&out.stdout), "pw\n");
        assert_eq!(out.status.code(), Some(0));
    }

    #[test]
    fn ssh_args_cases() {
        let o = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert_eq!(ssh_args("srv", "alice", &[]).unwrap(), o(&["-o", "NumberOfPasswordPrompts=1", "alice@srv"]));
        assert_eq!(
            ssh_args("srv:2222", "", &o(&["-o", "ServerAliveInterval=30"])).unwrap(),
            o(&["-o", "NumberOfPasswordPrompts=1", "-p", "2222", "-o", "ServerAliveInterval=30", "srv"])
        );
        assert_eq!(ssh_args("[::1]:2222", "bob", &[]).unwrap(), o(&["-o", "NumberOfPasswordPrompts=1", "-p", "2222", "bob@::1"]));
        assert_eq!(ssh_args("-oProxyCommand=x", "a", &[]), Err("Invalid address"));
        assert_eq!(ssh_args("srv", "-oProxyCommand=x", &[]), Err("Invalid username"));
        assert_eq!(ssh_args("srv", "al ice", &[]), Err("Invalid username"));
        assert_eq!(ssh_args("srv:abc", "a", &[]), Err("Invalid address"));
        assert_eq!(ssh_args("ho\nst", "a", &[]), Err("Invalid address"));
        assert_eq!(ssh_args("a;b", "u", &[]), Err("Invalid address"));
        assert_eq!(ssh_args("srv", "u;x", &[]), Err("Invalid username"));
        assert_eq!(ssh_args("srv", "u", &o(&["-o", "X=a;b"])), Err("Invalid option"));
    }

    #[test]
    #[ignore = "opens a Windows Terminal window; run once with and once without a window already open"]
    fn wt_new_window_inherits_env() {
        let file = std::env::temp_dir().join("rdp-launcher-probe.txt");
        let _ = std::fs::remove_file(&file);
        let cmd = format!("echo %RDP_LAUNCHER_PROBE%> {}", file.display());
        std::process::Command::new("wt.exe").args(["-w", "new", "cmd", "/c", &cmd]).env("RDP_LAUNCHER_PROBE", "ok").status().unwrap();
        for _ in 0..50 {
            if let Ok(text) = std::fs::read_to_string(&file) {
                assert_eq!(text.trim(), "ok");
                return;
            }
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
        panic!("probe file not written within 5 s");
    }

    #[test]
    #[ignore = "manual: needs RDP_LAUNCHER_TEST_SSH (user@host[:port]) and RDP_LAUNCHER_TEST_PW"]
    fn manual_ssh_to_real_host() {
        let (Ok(target), Ok(pw)) = (std::env::var("RDP_LAUNCHER_TEST_SSH"), std::env::var("RDP_LAUNCHER_TEST_PW")) else {
            eprintln!("set RDP_LAUNCHER_TEST_SSH and RDP_LAUNCHER_TEST_PW to run this test");
            return;
        };
        let (user, addr) = target.split_once('@').unwrap_or(("", &target));
        launch("manual test", addr, user, Some(&pw), &[]).unwrap();
    }
}
