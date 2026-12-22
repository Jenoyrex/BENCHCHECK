use anyhow::{bail, Context, Result};
use std::path::PathBuf;

#[derive(Debug, Clone)]
pub struct AgentConfig {
    pub server: String,
    pub machine_id: String,
    pub token: String,
}

fn config_path() -> Result<PathBuf> {
    #[cfg(windows)]
    {
        let root = std::env::var_os("LOCALAPPDATA")
            .context("Windows user profile storage is unavailable")?;
        Ok(PathBuf::from(root).join("BENCHCHECK").join("agent.dat"))
    }
    #[cfg(not(windows))]
    {
        bail!("Secure Agent credential storage is currently supported on Windows only")
    }
}

pub fn save(config: &AgentConfig) -> Result<()> {
    let path = config_path()?;
    let parent = path.parent().context("Invalid credential path")?;
    std::fs::create_dir_all(parent)
        .context("Could not create the current-user credential directory")?;
    let plaintext = format!("{}\n{}\n{}", config.server, config.machine_id, config.token);
    let encrypted = protect(plaintext.as_bytes())?;
    let temporary_path = path.with_extension("dat.tmp");
    std::fs::write(&temporary_path, encrypted)
        .context("Could not write protected Agent credentials")?;
    if path.exists() {
        std::fs::remove_file(&path).context("Could not replace protected Agent credentials")?;
    }
    std::fs::rename(&temporary_path, &path)
        .context("Could not install protected Agent credentials")?;
    Ok(())
}

pub fn load() -> Result<AgentConfig> {
    let encrypted =
        std::fs::read(config_path()?).context("No protected Agent credentials are stored")?;
    let plaintext = unprotect(&encrypted)?;
    let text = String::from_utf8(plaintext).context("Protected Agent credentials are invalid")?;
    let mut lines = text.lines();
    let config = AgentConfig {
        server: lines.next().unwrap_or_default().to_string(),
        machine_id: lines.next().unwrap_or_default().to_string(),
        token: lines.next().unwrap_or_default().to_string(),
    };
    if lines.next().is_some()
        || config.server.is_empty()
        || config.machine_id.is_empty()
        || config.token.len() != 64
        || !config.token.bytes().all(|byte| byte.is_ascii_hexdigit())
    {
        bail!("Protected Agent credentials are invalid");
    }
    Ok(config)
}

#[cfg(windows)]
fn protect(bytes: &[u8]) -> Result<Vec<u8>> {
    use windows_sys::Win32::Security::Cryptography::{
        CryptProtectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
    };
    let input = CRYPT_INTEGER_BLOB {
        cbData: u32::try_from(bytes.len()).context("Credential payload is too large")?,
        pbData: bytes.as_ptr() as *mut u8,
    };
    let mut output = CRYPT_INTEGER_BLOB::default();
    let ok = unsafe {
        CryptProtectData(
            &input,
            std::ptr::null(),
            std::ptr::null(),
            std::ptr::null(),
            std::ptr::null(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut output,
        )
    };
    if ok == 0 || output.pbData.is_null() {
        bail!("Windows credential protection failed");
    }
    let result =
        unsafe { std::slice::from_raw_parts(output.pbData, output.cbData as usize) }.to_vec();
    unsafe { windows_sys::Win32::Foundation::LocalFree(output.pbData.cast()) };
    Ok(result)
}

#[cfg(windows)]
fn unprotect(bytes: &[u8]) -> Result<Vec<u8>> {
    use windows_sys::Win32::Security::Cryptography::{
        CryptUnprotectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
    };
    let input = CRYPT_INTEGER_BLOB {
        cbData: u32::try_from(bytes.len()).context("Credential payload is too large")?,
        pbData: bytes.as_ptr() as *mut u8,
    };
    let mut output = CRYPT_INTEGER_BLOB::default();
    let ok = unsafe {
        CryptUnprotectData(
            &input,
            std::ptr::null_mut(),
            std::ptr::null(),
            std::ptr::null(),
            std::ptr::null(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut output,
        )
    };
    if ok == 0 || output.pbData.is_null() {
        bail!("Windows credential protection could not be opened for this user");
    }
    let result =
        unsafe { std::slice::from_raw_parts(output.pbData, output.cbData as usize) }.to_vec();
    unsafe { windows_sys::Win32::Foundation::LocalFree(output.pbData.cast()) };
    Ok(result)
}

#[cfg(not(windows))]
fn protect(_: &[u8]) -> Result<Vec<u8>> {
    bail!("Secure Agent credential storage is currently supported on Windows only")
}

#[cfg(not(windows))]
fn unprotect(_: &[u8]) -> Result<Vec<u8>> {
    bail!("Secure Agent credential storage is currently supported on Windows only")
}
