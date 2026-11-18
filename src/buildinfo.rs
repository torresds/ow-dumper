//! Build detection from the live process image and Blizzard's `.build.config`.

use std::path::PathBuf;

use windows::core::PWSTR;
use windows::Win32::System::Threading::{QueryFullProcessImageNameW, PROCESS_NAME_WIN32};

use ow_core::win::WindowsProcess;

#[derive(Debug, Clone, Default)]
pub struct BuildInfo {
    pub exe: Option<PathBuf>,
    pub build_name: Option<String>,
    pub build_number: Option<String>,
    pub build_branch: Option<String>,
    pub client_version: Option<String>,
}

pub fn detect(process: &WindowsProcess) -> BuildInfo {
    let mut info = BuildInfo::default();
    let mut buf = [0u16; 2048];
    let mut len = buf.len() as u32;
    let ok = unsafe {
        QueryFullProcessImageNameW(
            process.handle(),
            PROCESS_NAME_WIN32,
            PWSTR(buf.as_mut_ptr()),
            &mut len,
        )
    };
    if ok.is_err() {
        return info;
    }
    let exe = PathBuf::from(String::from_utf16_lossy(&buf[..len as usize]));
    info.exe = Some(exe.clone());

    let config = exe
        .parent()
        .map(|p| p.join("data").join(".build.config"))
        .filter(|p| p.exists());
    let Some(config) = config else {
        return info;
    };
    let Ok(text) = std::fs::read_to_string(config) else {
        return info;
    };
    for line in text.lines() {
        let line = line.trim();
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        let value = value.trim().to_string();
        match key.trim() {
            "build-name" => info.build_name = Some(value),
            "build-number" => info.build_number = Some(value),
            "build-branch" => info.build_branch = Some(value),
            "client-version" => info.client_version = Some(value),
            _ => {}
        }
    }
    info
}
