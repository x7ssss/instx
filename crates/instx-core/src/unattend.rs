use std::str::FromStr;

use serde::{Deserialize, Serialize};

use crate::error::{InstxError, Result};

/// Target Windows processor architecture matching WSIM/unattend `processorArchitecture`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum WindowsArch {
    #[default]
    Amd64,
    Arm64,
}

impl WindowsArch {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Amd64 => "amd64",
            Self::Arm64 => "arm64",
        }
    }
}

impl std::fmt::Display for WindowsArch {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for WindowsArch {
    type Err = InstxError;

    fn from_str(s: &str) -> Result<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "amd64" | "x64" | "x86_64" => Ok(Self::Amd64),
            "arm64" | "aarch64" => Ok(Self::Arm64),
            other => Err(InstxError::InvalidArgument {
                reason: format!(
                    "unsupported Windows architecture '{other}' (expected 'amd64' or 'arm64')"
                ),
            }),
        }
    }
}

/// Declarative options rendered into `/autounattend.xml` without mutating `boot.wim`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct WindowsUnattendOptions {
    pub local_username: Option<String>,
    pub disable_bitlocker: bool,
    pub bypass_requirements: bool,
    pub skip_privacy_prompts: bool,
    pub edition_key: Option<String>,
    pub arch: WindowsArch,
    pub ca_2023_bootloader: bool,
}

impl Default for WindowsUnattendOptions {
    fn default() -> Self {
        Self {
            local_username: None,
            disable_bitlocker: true,
            bypass_requirements: false,
            skip_privacy_prompts: true,
            edition_key: None,
            arch: WindowsArch::Amd64,
            ca_2023_bootloader: false,
        }
    }
}

impl WindowsUnattendOptions {
    /// Returns `true` when at least one unattended customization option is enabled.
    pub fn has_any_option(&self) -> bool {
        self.disable_bitlocker
            || self.bypass_requirements
            || self.skip_privacy_prompts
            || self
                .local_username
                .as_deref()
                .is_some_and(|s| !s.trim().is_empty())
            || self
                .edition_key
                .as_deref()
                .is_some_and(|s| !s.trim().is_empty())
    }
}

/// Escapes special XML characters safely for text nodes.
pub fn escape_xml(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            _ => out.push(ch),
        }
    }
    out
}

fn validate_username(raw: &str) -> Result<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 20 {
        return Err(InstxError::InvalidArgument {
            reason: "Windows local username must be 1 to 20 characters".to_owned(),
        });
    }
    const INVALID_CHARS: &[char] = &[
        '"', '/', '\\', '[', ']', ':', ';', '|', '=', ',', '+', '*', '?', '<', '>',
    ];
    if trimmed.ends_with('.')
        || trimmed
            .chars()
            .any(|c| c.is_control() || INVALID_CHARS.contains(&c))
    {
        return Err(InstxError::InvalidArgument {
            reason: "Windows local username contains disallowed characters".to_owned(),
        });
    }
    Ok(trimmed.to_owned())
}

fn validate_product_key(raw: &str) -> Result<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.chars().any(char::is_control) {
        return Err(InstxError::InvalidArgument {
            reason: "Windows edition product key contains invalid characters".to_owned(),
        });
    }
    Ok(trimmed.to_owned())
}

/// Renders a BOM-free UTF-8 `autounattend.xml` document when any option in `opts`
/// is active, or `Ok(None)` when all options are disabled/empty.
///
/// Always emits the `windowsPE` pass whenever any option is active so Windows Setup
/// caches the file to `C:\Windows\Panther\unattend.xml` for downstream passes.
pub fn generate_unattend_xml(opts: &WindowsUnattendOptions) -> Result<Option<String>> {
    let local_user = opts
        .local_username
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(validate_username)
        .transpose()?;

    let edition_key = opts
        .edition_key
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(validate_product_key)
        .transpose()?;

    if local_user.is_none()
        && edition_key.is_none()
        && !opts.disable_bitlocker
        && !opts.bypass_requirements
        && !opts.skip_privacy_prompts
    {
        return Ok(None);
    }

    let arch = opts.arch.as_str();
    let mut xml = String::with_capacity(2048);

    // Strictly BOM-free UTF-8 XML declaration.
    xml.push_str("<?xml version=\"1.0\" encoding=\"utf-8\"?>\n");
    xml.push_str("<unattend xmlns=\"urn:schemas-microsoft-com:unattend\" xmlns:wcm=\"http://schemas.microsoft.com/WMIConfig/2002/State\" xmlns:xsi=\"http://www.w3.org/2001/XMLSchema-instance\">\n");

    // Mandatory `windowsPE` pass so Windows Setup caches `autounattend.xml` into Panther.
    xml.push_str("  <settings pass=\"windowsPE\">\n");
    xml.push_str(&format!(
        "    <component name=\"Microsoft-Windows-Setup\" processorArchitecture=\"{arch}\" publicKeyToken=\"31bf3856ad364e35\" language=\"neutral\" versionScope=\"nonSxS\">\n"
    ));

    if opts.bypass_requirements {
        xml.push_str("      <RunSynchronous>\n");
        let cmds = [
            "reg add HKLM\\SYSTEM\\Setup\\LabConfig /v BypassTPMCheck /t REG_DWORD /d 1 /f",
            "reg add HKLM\\SYSTEM\\Setup\\LabConfig /v BypassSecureBootCheck /t REG_DWORD /d 1 /f",
            "reg add HKLM\\SYSTEM\\Setup\\LabConfig /v BypassRAMCheck /t REG_DWORD /d 1 /f",
        ];
        for (idx, cmd) in cmds.iter().enumerate() {
            let order = idx + 1;
            xml.push_str("        <RunSynchronousCommand wcm:action=\"add\">\n");
            xml.push_str(&format!("          <Order>{order}</Order>\n"));
            xml.push_str(&format!("          <Path>{}</Path>\n", escape_xml(cmd)));
            xml.push_str("        </RunSynchronousCommand>\n");
        }
        xml.push_str("      </RunSynchronous>\n");
    }

    if let Some(key) = &edition_key {
        xml.push_str("      <UserData>\n");
        xml.push_str("        <ProductKey>\n");
        xml.push_str(&format!("          <Key>{}</Key>\n", escape_xml(key)));
        xml.push_str("          <WillShowUI>OnError</WillShowUI>\n");
        xml.push_str("        </ProductKey>\n");
        xml.push_str("      </UserData>\n");
    }

    xml.push_str("    </component>\n");
    xml.push_str("  </settings>\n");

    if opts.disable_bitlocker {
        xml.push_str("  <settings pass=\"specialize\">\n");
        xml.push_str(&format!(
            "    <component name=\"Microsoft-Windows-Deployment\" processorArchitecture=\"{arch}\" publicKeyToken=\"31bf3856ad364e35\" language=\"neutral\" versionScope=\"nonSxS\">\n"
        ));
        xml.push_str("      <RunSynchronous>\n");
        xml.push_str("        <RunSynchronousCommand wcm:action=\"add\">\n");
        xml.push_str("          <Order>1</Order>\n");
        xml.push_str("          <Path>reg add HKLM\\SYSTEM\\CurrentControlSet\\Control\\BitLocker /v PreventDeviceEncryption /t REG_DWORD /d 1 /f</Path>\n");
        xml.push_str("        </RunSynchronousCommand>\n");
        xml.push_str("      </RunSynchronous>\n");
        xml.push_str("    </component>\n");
        xml.push_str("  </settings>\n");
    }

    if local_user.is_some() || opts.skip_privacy_prompts {
        xml.push_str("  <settings pass=\"oobeSystem\">\n");
        xml.push_str(&format!(
            "    <component name=\"Microsoft-Windows-Shell-Setup\" processorArchitecture=\"{arch}\" publicKeyToken=\"31bf3856ad364e35\" language=\"neutral\" versionScope=\"nonSxS\">\n"
        ));
        xml.push_str("      <OOBE>\n");
        if opts.skip_privacy_prompts {
            xml.push_str("        <HideEULAPage>true</HideEULAPage>\n");
            xml.push_str("        <HideOEMRegistrationScreen>true</HideOEMRegistrationScreen>\n");
            xml.push_str("        <ProtectYourPC>3</ProtectYourPC>\n");
        }
        if local_user.is_some() {
            xml.push_str("        <HideOnlineAccountScreens>true</HideOnlineAccountScreens>\n");
            xml.push_str("        <HideWirelessSetupInOOBE>true</HideWirelessSetupInOOBE>\n");
        }
        xml.push_str("      </OOBE>\n");
        if let Some(username) = &local_user {
            let esc = escape_xml(username);
            xml.push_str("      <UserAccounts>\n");
            xml.push_str("        <LocalAccounts>\n");
            xml.push_str("          <LocalAccount wcm:action=\"add\">\n");
            xml.push_str(&format!("            <Name>{esc}</Name>\n"));
            xml.push_str(&format!("            <DisplayName>{esc}</DisplayName>\n"));
            xml.push_str("            <Group>Administrators</Group>\n");
            xml.push_str("            <Password>\n");
            xml.push_str("              <Value></Value>\n");
            xml.push_str("              <PlainText>true</PlainText>\n");
            xml.push_str("            </Password>\n");
            xml.push_str("          </LocalAccount>\n");
            xml.push_str("        </LocalAccounts>\n");
            xml.push_str("      </UserAccounts>\n");
        }
        xml.push_str("    </component>\n");
        xml.push_str("  </settings>\n");
    }

    xml.push_str("</unattend>\n");
    Ok(Some(xml))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generates_bom_free_xml_with_mandatory_windows_pe_and_bitlocker_disable() {
        let opts = WindowsUnattendOptions {
            local_username: None,
            disable_bitlocker: true,
            bypass_requirements: false,
            skip_privacy_prompts: false,
            edition_key: None,
            arch: WindowsArch::Amd64,
            ca_2023_bootloader: false,
        };
        let xml = generate_unattend_xml(&opts).unwrap().unwrap();
        assert!(!xml.as_bytes().starts_with(&[0xEF, 0xBB, 0xBF]));
        assert!(xml.starts_with("<?xml version=\"1.0\" encoding=\"utf-8\"?>"));
        assert!(xml.contains("<settings pass=\"windowsPE\">"));
        assert!(xml.contains("PreventDeviceEncryption /t REG_DWORD /d 1 /f"));
        assert!(!xml.contains("<settings pass=\"oobeSystem\">"));
    }

    #[test]
    fn skip_privacy_prompts_emits_oobe_privacy_tags_and_mandatory_windows_pe() {
        let opts = WindowsUnattendOptions {
            disable_bitlocker: false,
            skip_privacy_prompts: true,
            ..Default::default()
        };
        assert!(opts.has_any_option());
        let xml = generate_unattend_xml(&opts).unwrap().unwrap();
        assert!(!xml.as_bytes().starts_with(&[0xEF, 0xBB, 0xBF]));
        assert!(xml.contains("<settings pass=\"windowsPE\">"));
        assert!(xml.contains("<settings pass=\"oobeSystem\">"));
        assert!(xml.contains("<ProtectYourPC>3</ProtectYourPC>"));
        assert!(xml.contains("<HideEULAPage>true</HideEULAPage>"));
        assert!(xml.contains("<HideOEMRegistrationScreen>true</HideOEMRegistrationScreen>"));
        assert!(!xml.contains("<UserAccounts>"));
        assert!(!xml.contains("<HideOnlineAccountScreens>"));
    }

    #[test]
    fn includes_all_passes_local_user_bypass_and_key_with_xml_escaping() {
        let opts = WindowsUnattendOptions {
            local_username: Some("O'Connor&Co".to_owned()),
            disable_bitlocker: true,
            bypass_requirements: true,
            skip_privacy_prompts: true,
            edition_key: Some("VK7JG-NPHTM-C97JM-9MPGT-3V66T".to_owned()),
            arch: WindowsArch::Arm64,
            ca_2023_bootloader: false,
        };
        let xml = generate_unattend_xml(&opts).unwrap().unwrap();
        assert!(xml.contains("processorArchitecture=\"arm64\""));
        assert!(xml.contains("BypassTPMCheck"));
        assert!(xml.contains("BypassSecureBootCheck"));
        assert!(xml.contains("BypassRAMCheck"));
        assert!(xml.contains("<Key>VK7JG-NPHTM-C97JM-9MPGT-3V66T</Key>"));
        assert!(xml.contains("<Name>O&apos;Connor&amp;Co</Name>"));
        assert!(xml.contains("<HideEULAPage>true</HideEULAPage>"));
        assert!(xml.contains("<HideOEMRegistrationScreen>true</HideOEMRegistrationScreen>"));
        assert!(xml.contains("<HideOnlineAccountScreens>true</HideOnlineAccountScreens>"));
        assert!(xml.contains("<HideWirelessSetupInOOBE>true</HideWirelessSetupInOOBE>"));
        assert!(xml.contains("<ProtectYourPC>3</ProtectYourPC>"));
    }

    #[test]
    fn skips_generation_when_all_options_disabled() {
        let opts = WindowsUnattendOptions {
            local_username: None,
            disable_bitlocker: false,
            bypass_requirements: false,
            skip_privacy_prompts: false,
            edition_key: None,
            arch: WindowsArch::Amd64,
            ca_2023_bootloader: true,
        };
        assert!(!opts.has_any_option());
        assert_eq!(generate_unattend_xml(&opts).unwrap(), None);
    }

    #[test]
    fn rejects_invalid_windows_usernames() {
        let mut opts = WindowsUnattendOptions {
            local_username: Some("bad/user".to_owned()),
            ..Default::default()
        };
        assert!(generate_unattend_xml(&opts).is_err());

        opts.local_username = Some("way_too_long_windows_username".to_owned());
        assert!(generate_unattend_xml(&opts).is_err());
    }
}
