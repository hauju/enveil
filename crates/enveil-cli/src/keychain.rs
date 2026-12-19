//! The OS keychain: one secret per service and account.
//!
//! On macOS this goes through Apple's `/usr/bin/security` rather than the
//! keychain API. A keychain item trusts only the binary that created it, and
//! `enveil` is ad-hoc signed, so every rebuilt or upgraded binary is a new app
//! to macOS and each read asked to "use your confidential information". Items
//! that `security` creates trust `security`, which Apple signs, so reading them
//! back never prompts, whichever enveil asks. Linux and Windows use `keyring`.

#[cfg(target_os = "macos")]
pub use macos::{delete, get, set};
#[cfg(not(target_os = "macos"))]
pub use native::{delete, get, set};

#[cfg(target_os = "macos")]
mod macos {
    use anyhow::{Context, Result, bail};
    use std::io::Write;
    use std::process::{Command, ExitStatus, Stdio};

    const SECURITY: &str = "/usr/bin/security";

    /// errSecItemNotFound, as `security` reports it.
    const ITEM_NOT_FOUND: i32 = 44;

    /// Whether the item was there; any other failure is an error.
    pub(super) fn found(status: ExitStatus) -> Result<bool> {
        match status.code() {
            Some(0) => Ok(true),
            Some(ITEM_NOT_FOUND) => Ok(false),
            _ => bail!("security exited with {status}"),
        }
    }

    /// The interactive-mode command that adds the item. The value goes in as
    /// hex, so it needs no quoting, and on stdin, so it never shows up in the
    /// process list.
    pub(super) fn add_line(service: &str, account: &str, value: &str) -> String {
        let hex: String = value.bytes().map(|b| format!("{b:02x}")).collect();
        format!("add-generic-password -a \"{account}\" -s \"{service}\" -X {hex}\n")
    }

    /// The stored value, or `None` when there is no item.
    pub fn get(service: &str, account: &str) -> Result<Option<String>> {
        let output = Command::new(SECURITY)
            .args(["find-generic-password", "-s", service, "-a", account, "-w"])
            .stdin(Stdio::null())
            .output()?;
        if !found(output.status)? {
            return Ok(None);
        }
        let mut value = String::from_utf8(output.stdout).context("the item is not UTF-8")?;
        if value.ends_with('\n') {
            value.pop();
        }
        Ok(Some(value))
    }

    /// Replace the item. The old one is deleted rather than updated in place so
    /// that an item created by an earlier, keyring-based enveil is replaced by
    /// one `security` owns. No `-A` or `-T`: only `security` is trusted.
    pub fn set(service: &str, account: &str, value: &str) -> Result<()> {
        // `security -i` reads commands line by line, and the account sits in
        // quotes there: either of these would end the argument or the command.
        if account.contains(|c: char| c.is_control() || matches!(c, '"' | '\\')) {
            bail!("{account:?} cannot name a keychain item");
        }
        delete(service, account)?;
        let mut child = Command::new(SECURITY)
            .arg("-i")
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()?;
        let written = child
            .stdin
            .take()
            .expect("stdin is piped")
            .write_all(add_line(service, account, value).as_bytes());
        let status = child.wait()?;
        written?;
        if !status.success() {
            bail!("security exited with {status}");
        }
        Ok(())
    }

    /// Delete the item; `false` when there was none.
    pub fn delete(service: &str, account: &str) -> Result<bool> {
        let output = Command::new(SECURITY)
            .args(["delete-generic-password", "-s", service, "-a", account])
            .stdin(Stdio::null())
            .output()?;
        found(output.status)
    }
}

#[cfg(not(target_os = "macos"))]
mod native {
    use anyhow::{Context, Result};

    fn entry(service: &str, account: &str) -> Result<keyring::Entry> {
        keyring::Entry::new(service, account).context("opening the keychain")
    }

    pub fn get(service: &str, account: &str) -> Result<Option<String>> {
        match entry(service, account)?.get_password() {
            Ok(value) => Ok(Some(value)),
            Err(keyring::Error::NoEntry) => Ok(None),
            Err(e) => Err(e.into()),
        }
    }

    pub fn set(service: &str, account: &str, value: &str) -> Result<()> {
        Ok(entry(service, account)?.set_password(value)?)
    }

    pub fn delete(service: &str, account: &str) -> Result<bool> {
        match entry(service, account)?.delete_credential() {
            Ok(()) => Ok(true),
            Err(keyring::Error::NoEntry) => Ok(false),
            Err(e) => Err(e.into()),
        }
    }
}

#[cfg(all(test, target_os = "macos"))]
mod tests {
    use super::macos::{add_line, found};
    use super::*;
    use std::os::unix::process::ExitStatusExt;
    use std::process::ExitStatus;

    #[test]
    fn the_add_line_carries_the_value_as_hex() {
        assert_eq!(
            add_line("enveil", "https://enveil.dev", r#"{"a":"b c"}"#),
            "add-generic-password -a \"https://enveil.dev\" -s \"enveil\" -X 7b2261223a22622063227d\n",
        );
    }

    #[test]
    fn an_account_cannot_carry_a_second_command() {
        for account in ["https://x\" -s y", "https://x\nhelp", "https://x\\"] {
            assert!(set("enveil-test", account, "v").is_err(), "{account:?}");
        }
    }

    #[test]
    fn exit_44_is_no_item_and_others_are_errors() {
        assert!(found(ExitStatus::from_raw(0)).unwrap());
        assert!(!found(ExitStatus::from_raw(44 << 8)).unwrap());
        assert!(found(ExitStatus::from_raw(45 << 8)).is_err());
    }

    /// Touches the real login keychain under a scratch service.
    #[test]
    #[ignore = "uses the login keychain"]
    fn round_trips_through_the_keychain() {
        let service = format!("enveil-test-{}", std::process::id());
        let account = "https://example.test";
        let result = (|| -> anyhow::Result<()> {
            assert_eq!(get(&service, account)?, None);
            set(&service, account, r#"{"access":"one"}"#)?;
            set(&service, account, "two \"quoted\" value")?;
            assert_eq!(
                get(&service, account)?.as_deref(),
                Some("two \"quoted\" value")
            );
            assert!(delete(&service, account)?);
            assert!(!delete(&service, account)?);
            Ok(())
        })();
        let _ = delete(&service, account);
        result.unwrap();
    }
}
