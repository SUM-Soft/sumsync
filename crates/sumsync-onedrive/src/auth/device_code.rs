//! OAuth 2.0 Device Authorization Grant (RFC 8628) for headless Linux / SSH CLI
//! (`docs/specs/onedrive.md` §5.1).

use std::fmt;
use std::time::Duration;

use secrecy::SecretString;
use serde::Deserialize;
use zeroize::Zeroize;

/// Default device-code polling interval when omitted by the identity server (RFC 8628 §3.2).
pub const DEFAULT_DEVICE_POLL_INTERVAL: Duration = Duration::from_secs(5);

/// Additional backoff added to the polling interval upon receiving `slow_down` (RFC 8628 §3.5).
pub const SLOW_DOWN_INCREMENT: Duration = Duration::from_secs(5);

/// Active device-code authorization challenge returned by `POST /{tenant}/oauth2/v2.0/devicecode`.
///
/// `user_code` and `verification_uri` are safe to display to the user so they can sign in on
/// another device. The secret `device_code` is wrapped in [`SecretString`] and always redacted
/// in [`fmt::Debug`].
#[derive(Clone)]
pub struct DeviceCodeChallenge {
    device_code: SecretString,
    /// Short human-enterable code to display to the user (e.g., `ABCD-EFGH`).
    pub user_code: String,
    /// Verification URL where the user enters `user_code` (e.g., `https://microsoft.com/devicelogin`).
    pub verification_uri: String,
    /// Total lifetime of the device code before expiration.
    pub expires_in: Duration,
    /// Minimum polling interval requested by Microsoft's identity endpoint.
    pub interval: Duration,
    /// Optional server-provided instruction text for the user.
    pub message: Option<String>,
}

impl fmt::Debug for DeviceCodeChallenge {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DeviceCodeChallenge")
            .field("device_code", &"<redacted>")
            .field("user_code", &self.user_code)
            .field("verification_uri", &self.verification_uri)
            .field("expires_in", &self.expires_in)
            .field("interval", &self.interval)
            .field("has_message", &self.message.is_some())
            .finish()
    }
}

impl DeviceCodeChallenge {
    /// Returns the secret `device_code` used when polling `/oauth2/v2.0/token`.
    pub fn device_code(&self) -> &SecretString {
        &self.device_code
    }

    /// Formats a clean human-readable instruction message for headless CLI users.
    pub fn display_instructions(&self) -> String {
        if let Some(msg) = self
            .message
            .as_deref()
            .map(str::trim)
            .filter(|m| !m.is_empty())
        {
            msg.to_owned()
        } else {
            format!(
                "To sign in, open {} in a browser and enter the code: {}",
                self.verification_uri, self.user_code
            )
        }
    }
}

#[derive(Deserialize)]
pub(crate) struct RawDeviceCodeResponse {
    device_code: String,
    user_code: String,
    #[serde(alias = "verification_url")]
    verification_uri: String,
    expires_in: u64,
    #[serde(default)]
    interval: Option<u64>,
    #[serde(default)]
    message: Option<String>,
}

impl Drop for RawDeviceCodeResponse {
    fn drop(&mut self) {
        self.device_code.zeroize();
    }
}

impl RawDeviceCodeResponse {
    pub(crate) fn into_challenge(self) -> Result<DeviceCodeChallenge, &'static str> {
        if self.device_code.trim().is_empty() {
            return Err("devicecode response omitted device_code");
        }
        if self.user_code.trim().is_empty() {
            return Err("devicecode response omitted user_code");
        }
        if self.verification_uri.trim().is_empty() {
            return Err("devicecode response omitted verification_uri");
        }
        if self.expires_in == 0 {
            return Err("devicecode response reported zero expires_in");
        }
        let interval = match self.interval {
            Some(secs) if secs > 0 => Duration::from_secs(secs),
            _ => DEFAULT_DEVICE_POLL_INTERVAL,
        };
        Ok(DeviceCodeChallenge {
            device_code: SecretString::from(self.device_code.as_str()),
            user_code: self.user_code.clone(),
            verification_uri: self.verification_uri.clone(),
            expires_in: Duration::from_secs(self.expires_in),
            interval,
            message: self.message.clone(),
        })
    }
}

#[cfg(test)]
mod tests {
    use secrecy::ExposeSecret;

    use super::*;

    #[test]
    fn device_code_challenge_redacts_secret_device_code_in_debug() {
        let raw: RawDeviceCodeResponse = serde_json::from_str(
            r#"{
                "device_code": "SECRET_DEVICE_CODE_XYZ999",
                "user_code": "WXYZ-1234",
                "verification_uri": "https://microsoft.com/devicelogin",
                "expires_in": 900,
                "interval": 5,
                "message": "Go to https://microsoft.com/devicelogin and enter WXYZ-1234."
            }"#,
        )
        .expect("parse raw device code");

        let challenge = raw.into_challenge().expect("valid challenge");
        assert_eq!(
            challenge.device_code().expose_secret(),
            "SECRET_DEVICE_CODE_XYZ999"
        );
        assert_eq!(challenge.user_code, "WXYZ-1234");
        assert_eq!(challenge.interval, Duration::from_secs(5));

        let dbg = format!("{challenge:?}");
        assert!(!dbg.contains("SECRET_DEVICE_CODE_XYZ999"));
        assert!(dbg.contains("<redacted>"));
        assert!(dbg.contains("WXYZ-1234"));
    }
}
