//! # Generic types, traits and methods for network interfaces
//! Find implementations in [`network_backend`]

mod connection;
mod signal_stream;

pub mod dbus_tokio {
    pub use super::connection::*;
    pub use super::signal_stream::SignalStream;
}

use crate::CaptivePortalError;
use serde::{Deserialize, Serialize};
use std::fmt;

/// A WiFi SSID
/// According to IEEE 802.11-2012 §6.3.11.2.2,
/// an SSID can be 0–32 octets with unspecified or UTF-8 encoding.
pub type SSID = String;

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct WifiConnection {
    pub ssid: SSID,
    /// The unique hardware address (MAC) of the access point
    pub hw: String,
    /// The WiFi security mode
    pub security: Security,
    /// Signal strength
    pub strength: u8,
    /// Frequency in MHz
    pub frequency: u32,
    /// True if this AP is spawned by the current device
    pub is_own: bool,
}

#[derive(Serialize, Debug, Copy, Clone)]
pub enum WifiConnectionEventType {
    Added,
    Removed,
}

impl fmt::Display for WifiConnectionEventType {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        fmt::Debug::fmt(self, f)
    }
}

#[derive(Serialize)]
pub struct WifiConnectionEvent {
    pub access_point: WifiConnection,
    pub event: WifiConnectionEventType,
}

#[derive(Serialize)]
pub struct WifiConnections(pub Vec<WifiConnection>);

/// Represents a connection state for a given network.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum ConnectionState {
    Unknown,
    Activating,
    Activated,
    Deactivating,
    Deactivated,
}

impl From<u32> for ConnectionState {
    fn from(state: u32) -> Self {
        match state {
            0 => ConnectionState::Unknown,
            1 => ConnectionState::Activating,
            2 => ConnectionState::Activated,
            3 => ConnectionState::Deactivating,
            4 => ConnectionState::Deactivated,
            _ => {
                warn!("Undefined connection state: {}", state);
                ConnectionState::Unknown
            }
        }
    }
}

/// The overall network manager state.
#[derive(Copy, Clone, Debug, PartialEq)]
pub enum NetworkManagerState {
    /// Networking state is unknown. This indicates a daemon error that makes it unable to reasonably assess the state.
    Unknown,
    /// Networking is not enabled, the system is being suspended or resumed from suspend.
    Asleep,
    /// There is no active network connection.
    Disconnected,
    /// Network connections are being cleaned up. The applications should tear down their network sessions.
    Disconnecting,
    /// A network connection is being started
    Connecting,
    /// There is only site-wide IPv4 and/or IPv6 connectivity. This means a default route is available,
    /// but the Internet connectivity check did not succeed.
    ///
    /// Network manager checks for connectivity on its own.
    /// The connman backend tries to perform a dns resolving and establish a tcp connection
    /// to prove connectivity.
    ConnectedLimited,
    /// There is global IPv4 and/or IPv6 Internet connectivity.
    /// This means the Internet connectivity check succeeded.
    Connected,
}

/// Represents an active connection (e.g., "known network" in iwd)
pub struct ActiveConnection {
    /// The D-Bus path to the underlying connection.
    pub connection_path: dbus::Path<'static>,
    /// The D-Bus path to the active connection.
    pub active_connection_path: dbus::Path<'static>,
    pub state: ConnectionState,
}

/// Supported encryption types for WiFi.
#[derive(
    Copy, Clone, Debug, PartialEq, Eq, Serialize, Deserialize
)]
#[serde(rename_all = "lowercase")]
pub enum Security {
    None,
    Owe,
    Wpa,
    Wpa2,
    Wpa3,
    Enterprise,
}

/// Validates WiFi credentials based on security mode requirements.
pub fn validate_credentials(
    passphrase: &Option<String>,
    identity: &Option<String>,
    mode: Security,
) -> Result<(), CaptivePortalError> {
    match mode {
        Security::None | Security::Owe => Ok(()),

        Security::Wpa | Security::Wpa2 => {
            let pass = passphrase
                .as_ref()
                .ok_or(CaptivePortalError::NoSharedKeyProvided)?;

            if pass.len() < 8 {
                return Err(CaptivePortalError::Generic(
                    "WPA/WPA2 PSK must be at least 8 characters".into(),
                ));
            }

            if pass.len() > 63 {
                return Err(CaptivePortalError::Generic(
                    "WPA/WPA2 PSK must be at most 63 characters".into(),
                ));
            }

            Ok(())
        }

        Security::Wpa3 => {
            let pass = passphrase
                .as_ref()
                .ok_or(CaptivePortalError::NoSharedKeyProvided)?;

            if pass.is_empty() {
                return Err(CaptivePortalError::Generic(
                    "WPA3 SAE PSK cannot be empty".into(),
                ));
            }

            Ok(())
        }

        Security::Enterprise => {
            identity
                .as_ref()
                .ok_or(CaptivePortalError::NoSharedKeyProvided)?;
            let pass = passphrase
                .as_ref()
                .ok_or(CaptivePortalError::NoSharedKeyProvided)?;

            if pass.is_empty() {
                return Err(CaptivePortalError::Generic(
                    "Enterprise passphrase cannot be empty".into(),
                ));
            }

            Ok(())
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum PassphraseType {
    Psk,
    Sae,
}

/// Different encryption mechanisms require different sets of credentials.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "lowercase")]
pub enum AccessPointCredentials {
    None,
    Passphrase { kind: PassphraseType, passphrase: String },
    Enterprise { identity: String, passphrase: String },
}

/// Validates and converts credentials into `AccessPointCredentials`.
pub fn validated_credentials_from_data(
    passphrase: Option<String>,
    identity: Option<String>,
    mode: Security,
) -> Result<AccessPointCredentials, CaptivePortalError> {
    // Validate credentials first
    validate_credentials(&passphrase, &identity, mode)?;

    match mode {
        Security::Enterprise => Ok(AccessPointCredentials::Enterprise {
            identity: identity.ok_or(CaptivePortalError::NoSharedKeyProvided)?,
            passphrase: passphrase.ok_or(CaptivePortalError::NoSharedKeyProvided)?,
        }),
        Security::Wpa | Security::Wpa2 | Security::Wpa3 => {
            let kind = if mode == Security::Wpa3 {
                PassphraseType::Sae
            } else {
                PassphraseType::Psk
            };

            Ok(AccessPointCredentials::Passphrase {
                passphrase: passphrase.ok_or(CaptivePortalError::NoSharedKeyProvided)?,
                kind,
            })
        }
        Security::None | Security::Owe => Ok(AccessPointCredentials::None),
    }
}
