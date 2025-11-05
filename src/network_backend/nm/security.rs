//! Security related types and bit fields are declared in this module.
//!
//! This contains implementation specific bits only.

use super::NM_BUSNAME;
use dbus::nonblock;
use dbus::nonblock::SyncConnection;
//use serde::{Deserialize, Serialize};
use crate::Security;
use bitflags::bitflags;
use std::sync::Arc;
use std::time::Duration;

// Flags are taken from https://github.com/NetworkManager/NetworkManager/blob/5f85b55f7f27b9daa5e60d0044877637b8d7a86d/src/libnm-core-public/nm-dbus-interface.h#L420

/// NM80211ApFlags:
/// - NM_802_11_AP_FLAGS_NONE: access point has no special capabilities
/// - NM_802_11_AP_FLAGS_PRIVACY: access point requires authentication and
///   encryption (usually means WEP)
/// - NM_802_11_AP_FLAGS_WPS: access point supports some WPS method
/// - NM_802_11_AP_FLAGS_WPS_PBC: access point supports push-button WPS
/// - NM_802_11_AP_FLAGS_WPS_PIN: access point supports PIN-based WPS
///
/// 802.11 access point flags.
bitflags! {
    pub struct NM80211ApFlags: u32 {
        const AP_FLAGS_NONE    = 0x00000000;
        const AP_FLAGS_PRIVACY = 0x00000001;
        const AP_FLAGS_WPS     = 0x00000002;
        const AP_FLAGS_WPS_PBC = 0x00000004;
        const AP_FLAGS_WPS_PIN = 0x00000008;
    }
}

/// NM80211ApSecurityFlags:
/// - NM_802_11_AP_SEC_NONE: the access point has no special security requirements
/// - NM_802_11_AP_SEC_PAIR_WEP40: 40/64-bit WEP is supported for
///   pairwise/unicast encryption
/// - NM_802_11_AP_SEC_PAIR_WEP104: 104/128-bit WEP is supported for
///   pairwise/unicast encryption
/// - NM_802_11_AP_SEC_PAIR_TKIP: TKIP is supported for pairwise/unicast encryption
/// - NM_802_11_AP_SEC_PAIR_CCMP: AES/CCMP is supported for pairwise/unicast encryption
/// - NM_802_11_AP_SEC_GROUP_WEP40: 40/64-bit WEP is supported for group/broadcast
///   encryption
/// - NM_802_11_AP_SEC_GROUP_WEP104: 104/128-bit WEP is supported for
///   group/broadcast encryption
/// - NM_802_11_AP_SEC_GROUP_TKIP: TKIP is supported for group/broadcast encryption
/// - NM_802_11_AP_SEC_GROUP_CCMP: AES/CCMP is supported for group/broadcast
///   encryption
/// - NM_802_11_AP_SEC_KEY_MGMT_PSK: WPA/RSN Pre-Shared Key encryption is
///   supported
/// - NM_802_11_AP_SEC_KEY_MGMT_802_1X: 802.1x authentication and key management
///   is supported
/// - NM_802_11_AP_SEC_KEY_MGMT_SAE: WPA/RSN Simultaneous Authentication of Equals is
///   supported
/// - NM_802_11_AP_SEC_KEY_MGMT_OWE: WPA/RSN Opportunistic Wireless Encryption is
///   supported
/// - NM_802_11_AP_SEC_KEY_MGMT_OWE_TM: WPA/RSN Opportunistic Wireless Encryption
///   transition mode is supported. Since: 1.26.
/// - NM_802_11_AP_SEC_KEY_MGMT_EAP_SUITE_B_192: WPA3 Enterprise Suite-B 192 bit mode
///   is supported. Since: 1.30.
///
/// 802.11 access point security and authentication flags. These flags describe
/// the current security requirements of an access point as determined from the
/// access point's beacon.
bitflags! {
    pub struct NM80211ApSecurityFlags: u32 {
        const AP_SEC_NONE                     = 0x00000000;
        const AP_SEC_PAIR_WEP40               = 0x00000001;
        const AP_SEC_PAIR_WEP104              = 0x00000002;
        const AP_SEC_PAIR_TKIP                = 0x00000004;
        const AP_SEC_PAIR_CCMP                = 0x00000008;
        const AP_SEC_GROUP_WEP40              = 0x00000010;
        const AP_SEC_GROUP_WEP104             = 0x00000020;
        const AP_SEC_GROUP_TKIP               = 0x00000040;
        const AP_SEC_GROUP_CCMP               = 0x00000080;
        const AP_SEC_KEY_MGMT_PSK             = 0x00000100;
        const AP_SEC_KEY_MGMT_802_1X          = 0x00000200;
        const AP_SEC_KEY_MGMT_SAE             = 0x00000400;
        const AP_SEC_KEY_MGMT_OWE             = 0x00000800;
        const AP_SEC_KEY_MGMT_OWE_TM          = 0x00001000;
        const AP_SEC_KEY_MGMT_EAP_SUITE_B_192 = 0x00002000;
    }
}

/// Returns the strongest supported encryption mode of a D-Bus access point path. The encryption mode depends on
/// several flags, so it is encapsulated into its own function.
pub(crate) async fn get_access_point_security(
    conn: Arc<SyncConnection>,
    ap_path: &dbus::Path<'_>,
) -> Result<Security, super::CaptivePortalError> {
    use super::access_point::AccessPoint;

    // Create a D-Bus proxy for the access point
    let access_point_data = nonblock::Proxy::new(NM_BUSNAME, ap_path, Duration::from_secs(5), conn.clone());

    // Read the flags as u32 and convert into our bitflags
    let flags = NM80211ApFlags::from_bits_truncate(access_point_data.flags().await?);
    let wpa_flags = NM80211ApSecurityFlags::from_bits_truncate(access_point_data.wpa_flags().await?);
    let rsn_flags = NM80211ApSecurityFlags::from_bits_truncate(access_point_data.rsn_flags().await?);

    // Enterprise mode (802.1X) takes precedence
    if wpa_flags.contains(NM80211ApSecurityFlags::AP_SEC_KEY_MGMT_802_1X)
        || rsn_flags.contains(NM80211ApSecurityFlags::AP_SEC_KEY_MGMT_802_1X)
    {
        return Ok(Security::ENTERPRISE);
    }

    // Enhanced Open (OWE an OWE_TM)
    if rsn_flags
        .intersects(NM80211ApSecurityFlags::AP_SEC_KEY_MGMT_OWE | NM80211ApSecurityFlags::AP_SEC_KEY_MGMT_OWE_TM)
    {
        return Ok(Security::OWE);
    }

    // WPA3 detection (RSN SAE / OWE)
    if rsn_flags.contains(NM80211ApSecurityFlags::AP_SEC_KEY_MGMT_SAE) {
        return Ok(Security::WPA3);
    }

    // WPA2 detection (RSN flags)
    if !rsn_flags.is_empty() {
        return Ok(Security::WPA2);
    }

    // WPA detection (WPA flags)
    if !wpa_flags.is_empty() {
        return Ok(Security::WPA);
    }

    // WEP detection (privacy flag)
    if flags.contains(NM80211ApFlags::AP_FLAGS_PRIVACY) {
        return Ok(Security::WEP);
    }

    // No security
    Ok(Security::NONE)
}
