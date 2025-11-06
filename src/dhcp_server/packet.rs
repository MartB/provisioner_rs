use super::super::CaptivePortalError;
use super::options::*;

// Fixed magic cookie of this implementation
const COOKIE: [u8; 4] = [99, 130, 83, 99];

// From Client
const BOOT_REQUEST: u8 = 1;
// From Server
const BOOT_REPLY: u8 = 2;

const END: u8 = 255;
const PAD: u8 = 0;

// DHCP packet minimum sizes
const MIN_PACKET_SIZE: usize = 240; // Minimum before options
const MIN_BOOTP_SIZE: usize = 272;  // Minimum with padding

/// DHCP Packet Structure
pub struct Packet {
    pub reply: bool,
    // false = request, true = reply
    pub hops: u8,
    pub xid: [u8; 4],
    // Random identifier
    pub secs: u16,
    pub broadcast: bool,
    pub ciaddr: [u8; 4],
    pub yiaddr: [u8; 4],
    pub siaddr: [u8; 4],
    pub giaddr: [u8; 4],
    pub chaddr: [u8; 6],
    pub options: Vec<DhcpOption>,
}

/// Parses Packet from byte array
pub fn decode(p: &[u8]) -> Result<Packet, CaptivePortalError> {
    // Validate minimum packet size
    if p.len() < MIN_PACKET_SIZE {
        return Err(CaptivePortalError::DhcpError("Packet too short"));
    }

    // Validate magic cookie
    if p[236..240] != COOKIE {
        return Err(CaptivePortalError::DhcpError("Invalid Cookie"));
    }

    // Parse operation code
    let reply = match p[0] {
        BOOT_REPLY => true,
        BOOT_REQUEST => false,
        _ => return Err(CaptivePortalError::DhcpError("Invalid OpCode")),
    };

    // Validate hardware address type (should be 1 for Ethernet)
    if p[1] != 1 {
        return Err(CaptivePortalError::DhcpError("Unsupported hardware address type"));
    }

    // Validate hardware address length (should be 6 for Ethernet)
    if p[2] != 6 {
        return Err(CaptivePortalError::DhcpError("Invalid hardware address length"));
    }

    // Parse options
    let mut options = Vec::new();
    let mut i: usize = 240;
    
    while i < p.len() {
        let code = p[i];
        
        // Check for end marker
        if code == END {
            break;
        }
        
        // Skip padding
        if code == PAD {
            i += 1;
            continue;
        }
        
        // Ensure we can read the length byte
        if i + 1 >= p.len() {
            return Err(CaptivePortalError::DhcpError("Truncated option header"));
        }
        
        let opt_len = p[i + 1] as usize;
        let opt_end = i + 2 + opt_len;
        
        // Ensure the option data fits in the packet
        if opt_end > p.len() {
            return Err(CaptivePortalError::DhcpError("Option data exceeds packet length"));
        }
        
        // Sanity check: option length shouldn't be unreasonably large
        if opt_len > 255 {
            return Err(CaptivePortalError::DhcpError("Option length too large"));
        }
        
        options.push(DhcpOption {
            code,
            data: p[i + 2..opt_end].to_vec(),
        });
        
        i = opt_end;
    }

    Ok(Packet {
        reply,
        hops: p[3],
        secs: ((p[8] as u16) << 8) | (p[9] as u16),
        broadcast: (p[10] & 0x80) != 0,
        ciaddr: [p[12], p[13], p[14], p[15]],
        yiaddr: [p[16], p[17], p[18], p[19]],
        siaddr: [p[20], p[21], p[22], p[23]],
        giaddr: [p[24], p[25], p[26], p[27]],
        chaddr: [p[28], p[29], p[30], p[31], p[32], p[33]],
        xid: [p[4], p[5], p[6], p[7]],
        options,
    })
}

impl Packet {
    /// Extracts requested option payload from packet if available
    pub fn option(&self, code: u8) -> Option<Vec<u8>> {
        self.options
            .iter()
            .find(|opt| opt.code == code)
            .map(|opt| opt.data.clone())
    }

    /// Convenience function for extracting packet's message type.
    pub fn message_type(&self) -> Result<MessageType, CaptivePortalError> {
        if let Some(x) = self.option(DHCP_MESSAGE_TYPE) {
            if x.len() != 1 {
                Err(CaptivePortalError::DhcpError(
                    "Invalid length for DHCP MessageType",
                ))
            } else {
                MessageType::from(x[0])
            }
        } else {
            Err(CaptivePortalError::DhcpError(
                "Packet does not have MessageType option",
            ))
        }
    }

    /// Creates byte array DHCP packet
    pub fn encode<'c>(&self, p: &'c mut [u8]) -> Result<&'c [u8], CaptivePortalError> {
        // Calculate required size
        let options_size: usize = self.options.iter().map(|opt| 2 + opt.data.len()).sum();
        let total_size = 240 + options_size + 1; // +1 for END marker
        let padded_size = total_size.max(MIN_BOOTP_SIZE);

        if p.len() < padded_size {
            return Err(CaptivePortalError::DhcpError("Buffer too small for packet"));
        }

        // Build fixed header
        p[..12].copy_from_slice(&[
            if self.reply { BOOT_REPLY } else { BOOT_REQUEST },
            1,  // Hardware type: Ethernet
            6,  // Hardware address length
            self.hops,
            self.xid[0],
            self.xid[1],
            self.xid[2],
            self.xid[3],
            (self.secs >> 8) as u8,
            (self.secs & 0xFF) as u8,
            if self.broadcast { 0x80 } else { 0 },
            0,
        ]);
        
        p[12..16].copy_from_slice(&self.ciaddr);
        p[16..20].copy_from_slice(&self.yiaddr);
        p[20..24].copy_from_slice(&self.siaddr);
        p[24..28].copy_from_slice(&self.giaddr);
        p[28..34].copy_from_slice(&self.chaddr);
        
        // Zero out server name and boot filename (202 bytes)
        p[34..236].fill(0);
        
        // Magic cookie
        p[236..240].copy_from_slice(&COOKIE);

        // Encode options
        let mut length: usize = 240;
        for option in &self.options {
            if option.data.len() > 255 {
                return Err(CaptivePortalError::DhcpError("Option data too large"));
            }
            
            if length + 2 + option.data.len() > p.len() {
                return Err(CaptivePortalError::DhcpError("Buffer overflow during encoding"));
            }
            
            p[length] = option.code;
            p[length + 1] = option.data.len() as u8;
            p[length + 2..length + 2 + option.data.len()].copy_from_slice(&option.data);
            length += 2 + option.data.len();
        }
        
        // Add END marker
        p[length] = END;
        length += 1;
        
        // Pad to minimum size if necessary
        if length < MIN_BOOTP_SIZE {
            p[length..MIN_BOOTP_SIZE].fill(PAD);
            length = MIN_BOOTP_SIZE;
        }
        
        Ok(&p[..length])
    }
}