//! A DNS Query and its encoding and decoding
use std::io::Result;
use super::byte_buffer::BytePacketBuffer;

#[derive(PartialEq, Eq, Debug, Clone, Hash, Copy)]
pub enum QueryType {
    UNKNOWN(u16),
    A,      // 1
    NS,     // 2
    CNAME,  // 5
    MX,     // 15
    AAAA,   // 28
}

#[derive(PartialEq, Eq, Debug, Clone, Hash, Copy)]
pub enum QueryClass {
    UNKNOWN(u16),
    IN,     // 1 - Internet
    CS,     // 2 - CSNET (obsolete)
    CH,     // 3 - CHAOS
    HS,     // 4 - Hesiod
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsQuery {
    pub name: String,
    pub qtype: QueryType,
    pub qclass: QueryClass,
}

impl QueryType {
    pub fn to_num(&self) -> u16 {
        match *self {
            QueryType::UNKNOWN(x) => x,
            QueryType::A => 1,
            QueryType::NS => 2,
            QueryType::CNAME => 5,
            QueryType::MX => 15,
            QueryType::AAAA => 28,
        }
    }

    pub fn from_num(num: u16) -> QueryType {
        match num {
            1 => QueryType::A,
            2 => QueryType::NS,
            5 => QueryType::CNAME,
            15 => QueryType::MX,
            28 => QueryType::AAAA,
            _ => QueryType::UNKNOWN(num),
        }
    }
}

impl QueryClass {
    pub fn to_num(&self) -> u16 {
        match *self {
            QueryClass::UNKNOWN(x) => x,
            QueryClass::IN => 1,
            QueryClass::CS => 2,
            QueryClass::CH => 3,
            QueryClass::HS => 4,
        }
    }

    pub fn from_num(num: u16) -> QueryClass {
        match num {
            1 => QueryClass::IN,
            2 => QueryClass::CS,
            3 => QueryClass::CH,
            4 => QueryClass::HS,
            _ => QueryClass::UNKNOWN(num),
        }
    }
}

impl DnsQuery {
    pub fn new(name: String, qtype: QueryType) -> DnsQuery {
        DnsQuery { 
            name, 
            qtype,
            qclass: QueryClass::IN, // Default to Internet class
        }
    }

    pub fn read(buffer: &mut BytePacketBuffer) -> Result<DnsQuery> {
        let mut name = String::new();
        buffer.read_qname(&mut name)?;
        let qtype = QueryType::from_num(buffer.read_u16()?);
        let qclass = QueryClass::from_num(buffer.read_u16()?);
        
        Ok(DnsQuery { name, qtype, qclass })
    }

    pub fn write(&self, buffer: &mut BytePacketBuffer) -> Result<()> {
        buffer.write_qname(&self.name)?;
        buffer.write_u16(self.qtype.to_num())?;
        buffer.write_u16(self.qclass.to_num())?;
        
        Ok(())
    }
}