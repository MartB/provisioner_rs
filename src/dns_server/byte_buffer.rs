//! A byte buffer that deals with big/little endianness for us.
//!
//! The buffer is developed with safety in mind, not efficiency.
//! Each read checks towards the actual buffer size.
// https://github.com/EmilHernvall/dnsguide/blob/master/samples/sample4.rs

use std::io::Result;
use std::io::{Error, ErrorKind};

pub struct BytePacketBuffer {
    pub buf: [u8; 512],
    pub pos: usize,
    pub size: usize,
}

impl BytePacketBuffer {
    pub fn new() -> BytePacketBuffer {
        BytePacketBuffer {
            buf: [0; 512],
            pos: 0,
            size: 0,
        }
    }

    pub fn reset_for_write(&mut self) {
        self.size = self.buf.len();
        self.pos = 0;
    }

    pub fn set_size(&mut self, size: usize) -> Result<()> {
        if size > self.buf.len() {
            return Err(Error::new(ErrorKind::InvalidInput, "Size exceeds buffer capacity"));
        }
        self.size = size;
        self.pos = 0;
        Ok(())
    }

    pub fn pos(&self) -> usize {
        self.pos
    }

    pub fn step(&mut self, steps: usize) -> Result<()> {
        if self.pos + steps > self.size {
            return Err(Error::new(ErrorKind::InvalidInput, "Step would exceed buffer size"));
        }
        self.pos += steps;
        Ok(())
    }

    pub fn seek(&mut self, pos: usize) -> Result<()> {
        if pos > self.size {
            return Err(Error::new(ErrorKind::InvalidInput, "Seek position exceeds buffer size"));
        }
        self.pos = pos;
        Ok(())
    }

    pub fn read(&mut self) -> Result<u8> {
        if self.pos >= self.size {
            return Err(Error::new(ErrorKind::UnexpectedEof, "End of buffer"));
        }
        let res = self.buf[self.pos];
        self.pos += 1;
        Ok(res)
    }

    pub fn get(&self, pos: usize) -> Result<u8> {
        if pos >= self.size {
            return Err(Error::new(ErrorKind::InvalidInput, "Position exceeds buffer size"));
        }
        Ok(self.buf[pos])
    }

    pub fn get_range(&self, start: usize, len: usize) -> Result<&[u8]> {
        let end = start.checked_add(len)
            .ok_or_else(|| Error::new(ErrorKind::InvalidInput, "Range overflow"))?;
        
        if end > self.size {
            return Err(Error::new(ErrorKind::InvalidInput, "Range exceeds buffer size"));
        }
        Ok(&self.buf[start..end])
    }

    pub fn read_u16(&mut self) -> Result<u16> {
        let res = ((self.read()? as u16) << 8) | (self.read()? as u16);
        Ok(res)
    }

    pub fn read_u32(&mut self) -> Result<u32> {
        let res = ((self.read()? as u32) << 24)
            | ((self.read()? as u32) << 16)
            | ((self.read()? as u32) << 8)
            | (self.read()? as u32);
        Ok(res)
    }

    pub fn read_qname(&mut self, outstr: &mut String) -> Result<()> {
        let mut pos = self.pos();
        let mut jumped = false;
        let max_jumps = 5; // Prevent infinite loops from malformed packets
        let mut jump_count = 0;

        let mut delim = "";
        loop {
            if pos >= self.size {
                return Err(Error::new(ErrorKind::InvalidInput, "QNAME parsing exceeded buffer"));
            }

            let len = self.get(pos)?;

            // A two byte sequence, where the two highest bits of the first byte are
            // set, represents an offset relative to the start of the buffer. We
            // handle this by jumping to the offset, setting a flag to indicate
            // that we shouldn't update the shared buffer position once done.
            if (len & 0xC0) == 0xC0 {
                // Prevent infinite jump loops
                jump_count += 1;
                if jump_count > max_jumps {
                    return Err(Error::new(ErrorKind::InvalidInput, "Too many QNAME jumps"));
                }

                // When a jump is performed, we only modify the shared buffer
                // position once, and avoid making the change later on.
                if !jumped {
                    self.seek(pos + 2)?;
                }

                if pos + 1 >= self.size {
                    return Err(Error::new(ErrorKind::InvalidInput, "Jump offset incomplete"));
                }

                let b2 = self.get(pos + 1)? as u16;
                let offset = (((len as u16) ^ 0xC0) << 8) | b2;
                pos = offset as usize;
                
                // Validate jump target
                if pos >= self.size {
                    return Err(Error::new(ErrorKind::InvalidInput, "Jump offset out of bounds"));
                }
                
                jumped = true;
                continue;
            }

            pos += 1;

            // Names are terminated by an empty label of length 0
            if len == 0 {
                break;
            }

            // DNS labels are limited to 63 characters
            if len > 63 {
                return Err(Error::new(ErrorKind::InvalidInput, "Label length exceeds 63"));
            }

            outstr.push_str(delim);

            let str_buffer = self.get_range(pos, len as usize)?;
            outstr.push_str(&String::from_utf8_lossy(str_buffer).to_lowercase());

            delim = ".";

            pos += len as usize;
        }

        if !jumped {
            self.seek(pos)?;
        }

        Ok(())
    }

    pub fn write(&mut self, val: u8) -> Result<()> {
        if self.pos >= self.size {
            return Err(Error::new(ErrorKind::WriteZero, "End of buffer"));
        }
        self.buf[self.pos] = val;
        self.pos += 1;
        Ok(())
    }

    pub fn write_u8(&mut self, val: u8) -> Result<()> {
        self.write(val)
    }

    pub fn write_u16(&mut self, val: u16) -> Result<()> {
        self.write((val >> 8) as u8)?;
        self.write((val & 0xFF) as u8)?;
        Ok(())
    }

    pub fn write_u32(&mut self, val: u32) -> Result<()> {
        self.write(((val >> 24) & 0xFF) as u8)?;
        self.write(((val >> 16) & 0xFF) as u8)?;
        self.write(((val >> 8) & 0xFF) as u8)?;
        self.write((val & 0xFF) as u8)?;
        Ok(())
    }

    pub fn write_qname(&mut self, qname: &str) -> Result<()> {
        let split_str = qname.split('.').collect::<Vec<&str>>();

        for label in split_str {
            let len = label.len();
            if len > 63 {
                return Err(Error::new(
                    ErrorKind::InvalidInput,
                    "Single label exceeds 63 characters of length",
                ));
            }

            self.write_u8(len as u8)?;
            for b in label.as_bytes() {
                self.write_u8(*b)?;
            }
        }

        self.write_u8(0)?;
        Ok(())
    }

    pub fn set(&mut self, pos: usize, val: u8) -> Result<()> {
        if pos >= self.buf.len() {
            return Err(Error::new(ErrorKind::InvalidInput, "Position exceeds buffer capacity"));
        }
        self.buf[pos] = val;
        Ok(())
    }

    pub fn set_u16(&mut self, pos: usize, val: u16) -> Result<()> {
        self.set(pos, (val >> 8) as u8)?;
        self.set(pos + 1, (val & 0xFF) as u8)?;
        Ok(())
    }
}

impl Default for BytePacketBuffer {
    fn default() -> Self {
        Self::new()
    }
}