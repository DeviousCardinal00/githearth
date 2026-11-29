//! Search the sorted object names in Git pack indexes without scanning packs.

use std::fs::File;
use std::io;
use std::os::unix::fs::FileExt;

pub(super) struct PackIndex {
    pub(super) name: String,
    pub(super) file: File,
    fanout_offset: u64,
    count: u64,
    hash_bytes: usize,
}

impl PackIndex {
    pub(super) fn open(name: String, file: File, hash_bytes: usize) -> io::Result<Self> {
        let mut header = [0; 8];
        file.read_exact_at(&mut header, 0)?;
        let fanout_offset = if &header[..4] == b"\xfftOc" {
            if header[4..] != [0, 0, 0, 2] {
                return Err(io::Error::other("unsupported pack index version"));
            }
            8
        } else if hash_bytes == 20 {
            // Version 1 has no magic and interleaves an offset with each ID.
            0
        } else {
            return Err(io::Error::other("invalid pack index header"));
        };
        let count = read_u32(&file, fanout_offset + 255 * 4)?;
        let stride = if fanout_offset == 0 {
            24
        } else {
            hash_bytes as u64
        };
        if file.metadata()?.len() < fanout_offset + 256 * 4 + count * stride {
            return Err(io::Error::other("truncated pack index"));
        }
        Ok(Self {
            name,
            file,
            fanout_offset,
            count,
            hash_bytes,
        })
    }

    pub(super) fn contains_prefix(&self, prefix: &str) -> io::Result<bool> {
        let mut key = [0; 32];
        for (index, digit) in prefix.bytes().enumerate() {
            let value = if digit.is_ascii_digit() {
                digit - b'0'
            } else {
                digit - b'a' + 10
            };
            key[index / 2] |= if index % 2 == 0 { value << 4 } else { value };
        }
        let first = u64::from(key[0]);
        let mut start = if first == 0 {
            0
        } else {
            read_u32(&self.file, self.fanout_offset + (first - 1) * 4)?
        };
        let end = read_u32(&self.file, self.fanout_offset + first * 4)?;
        if start > end || end > self.count {
            return Err(io::Error::other("invalid pack index fanout"));
        }

        let mut name = [0; 32];
        let mut high = end;
        while start < high {
            let middle = start + (high - start) / 2;
            self.read_name(middle, &mut name)?;
            if name < key {
                start = middle + 1;
            } else {
                high = middle;
            }
        }
        if start == end {
            return Ok(false);
        }
        self.read_name(start, &mut name)?;
        let whole = prefix.len() / 2;
        Ok(name[..whole] == key[..whole]
            && (prefix.len().is_multiple_of(2) || name[whole] & 0xf0 == key[whole]))
    }

    fn read_name(&self, entry: u64, name: &mut [u8; 32]) -> io::Result<()> {
        let offset = if self.fanout_offset == 0 {
            256 * 4 + entry * 24 + 4
        } else {
            self.fanout_offset + 256 * 4 + entry * self.hash_bytes as u64
        };
        self.file
            .read_exact_at(&mut name[..self.hash_bytes], offset)
    }
}

fn read_u32(file: &File, offset: u64) -> io::Result<u64> {
    let mut bytes = [0; 4];
    file.read_exact_at(&mut bytes, offset)?;
    Ok(u64::from(u32::from_be_bytes(bytes)))
}
