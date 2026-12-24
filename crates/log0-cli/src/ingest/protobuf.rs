// SPDX-FileCopyrightText: 2026 Fabrizio Salmi <https://github.com/fabriziosalmi>
// SPDX-License-Identifier: Apache-2.0

//! Reads the protobuf wire format. Loki and OTLP requests use a handful of messages, so they are
//! decoded by hand instead of generating code.

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Value<'a> {
    Varint(u64),
    Fixed64(u64),
    Fixed32(u32),
    Bytes(&'a [u8]),
}

impl<'a> Value<'a> {
    pub fn int(self) -> u64 {
        match self {
            Value::Varint(v) | Value::Fixed64(v) => v,
            Value::Fixed32(v) => v.into(),
            Value::Bytes(_) => 0,
        }
    }

    /// The content of a string, bytes, or message field.
    pub fn bytes(self) -> &'a [u8] {
        match self {
            Value::Bytes(b) => b,
            _ => &[],
        }
    }

    pub fn string(self) -> String {
        String::from_utf8_lossy(self.bytes()).into_owned()
    }
}

/// Calls `on_field` with the number and value of each field of a message.
pub fn read_message<'a>(
    mut data: &'a [u8],
    mut on_field: impl FnMut(u64, Value<'a>) -> Result<(), String>,
) -> Result<(), String> {
    while !data.is_empty() {
        let (field, value) = read_field(&mut data).ok_or("malformed protobuf")?;
        on_field(field, value)?;
    }
    Ok(())
}

fn read_field<'a>(data: &mut &'a [u8]) -> Option<(u64, Value<'a>)> {
    let key = read_varint(data)?;
    let value = match key & 7 {
        0 => Value::Varint(read_varint(data)?),
        1 => Value::Fixed64(u64::from_le_bytes(take(data, 8)?.try_into().ok()?)),
        2 => {
            let len = usize::try_from(read_varint(data)?).ok()?;
            Value::Bytes(take(data, len)?)
        }
        5 => Value::Fixed32(u32::from_le_bytes(take(data, 4)?.try_into().ok()?)),
        _ => return None,
    };
    Some((key >> 3, value))
}

fn take<'a>(data: &mut &'a [u8], n: usize) -> Option<&'a [u8]> {
    let (head, tail) = data.split_at_checked(n)?;
    *data = tail;
    Some(head)
}

fn read_varint(data: &mut &[u8]) -> Option<u64> {
    let mut out = 0u64;
    for shift in (0..64).step_by(7) {
        let byte = take(data, 1)?[0];
        out |= u64::from(byte & 0x7f) << shift;
        if byte & 0x80 == 0 {
            return Some(out);
        }
    }
    None
}

/// Encoder for tests.
#[cfg(test)]
pub mod encode {
    fn varint(mut v: u64) -> Vec<u8> {
        let mut out = Vec::new();
        while v >= 0x80 {
            out.push(v as u8 | 0x80);
            v >>= 7;
        }
        out.push(v as u8);
        out
    }

    pub fn int(field: u64, v: u64) -> Vec<u8> {
        [varint(field << 3), varint(v)].concat()
    }

    pub fn fixed64(field: u64, v: u64) -> Vec<u8> {
        [varint(field << 3 | 1), v.to_le_bytes().to_vec()].concat()
    }

    pub fn bytes(field: u64, v: &[u8]) -> Vec<u8> {
        [varint(field << 3 | 2), varint(v.len() as u64), v.to_vec()].concat()
    }

    pub fn message(field: u64, parts: &[Vec<u8>]) -> Vec<u8> {
        bytes(field, &parts.concat())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fields_and_malformed_input() {
        let msg = [
            encode::int(1, 300),
            encode::int(2, u64::MAX),
            encode::fixed64(3, 7),
            encode::bytes(16, b"abc"),
        ]
        .concat();
        let mut seen = Vec::new();
        let mut read = |data: &[u8]| {
            read_message(data, |f, v| {
                seen.push((f, v.int(), v.string()));
                Ok(())
            })
        };
        read(&msg).unwrap();
        let s = String::new;
        assert_eq!(
            seen,
            [
                (1, 300, s()),
                (2, u64::MAX, s()),
                (3, 7, s()),
                (16, 0, "abc".into())
            ]
        );
        // Never panics, and never accepts a field cut in half.
        for len in 0..msg.len() {
            let _ = read_message(&msg[..len], |_, _| Ok(()));
        }
        for bad in [
            &msg[..msg.len() - 1],
            &[0x0a, 0xff, 0xff],
            &[0x0b],
            &[0xff; 20],
        ] {
            assert!(read_message(bad, |_, _| Ok(())).is_err());
        }
    }
}
