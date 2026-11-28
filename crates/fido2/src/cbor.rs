//! Minimal CBOR (RFC 8949) for CTAP2: unsigned/negative integers, byte and
//! text strings, arrays, maps, booleans and null, definite lengths only.
//!
//! Encoding is canonical as CTAP2 requires: map keys sorted by the length of
//! their encoding first, then bytewise.

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Value {
    Int(i64),
    Bytes(Vec<u8>),
    Text(String),
    Array(Vec<Value>),
    Map(Vec<(Value, Value)>),
    Bool(bool),
    Null,
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
#[error("CBOR: {0}")]
pub struct CborError(pub &'static str);

fn head(out: &mut Vec<u8>, major: u8, v: u64) {
    let m = major << 5;
    match v {
        0..=23 => out.push(m | v as u8),
        24..=0xFF => out.extend_from_slice(&[m | 24, v as u8]),
        0x100..=0xFFFF => {
            out.push(m | 25);
            out.extend_from_slice(&(v as u16).to_be_bytes());
        }
        0x1_0000..=0xFFFF_FFFF => {
            out.push(m | 26);
            out.extend_from_slice(&(v as u32).to_be_bytes());
        }
        _ => {
            out.push(m | 27);
            out.extend_from_slice(&v.to_be_bytes());
        }
    }
}

impl Value {
    pub fn encode(&self) -> Vec<u8> {
        let mut o = Vec::new();
        self.encode_into(&mut o);
        o
    }

    fn encode_into(&self, o: &mut Vec<u8>) {
        match self {
            Value::Int(i) if *i >= 0 => head(o, 0, *i as u64),
            Value::Int(i) => head(o, 1, (-1 - *i) as u64),
            Value::Bytes(b) => {
                head(o, 2, b.len() as u64);
                o.extend_from_slice(b);
            }
            Value::Text(t) => {
                head(o, 3, t.len() as u64);
                o.extend_from_slice(t.as_bytes());
            }
            Value::Array(a) => {
                head(o, 4, a.len() as u64);
                for v in a {
                    v.encode_into(o);
                }
            }
            Value::Map(m) => {
                let mut entries: Vec<(Vec<u8>, &Value)> =
                    m.iter().map(|(k, v)| (k.encode(), v)).collect();
                entries.sort_by(|a, b| a.0.len().cmp(&b.0.len()).then_with(|| a.0.cmp(&b.0)));
                head(o, 5, entries.len() as u64);
                for (k, v) in entries {
                    o.extend_from_slice(&k);
                    v.encode_into(o);
                }
            }
            Value::Bool(false) => o.push(0xF4),
            Value::Bool(true) => o.push(0xF5),
            Value::Null => o.push(0xF6),
        }
    }

    /// Decode exactly one value; trailing bytes are an error.
    pub fn decode(b: &[u8]) -> Result<Value, CborError> {
        let mut r = Dec { b, depth: 0 };
        let v = r.value()?;
        if !r.b.is_empty() {
            return Err(CborError("trailing bytes"));
        }
        Ok(v)
    }

    /// Decode one value from the front of `b`, returning it and the rest
    /// (authenticator data has CBOR followed by more CBOR).
    pub fn decode_prefix(b: &[u8]) -> Result<(Value, &[u8]), CborError> {
        let mut r = Dec { b, depth: 0 };
        let v = r.value()?;
        Ok((v, r.b))
    }

    /// Map lookup by integer key.
    pub fn get(&self, key: i64) -> Option<&Value> {
        self.get_key(&Value::Int(key))
    }

    /// Map lookup by text key.
    pub fn get_text(&self, key: &str) -> Option<&Value> {
        self.get_key(&Value::Text(key.into()))
    }

    fn get_key(&self, key: &Value) -> Option<&Value> {
        match self {
            Value::Map(m) => m.iter().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }

    pub fn as_bytes(&self) -> Option<&[u8]> {
        match self {
            Value::Bytes(b) => Some(b),
            _ => None,
        }
    }

    pub fn as_int(&self) -> Option<i64> {
        match self {
            Value::Int(i) => Some(*i),
            _ => None,
        }
    }

    pub fn as_bool(&self) -> Option<bool> {
        match self {
            Value::Bool(b) => Some(*b),
            _ => None,
        }
    }

    pub fn as_array(&self) -> Option<&[Value]> {
        match self {
            Value::Array(a) => Some(a),
            _ => None,
        }
    }

    pub fn as_text(&self) -> Option<&str> {
        match self {
            Value::Text(t) => Some(t),
            _ => None,
        }
    }
}

/// Build a map from `(key, value)` pairs.
pub fn map(entries: Vec<(Value, Value)>) -> Value {
    Value::Map(entries)
}

pub fn text(s: &str) -> Value {
    Value::Text(s.to_string())
}

struct Dec<'a> {
    b: &'a [u8],
    depth: usize,
}

impl Dec<'_> {
    fn take(&mut self, n: usize) -> Result<&[u8], CborError> {
        if self.b.len() < n {
            return Err(CborError("truncated"));
        }
        let (a, rest) = self.b.split_at(n);
        self.b = rest;
        Ok(a)
    }

    fn arg(&mut self, info: u8) -> Result<u64, CborError> {
        Ok(match info {
            0..=23 => u64::from(info),
            24 => u64::from(self.take(1)?[0]),
            25 => u64::from(u16::from_be_bytes(self.take(2)?.try_into().unwrap())),
            26 => u64::from(u32::from_be_bytes(self.take(4)?.try_into().unwrap())),
            27 => u64::from_be_bytes(self.take(8)?.try_into().unwrap()),
            _ => return Err(CborError("indefinite lengths not supported")),
        })
    }

    fn len(&mut self, info: u8) -> Result<usize, CborError> {
        let n = self.arg(info)?;
        if n > self.b.len() as u64 * 2 + 16 {
            return Err(CborError("length out of range"));
        }
        Ok(n as usize)
    }

    fn value(&mut self) -> Result<Value, CborError> {
        self.depth += 1;
        if self.depth > 16 {
            return Err(CborError("nesting too deep"));
        }
        let ib = self.take(1)?[0];
        let (major, info) = (ib >> 5, ib & 0x1F);
        let v = match major {
            0 => {
                Value::Int(i64::try_from(self.arg(info)?).map_err(|_| CborError("int too large"))?)
            }
            1 => {
                let n = i64::try_from(self.arg(info)?).map_err(|_| CborError("int too large"))?;
                Value::Int(-1 - n)
            }
            2 => {
                let n = self.len(info)?;
                Value::Bytes(self.take(n)?.to_vec())
            }
            3 => {
                let n = self.len(info)?;
                Value::Text(
                    String::from_utf8(self.take(n)?.to_vec())
                        .map_err(|_| CborError("invalid UTF-8"))?,
                )
            }
            4 => {
                let n = self.len(info)?;
                let mut a = Vec::with_capacity(n.min(64));
                for _ in 0..n {
                    a.push(self.value()?);
                }
                Value::Array(a)
            }
            5 => {
                let n = self.len(info)?;
                let mut m = Vec::with_capacity(n.min(64));
                for _ in 0..n {
                    let k = self.value()?;
                    let v = self.value()?;
                    m.push((k, v));
                }
                Value::Map(m)
            }
            7 => match info {
                20 => Value::Bool(false),
                21 => Value::Bool(true),
                22 => Value::Null,
                _ => return Err(CborError("unsupported simple value / float")),
            },
            _ => return Err(CborError("unsupported major type (tag)")),
        };
        self.depth -= 1;
        Ok(v)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn h(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn rfc8949_examples() {
        let cases: Vec<(Value, &str)> = vec![
            (Value::Int(0), "00"),
            (Value::Int(23), "17"),
            (Value::Int(24), "1818"),
            (Value::Int(1000), "1903e8"),
            (Value::Int(1_000_000), "1a000f4240"),
            (Value::Int(-1), "20"),
            (Value::Int(-1000), "3903e7"),
            (Value::Bool(false), "f4"),
            (Value::Null, "f6"),
            (Value::Bytes(h("01020304")), "4401020304"),
            (text("IETF"), "6449455446"),
            (
                Value::Array(vec![Value::Int(1), Value::Int(2), Value::Int(3)]),
                "83010203",
            ),
            (
                map(vec![
                    (Value::Int(1), Value::Int(2)),
                    (Value::Int(3), Value::Int(4)),
                ]),
                "a201020304",
            ),
        ];
        for (v, enc) in cases {
            assert_eq!(v.encode(), h(enc), "{v:?}");
            assert_eq!(Value::decode(&h(enc)).unwrap(), v);
        }
    }

    #[test]
    fn canonical_key_order() {
        // CTAP2 canonical: shorter encodings first, then bytewise.
        let m = map(vec![
            (text("type"), Value::Int(1)),
            (text("id"), Value::Int(2)),
            (Value::Int(-1), Value::Int(3)),
            (Value::Int(1), Value::Int(4)),
        ]);
        let e = m.encode();
        // keys: 01, 20 (=-1), 62 6964 ("id"), 64 74797065 ("type")
        assert_eq!(e, h("a40104200362696402647479706501"));
        let d = Value::decode(&e).unwrap();
        assert_eq!(d.get_text("id"), Some(&Value::Int(2)));
        assert_eq!(d.get(-1), Some(&Value::Int(3)));
    }

    #[test]
    fn rejects_garbage() {
        assert!(Value::decode(&h("5f")).is_err()); // indefinite bytes
        assert!(Value::decode(&h("44010203")).is_err()); // truncated
        assert!(Value::decode(&h("0000")).is_err()); // trailing
        assert!(Value::decode(&h("fa3f800000")).is_err()); // float
    }
}
