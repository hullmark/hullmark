//! Deserialization seeds that bound memory while an SBOM is read.
//!
//! Lists from the document are never collected whole: component lists are
//! streamed into the [`Builder`] (see the format readers), lists of
//! references are counted against the limits as they are read, and short
//! per-component lists keep at most a fixed number of entries.

use std::fmt;
use std::marker::PhantomData;

use serde::Deserialize;
use serde::de::{self, DeserializeSeed, Deserializer, IgnoredAny, SeqAccess, Visitor};

use super::read::Builder;
use crate::error::Error;

/// A list that may be `null` (read as empty) and keeps at most `max`
/// entries; the value is the entries kept and the number skipped.
pub(super) struct BoundedList<T> {
    max: usize,
    marker: PhantomData<T>,
}

impl<T> BoundedList<T> {
    pub fn new(max: usize) -> Self {
        Self {
            max,
            marker: PhantomData,
        }
    }
}

impl<'de, T: Deserialize<'de>> DeserializeSeed<'de> for BoundedList<T> {
    type Value = (Vec<T>, usize);

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Self::Value, D::Error> {
        deserializer.deserialize_option(self)
    }
}

impl<'de, T: Deserialize<'de>> Visitor<'de> for BoundedList<T> {
    type Value = (Vec<T>, usize);

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("an array or null")
    }

    fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
        Ok((Vec::new(), 0))
    }

    fn visit_none<E: de::Error>(self) -> Result<Self::Value, E> {
        Ok((Vec::new(), 0))
    }

    fn visit_some<D: Deserializer<'de>>(self, deserializer: D) -> Result<Self::Value, D::Error> {
        deserializer.deserialize_seq(self)
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
        let mut kept = Vec::new();
        let mut skipped = 0;
        loop {
            if kept.len() < self.max {
                match seq.next_element()? {
                    Some(item) => kept.push(item),
                    None => break,
                }
            } else {
                match seq.next_element::<IgnoredAny>()? {
                    Some(_) => skipped += 1,
                    None => break,
                }
            }
        }
        Ok((kept, skipped))
    }
}

/// A list of strings that may be `null`; each entry is counted with
/// [`Builder::count_reference`] as it is read. Entries are kept only if
/// `keep` is true, and then at most `max_components` of them: one
/// component cannot depend on more components than the limit allows.
pub(super) struct References<'b> {
    pub builder: &'b mut Builder,
    pub keep: bool,
}

impl<'de> DeserializeSeed<'de> for References<'_> {
    type Value = Vec<String>;

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Self::Value, D::Error> {
        deserializer.deserialize_option(self)
    }
}

impl<'de> Visitor<'de> for References<'_> {
    type Value = Vec<String>;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("an array of strings or null")
    }

    fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
        Ok(Vec::new())
    }

    fn visit_none<E: de::Error>(self) -> Result<Self::Value, E> {
        Ok(Vec::new())
    }

    fn visit_some<D: Deserializer<'de>>(self, deserializer: D) -> Result<Self::Value, D::Error> {
        deserializer.deserialize_seq(self)
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
        let mut out = Vec::new();
        if !self.keep {
            while seq.next_element::<IgnoredAny>()?.is_some() {
                self.builder.count_reference()?;
            }
            return Ok(out);
        }
        let max = self.builder.limits().max_components;
        while let Some(item) = seq.next_element()? {
            self.builder.count_reference()?;
            if out.len() >= max {
                return Err(self.builder.fail(Error::SbomTooLarge {
                    what: "dependencies of one component",
                    limit: max,
                }));
            }
            out.push(item);
        }
        Ok(out)
    }
}
