//! Deserialization helpers that bound memory while an SBOM is read.
//!
//! Lists from the document are never collected whole: component lists are
//! streamed into the [`Builder`] (see the format readers), lists of
//! references are counted against the limits as they are read, and short
//! per-component lists keep at most a fixed number of entries.

use std::fmt;
use std::marker::PhantomData;

use serde::Deserialize;
use serde::de::{self, DeserializeSeed, Deserializer, IgnoredAny, MapAccess, SeqAccess, Visitor};

use super::read::{Builder, entry_cost};

/// Reads `null` as the default value and anything else with the seed `S`,
/// which reads an array or an object.
pub(super) struct OrNull<S>(pub S);

impl<'de, S> DeserializeSeed<'de> for OrNull<S>
where
    S: DeserializeSeed<'de>,
    S::Value: Default,
{
    type Value = S::Value;

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<S::Value, D::Error> {
        deserializer.deserialize_option(self)
    }
}

impl<'de, S> Visitor<'de> for OrNull<S>
where
    S: DeserializeSeed<'de>,
    S::Value: Default,
{
    type Value = S::Value;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("an array, an object or null")
    }

    fn visit_unit<E: de::Error>(self) -> Result<S::Value, E> {
        Ok(S::Value::default())
    }

    fn visit_none<E: de::Error>(self) -> Result<S::Value, E> {
        Ok(S::Value::default())
    }

    fn visit_some<D: Deserializer<'de>>(self, deserializer: D) -> Result<S::Value, D::Error> {
        self.0.deserialize(deserializer)
    }
}

/// Fields already seen in an object, to reject repeated keys as derived
/// `Deserialize` implementations do. `names[i]` is the name of field `i`.
#[derive(Default)]
pub(super) struct SeenFields(u64);

impl SeenFields {
    pub fn check<E: de::Error>(&mut self, index: usize, names: &[&'static str]) -> Result<(), E> {
        let bit = 1u64 << (index % 64);
        if self.0 & bit != 0 {
            return Err(E::duplicate_field(names.get(index).copied().unwrap_or("?")));
        }
        self.0 |= bit;
        Ok(())
    }
}

/// An array that keeps at most `max` entries; the value is the entries
/// kept and the number skipped. Wrap in [`OrNull`].
pub(super) struct BoundedList<T> {
    max: usize,
    marker: PhantomData<T>,
}

impl<T> BoundedList<T> {
    pub fn new(max: usize) -> OrNull<Self> {
        OrNull(Self {
            max,
            marker: PhantomData,
        })
    }
}

impl<'de, T: Deserialize<'de>> DeserializeSeed<'de> for BoundedList<T> {
    type Value = (Vec<T>, usize);

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Self::Value, D::Error> {
        deserializer.deserialize_seq(self)
    }
}

impl<'de, T: Deserialize<'de>> Visitor<'de> for BoundedList<T> {
    type Value = (Vec<T>, usize);

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("an array")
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

/// An array of strings; each entry is counted with
/// [`Builder::count_reference`] as it is read. Entries are kept only if
/// `keep` is true; kept entries are charged to the memory budget with
/// [`Builder::retain`], and the caller releases them. Wrap in [`OrNull`].
pub(super) struct References<'b> {
    pub builder: &'b mut Builder,
    pub keep: bool,
}

impl<'de> DeserializeSeed<'de> for References<'_> {
    type Value = Vec<String>;

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Self::Value, D::Error> {
        deserializer.deserialize_seq(self)
    }
}

impl<'de> Visitor<'de> for References<'_> {
    type Value = Vec<String>;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("an array of strings")
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
        let mut out = Vec::new();
        if !self.keep {
            // Still only strings: validity must not depend on key order.
            while seq.next_element::<SkipString>()?.is_some() {
                self.builder.count_reference()?;
            }
            return Ok(out);
        }
        while let Some(item) = seq.next_element::<String>()? {
            self.builder.count_reference()?;
            self.builder.retain(entry_cost(&item))?;
            out.push(item);
        }
        Ok(out)
    }
}

/// A string that is checked but not stored.
struct SkipString;

impl<'de> Deserialize<'de> for SkipString {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_str(SkipString)
    }
}

impl Visitor<'_> for SkipString {
    type Value = SkipString;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a string")
    }

    fn visit_str<E: de::Error>(self, _: &str) -> Result<SkipString, E> {
        Ok(SkipString)
    }
}

/// Reads one object of a streamed list; see [`Each`].
pub(super) trait MapElement {
    /// Called before each element is read, for counting.
    fn before<E: de::Error>(&mut self) -> Result<(), E>;

    /// Reads the element.
    fn visit<'de, A: MapAccess<'de>>(&mut self, map: A) -> Result<(), A::Error>;
}

/// An array of objects, each read with `T` as it is parsed, without
/// collecting the array. Wrap in [`OrNull`].
pub(super) struct Each<'a, T>(pub &'a mut T);

impl<'de, T: MapElement> DeserializeSeed<'de> for Each<'_, T> {
    type Value = ();

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<(), D::Error> {
        deserializer.deserialize_seq(self)
    }
}

impl<'de, T: MapElement> Visitor<'de> for Each<'_, T> {
    type Value = ();

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("an array of objects")
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<(), A::Error> {
        while let Some(()) = seq.next_element_seed(Element(&mut *self.0))? {}
        Ok(())
    }
}

/// One element of [`Each`]. Also usable as the visitor of a single
/// object (then [`MapElement::before`] is not called).
pub(super) struct Element<'a, T>(pub &'a mut T);

impl<'de, T: MapElement> DeserializeSeed<'de> for Element<'_, T> {
    type Value = ();

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<(), D::Error> {
        self.0.before()?;
        deserializer.deserialize_map(self)
    }
}

impl<'de, T: MapElement> Visitor<'de> for Element<'_, T> {
    type Value = ();

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("an object")
    }

    fn visit_map<A: MapAccess<'de>>(self, map: A) -> Result<(), A::Error> {
        self.0.visit(map)
    }
}
