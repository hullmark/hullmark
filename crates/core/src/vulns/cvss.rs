//! CVSS v3.0 and v3.1 base scores, computed with the formulas of the
//! FIRST specification: <https://www.first.org/cvss/v3.1/specification-document>
//! (section 7). CVSS v2 and v4 scores are not computed.

/// The base score of a CVSS v3.0 or v3.1 vector in tenths (`0` to `100`),
/// or `None` if `vector` is not a v3 vector with each of the eight base
/// metrics exactly once and valid values.
///
/// Temporal and environmental metrics may follow; they do not change the
/// base score, but unknown or repeated metric names make the vector
/// invalid. Both versions use the rounding of CVSS 3.1 (`Roundup`, section
/// 7.4), which avoids floating-point errors; CVSS 3.0 calculators round up
/// directly and may give 0.1 more in rare cases.
pub fn base_score_v3(vector: &str) -> Option<u8> {
    let metrics =
        (vector.strip_prefix("CVSS:3.1/")).or_else(|| vector.strip_prefix("CVSS:3.0/"))?;
    // AV, AC, PR, UI, S, C, I, A.
    let mut base: [Option<&str>; 8] = [None; 8];
    let mut other: Vec<&str> = Vec::new();
    for pair in metrics.split('/') {
        let (name, value) = pair.split_once(':')?;
        let slot = match name {
            "AV" => 0,
            "AC" => 1,
            "PR" => 2,
            "UI" => 3,
            "S" => 4,
            "C" => 5,
            "I" => 6,
            "A" => 7,
            "E" | "RL" | "RC" | "CR" | "IR" | "AR" | "MAV" | "MAC" | "MPR" | "MUI" | "MS"
            | "MC" | "MI" | "MA" => {
                if other.contains(&name) {
                    return None;
                }
                other.push(name);
                continue;
            }
            _ => return None,
        };
        let entry = base.get_mut(slot)?;
        if entry.replace(value).is_some() {
            return None;
        }
    }
    let [
        Some(av),
        Some(ac),
        Some(pr),
        Some(ui),
        Some(s),
        Some(c),
        Some(i),
        Some(a),
    ] = base
    else {
        return None;
    };
    let changed = match s {
        "U" => false,
        "C" => true,
        _ => return None,
    };
    let av = match av {
        "N" => 0.85,
        "A" => 0.62,
        "L" => 0.55,
        "P" => 0.2,
        _ => return None,
    };
    let ac = match ac {
        "L" => 0.77,
        "H" => 0.44,
        _ => return None,
    };
    let pr = match (pr, changed) {
        ("N", _) => 0.85,
        ("L", false) => 0.62,
        ("L", true) => 0.68,
        ("H", false) => 0.27,
        ("H", true) => 0.5,
        _ => return None,
    };
    let ui = match ui {
        "N" => 0.85,
        "R" => 0.62,
        _ => return None,
    };
    let cia = |v: &str| match v {
        "H" => Some(0.56),
        "L" => Some(0.22),
        "N" => Some(0.0),
        _ => None,
    };
    let iss = 1.0 - (1.0 - cia(c)?) * (1.0 - cia(i)?) * (1.0 - cia(a)?);
    let impact = if changed {
        7.52 * (iss - 0.029) - 3.25 * f64::powi(iss - 0.02, 15)
    } else {
        6.42 * iss
    };
    let exploitability = 8.22 * av * ac * pr * ui;
    if impact <= 0.0 {
        return Some(0);
    }
    let sum = if changed {
        1.08 * (impact + exploitability)
    } else {
        impact + exploitability
    };
    Some(roundup(sum.min(10.0)))
}

/// `Roundup` of CVSS 3.1 (Appendix A), in tenths: the smallest number of
/// tenths that is at least `x`, computed on integers.
fn roundup(x: f64) -> u8 {
    // `x` is between 0 and 10, so these conversions cannot overflow.
    #[allow(clippy::cast_possible_truncation)] // see above
    let int_input = (x * 100_000.0).round() as i64;
    let tenths = if int_input % 10_000 == 0 {
        int_input / 10_000
    } else {
        int_input / 10_000 + 1
    };
    u8::try_from(tenths.clamp(0, 100)).unwrap_or(100)
}

#[cfg(test)]
mod tests {
    use super::{base_score_v3, roundup};

    #[test]
    fn roundup_follows_the_specification() {
        // CVSS 3.1 Appendix A: 4.02 is 4.1, 4.00 is 4.0, and floating-point
        // noise below 1e-5 does not round up.
        assert_eq!(roundup(4.02), 41);
        assert_eq!(roundup(4.0), 40);
        assert_eq!(roundup(4.000_000_1), 40);
        assert_eq!(roundup(4.000_01), 41);
        assert_eq!(roundup(0.0), 0);
        assert_eq!(roundup(10.0), 100);
    }

    #[test]
    fn known_vectors() {
        // Scores as published by NVD and the FIRST calculator.
        for (vector, score) in [
            ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 98),
            ("CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H", 72),
            ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", 100),
            ("CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H", 99),
            ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L", 53),
            ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H", 75),
            ("CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", 78),
            ("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", 61),
            ("CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N", 59),
            ("CVSS:3.1/AV:P/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N", 16),
            ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N", 0),
            ("CVSS:3.0/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H", 88),
            ("CVSS:3.1/AV:A/AC:H/PR:L/UI:R/S:C/C:L/I:N/A:N", 26),
            ("CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:N/A:N", 43),
            // Order does not matter; temporal metrics are ignored.
            ("CVSS:3.1/A:H/I:H/C:H/S:U/UI:N/PR:N/AC:L/AV:N/E:P/RL:O", 98),
        ] {
            assert_eq!(base_score_v3(vector), Some(score), "{vector}");
        }
    }

    #[test]
    fn invalid_vectors() {
        for vector in [
            "",
            "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
            "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H",
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/A:L",
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:X/C:H/I:H/A:H",
            "CVSS:3.1/AV:Q/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/XX:Y",
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/E:P/E:H",
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/",
        ] {
            assert_eq!(base_score_v3(vector), None, "{vector}");
        }
    }
}
