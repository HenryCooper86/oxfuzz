//! Pure-Rust importers for common CAN capture/log formats.
//!
//! Each importer parses file *content* (a string the caller has already read)
//! into a normalized [`FrameRecord`] list; it never opens a file or an
//! interface. The normalized frames feed offline analysis, DBC decoding, and
//! corpus seeding, complementing the PCAP path that goes through the sidecar.
//!
//! Phase-1 formats: `SocketCAN` `candump -l`, Vector ASCII (`.asc`, classic
//! frames), CRTD (OVMS), and GVRET native CSV. CAN-FD lines in Vector ASC and
//! the binary BLF format are deferred (see the design doc); the importer surface
//! is shaped so they drop in without disturbing the others.
//!
//! Clean-room from each format's public documentation; no GPL parser source is
//! used. Parsers fail closed on a malformed data line and skip known non-frame
//! lines (headers, comments, blanks, error/statistic markers). Frames of a known
//! but unsupported kind are skipped and counted by [`skipped_frames`].

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Direction of a captured frame, when the source records it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Direction {
    /// Received frame.
    Rx,
    /// Transmitted frame.
    Tx,
}

/// Kind of a captured frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FrameKind {
    /// A normal data frame.
    Data,
    /// A remote-transmission-request frame (no data payload).
    Remote,
    /// An error frame.
    Error,
}

/// One normalized captured CAN frame.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FrameRecord {
    /// Timestamp in microseconds. Absolute epoch or relative depending on the
    /// source; importers do not reinterpret the source's time base beyond unit
    /// normalization.
    pub timestamp_micros: u64,
    /// Interface/bus/channel identifier, or empty when the source omits it.
    pub channel: String,
    /// Arbitration id with the 29-bit extended flag stripped.
    pub id: u32,
    /// Whether the frame is a 29-bit extended-id frame.
    pub extended: bool,
    /// Whether the frame is CAN-FD.
    pub fd: bool,
    /// Frame kind (data, remote, or error).
    pub kind: FrameKind,
    /// Data payload (empty for remote frames).
    pub data: Vec<u8>,
    /// Direction, when the source records it.
    pub direction: Option<Direction>,
}

/// Supported capture formats.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Format {
    /// `SocketCAN` `candump -l` log.
    Candump,
    /// Vector ASCII trace (`.asc`), classic frames.
    VectorAsc,
    /// CRTD (OVMS) log.
    Crtd,
    /// GVRET native CSV export.
    GvretCsv,
}

/// A capture-import error naming the offending line.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("malformed {format} capture on line {line}: {reason}")]
pub struct ImportError {
    /// Format being parsed.
    pub format: &'static str,
    /// 1-based source line number.
    pub line: usize,
    /// Human-readable reason.
    pub reason: String,
}

/// Parse capture text of the given format into normalized frames.
///
/// # Errors
/// Returns [`ImportError`] on the first malformed data line.
pub fn parse(format: Format, text: &str) -> Result<Vec<FrameRecord>, ImportError> {
    match format {
        Format::Candump => parse_candump(text),
        Format::VectorAsc => parse_asc(text),
        Format::Crtd => parse_crtd(text),
        Format::GvretCsv => parse_gvret_csv(text),
    }
}

/// Frames in `text` that this importer recognizes but does not import.
#[must_use]
pub fn skipped_frames(format: Format, text: &str) -> usize {
    match format {
        Format::VectorAsc => text
            .lines()
            .filter(|line| {
                let mut tokens = line.split_whitespace();
                tokens
                    .next()
                    .is_some_and(|token| token.parse::<f64>().is_ok())
                    && tokens
                        .next()
                        .is_some_and(|token| token.eq_ignore_ascii_case("canfd"))
            })
            .count(),
        Format::Candump | Format::Crtd | Format::GvretCsv => 0,
    }
}

/// Whether `id` fits the 11-bit or 29-bit arbitration field.
const fn id_fits(id: u32, extended: bool) -> bool {
    id <= if extended { 0x1FFF_FFFF } else { 0x7FF }
}

fn err(format: &'static str, line: usize, reason: &str) -> ImportError {
    ImportError {
        format,
        line,
        reason: reason.to_owned(),
    }
}

/// Parse a contiguous hex string (even length) into bytes.
fn hex_bytes(text: &str) -> Option<Vec<u8>> {
    let text = text.trim();
    if !text.len().is_multiple_of(2) {
        return None;
    }
    text.as_bytes()
        .chunks_exact(2)
        .map(|pair| {
            let high = hex_nibble(pair[0])?;
            let low = hex_nibble(pair[1])?;
            Some((high << 4) | low)
        })
        .collect()
}

fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

/// Convert `<secs>.<frac>` seconds text into microseconds.
fn seconds_to_micros(text: &str) -> Option<u64> {
    let (secs, frac) = text.split_once('.').unwrap_or((text, ""));
    let secs: u64 = secs.parse().ok()?;
    if !frac.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    // Normalize the fractional part to exactly six digits (microseconds).
    let mut micros_digits = frac.bytes().take(6).map(char::from).collect::<String>();
    while micros_digits.len() < 6 {
        micros_digits.push('0');
    }
    let micros: u64 = if micros_digits.is_empty() {
        0
    } else {
        micros_digits.parse().ok()?
    };
    secs.checked_mul(1_000_000)?.checked_add(micros)
}

/// Split a candump `id#data` frame body.
/// Payload sizes a CAN-FD frame can carry (the data length codes 0 to 15).
const CAN_FD_PAYLOAD_SIZES: [usize; 16] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 12, 16, 20, 24, 32, 48, 64];

fn parse_candump_frame(frame: &str) -> Option<(u32, bool, bool, FrameKind, Vec<u8>)> {
    let (id_str, rest) = frame.split_once('#')?;
    // candump writes exactly three digits for an 11-bit id and eight for a
    // 29-bit one; any other width leaves the frame format ambiguous.
    let extended = match id_str.len() {
        3 => false,
        8 => true,
        _ => return None,
    };
    let raw_id = u32::from_str_radix(id_str, 16).ok()?;
    let id = raw_id & 0x1FFF_FFFF;
    if !id_fits(id, extended) {
        return None;
    }

    if let Some(fd_rest) = rest.strip_prefix('#') {
        // CAN-FD: one flags nibble then the payload.
        hex_nibble(*fd_rest.as_bytes().first()?)?;
        let payload = fd_rest.get(1..)?;
        let data = hex_bytes(payload)?;
        if !CAN_FD_PAYLOAD_SIZES.contains(&data.len()) {
            return None;
        }
        return Some((id, extended, true, FrameKind::Data, data));
    }
    if let Some(remote) = rest.strip_prefix('R') {
        // Optional single DLC digit; no data bytes.
        let (length, raw_dlc) = split_raw_dlc(remote)?;
        let dlc = if length.is_empty() {
            0
        } else {
            length.parse::<u8>().ok()?
        };
        if dlc > 8 || (raw_dlc && dlc != 8) {
            return None;
        }
        return Some((id, extended, false, FrameKind::Remote, Vec::new()));
    }
    let kind = if extended && raw_id & 0x2000_0000 != 0 {
        FrameKind::Error
    } else {
        FrameKind::Data
    };
    let (payload, raw_dlc) = split_raw_dlc(rest)?;
    let data = hex_bytes(payload)?;
    if data.len() > 8 || (raw_dlc && data.len() != 8) {
        return None;
    }
    Some((id, extended, false, kind, data))
}

/// Split candump's `_<dlc>` suffix, the raw DLC (9 to F) of an eight-byte
/// classic frame, from `body`. `None` when the suffix is malformed.
fn split_raw_dlc(body: &str) -> Option<(&str, bool)> {
    match body.split_once('_') {
        None => Some((body, false)),
        Some((payload, dlc)) => match dlc.as_bytes() {
            [digit] if hex_nibble(*digit)? > 8 => Some((payload, true)),
            _ => None,
        },
    }
}

fn parse_candump(text: &str) -> Result<Vec<FrameRecord>, ImportError> {
    let mut out = Vec::new();
    for (index, raw) in text.lines().enumerate() {
        let line = raw.trim();
        if line.is_empty() {
            continue;
        }
        let line_no = index + 1;
        let tokens: Vec<&str> = line.split_whitespace().collect();
        if tokens.len() < 3 {
            return Err(err("candump", line_no, "expected `(ts) iface id#data`"));
        }
        let ts = tokens[0]
            .strip_prefix('(')
            .and_then(|t| t.strip_suffix(')'))
            .and_then(seconds_to_micros)
            .ok_or_else(|| err("candump", line_no, "invalid timestamp"))?;
        let (id, extended, fd, kind, data) = parse_candump_frame(tokens[2])
            .ok_or_else(|| err("candump", line_no, "invalid frame body"))?;
        out.push(FrameRecord {
            timestamp_micros: ts,
            channel: tokens[1].to_owned(),
            id,
            extended,
            fd,
            kind,
            data,
            direction: match tokens.get(3) {
                Some(&"R") => Some(Direction::Rx),
                Some(&"T") => Some(Direction::Tx),
                _ => None,
            },
        });
    }
    Ok(out)
}

fn parse_asc(text: &str) -> Result<Vec<FrameRecord>, ImportError> {
    let mut radix = 16_u32;
    // `timestamps relative` stamps each event with the time since the previous
    // one, so every event advances the clock, imported or not.
    let mut relative = false;
    let mut clock = 0_u64;
    let mut out = Vec::new();
    for (index, raw) in text.lines().enumerate() {
        let line = raw.trim();
        let line_no = index + 1;
        if line.is_empty() {
            continue;
        }
        let lower = line.to_ascii_lowercase();
        if lower.starts_with("base") {
            if lower.contains("dec") {
                radix = 10;
            }
            relative = lower.contains("relative");
            continue;
        }
        let tokens: Vec<&str> = line.split_whitespace().collect();
        // Data line: `<ts> <chan> <id[x]> <Rx|Tx> <d|r> <dlc> <data...>`.
        // A remote frame may omit the dlc.
        if tokens[0].parse::<f64>().is_err() {
            continue; // "date ...", "Begin ..." etc.
        }
        let stamp = seconds_to_micros(tokens[0]);
        if relative {
            clock = clock.saturating_add(stamp.unwrap_or(0));
        }
        if tokens.len() < 5 {
            continue; // non-frame event
        }
        // Skip CAN-FD (deferred), ErrorFrame, and statistics events.
        if tokens[1].eq_ignore_ascii_case("canfd") || tokens[2].eq_ignore_ascii_case("errorframe") {
            continue;
        }
        let direction = match tokens[3] {
            "Rx" => Some(Direction::Rx),
            "Tx" => Some(Direction::Tx),
            _ => continue, // not a classic data/remote frame line
        };
        let is_remote = tokens[4].eq_ignore_ascii_case("r");
        if tokens.len() == 5 && !is_remote && !tokens[4].eq_ignore_ascii_case("d") {
            continue; // not a data/remote frame line
        }
        let stamp = stamp.ok_or_else(|| err("vector-asc", line_no, "invalid timestamp"))?;
        let ts = if relative { clock } else { stamp };
        let (id_text, extended) = strip_extended_suffix(tokens[2]);
        let id = u32::from_str_radix(id_text, radix)
            .map_err(|_| err("vector-asc", line_no, "invalid id"))?;
        if !id_fits(id, extended) {
            return Err(err(
                "vector-asc",
                line_no,
                "id exceeds the declared frame format",
            ));
        }
        let dlc: usize = match tokens.get(5).map(|token| token.parse()) {
            Some(Ok(dlc)) => dlc,
            // Without a dlc the next token, if any, is `Length = ...`.
            None | Some(Err(_)) if is_remote => 0,
            None | Some(Err(_)) => return Err(err("vector-asc", line_no, "invalid dlc")),
        };
        if dlc > 8 {
            return Err(err("vector-asc", line_no, "classic CAN dlc exceeds 8"));
        }
        let (kind, data) = if is_remote {
            (FrameKind::Remote, Vec::new())
        } else {
            if tokens.len() < 6 + dlc {
                return Err(err(
                    "vector-asc",
                    line_no,
                    "fewer data bytes than declared dlc",
                ));
            }
            let mut bytes = Vec::with_capacity(dlc);
            for token in tokens.iter().skip(6).take(dlc) {
                bytes.push(
                    u8::from_str_radix(token, radix)
                        .map_err(|_| err("vector-asc", line_no, "invalid data byte"))?,
                );
            }
            (FrameKind::Data, bytes)
        };
        out.push(FrameRecord {
            timestamp_micros: ts,
            channel: tokens[1].to_owned(),
            id,
            extended,
            fd: false,
            kind,
            data,
            direction,
        });
    }
    Ok(out)
}

/// Strip a trailing `x`/`X` extended-id marker from a Vector ASC id token.
fn strip_extended_suffix(token: &str) -> (&str, bool) {
    token
        .strip_suffix(['x', 'X'])
        .map_or((token, false), |base| (base, true))
}

fn parse_crtd(text: &str) -> Result<Vec<FrameRecord>, ImportError> {
    let mut out = Vec::new();
    for (index, raw) in text.lines().enumerate() {
        let line = raw.trim();
        let line_no = index + 1;
        if line.is_empty() {
            continue;
        }
        let tokens: Vec<&str> = line.split_whitespace().collect();
        if tokens.len() < 2 {
            continue;
        }
        let ts = seconds_to_micros(tokens[0])
            .ok_or_else(|| err("crtd", line_no, "invalid timestamp"))?;
        // Type token: optional leading bus digits, then R/T, then 11/29.
        let type_token = tokens[1];
        let type_body = type_token.trim_start_matches(|c: char| c.is_ascii_digit());
        let bus = &type_token[..type_token.len() - type_body.len()];
        let direction = match type_body.chars().next() {
            Some('R') => Direction::Rx,
            Some('T') => Direction::Tx,
            _ => continue, // comment/command record (CXX, CER, ...) or unknown
        };
        let extended = type_body.ends_with("29");
        if !type_body.ends_with("11") && !extended {
            continue;
        }
        if tokens.len() < 3 {
            return Err(err("crtd", line_no, "missing arbitration id"));
        }
        let id =
            u32::from_str_radix(tokens[2], 16).map_err(|_| err("crtd", line_no, "invalid id"))?;
        if !id_fits(id, extended) {
            return Err(err("crtd", line_no, "id exceeds the declared frame format"));
        }
        let mut data = Vec::with_capacity(tokens.len().saturating_sub(3));
        for token in tokens.iter().skip(3) {
            data.push(
                u8::from_str_radix(token, 16)
                    .map_err(|_| err("crtd", line_no, "invalid data byte"))?,
            );
        }
        if data.len() > 8 {
            return Err(err("crtd", line_no, "classic CAN payload exceeds 8 bytes"));
        }
        out.push(FrameRecord {
            timestamp_micros: ts,
            channel: if bus.is_empty() {
                "1".to_owned()
            } else {
                bus.to_owned()
            },
            id,
            extended,
            fd: false,
            kind: FrameKind::Data,
            data,
            direction: Some(direction),
        });
    }
    Ok(out)
}

fn parse_gvret_csv(text: &str) -> Result<Vec<FrameRecord>, ImportError> {
    let mut out = Vec::new();
    for (index, raw) in text.lines().enumerate() {
        let line = raw.trim();
        let line_no = index + 1;
        if line.is_empty() {
            continue;
        }
        if line.starts_with("Time Stamp") {
            continue; // header row
        }
        let fields: Vec<&str> = line.split(',').map(str::trim).collect();
        if fields.len() < 5 {
            return Err(err("gvret-csv", line_no, "expected at least 5 columns"));
        }
        // Timestamp: integer microseconds by default, or seconds if it has a dot.
        let ts = if fields[0].contains('.') {
            seconds_to_micros(fields[0])
        } else {
            fields[0].parse::<u64>().ok()
        }
        .ok_or_else(|| err("gvret-csv", line_no, "invalid timestamp"))?;
        let extended = match fields[2].to_ascii_lowercase().as_str() {
            "true" | "1" => true,
            "false" | "0" => false,
            _ => return Err(err("gvret-csv", line_no, "invalid extended flag")),
        };
        let id = u32::from_str_radix(fields[1], 16)
            .map_err(|_| err("gvret-csv", line_no, "invalid id"))?;
        if !id_fits(id, extended) {
            return Err(err(
                "gvret-csv",
                line_no,
                "id exceeds the declared frame format",
            ));
        }
        // Current exports carry `Dir` between `Extended` and `Bus`; older ones
        // do not. A bus is numeric, so the row itself says which it is.
        let direction = match fields[3].to_ascii_lowercase().as_str() {
            "rx" => Some(Direction::Rx),
            "tx" => Some(Direction::Tx),
            _ => None,
        };
        let bus_column = if direction.is_some() { 4 } else { 3 };
        let data_column = bus_column + 2;
        if fields.len() < data_column {
            return Err(err("gvret-csv", line_no, "missing bus or length column"));
        }
        let channel = fields[bus_column].to_owned();
        let len: usize = fields[bus_column + 1]
            .parse()
            .map_err(|_| err("gvret-csv", line_no, "invalid length"))?;
        if len > 8 {
            return Err(err(
                "gvret-csv",
                line_no,
                "classic CAN payload exceeds 8 bytes",
            ));
        }
        if fields.len() < data_column.saturating_add(len) {
            return Err(err(
                "gvret-csv",
                line_no,
                "fewer data bytes than declared length",
            ));
        }
        let mut data = Vec::with_capacity(len);
        for field in fields.iter().skip(data_column).take(len) {
            if field.is_empty() {
                return Err(err("gvret-csv", line_no, "missing data byte"));
            }
            data.push(
                u8::from_str_radix(field, 16)
                    .map_err(|_| err("gvret-csv", line_no, "invalid data byte"))?,
            );
        }
        out.push(FrameRecord {
            timestamp_micros: ts,
            channel,
            id,
            extended,
            fd: false,
            kind: FrameKind::Data,
            data,
            direction,
        });
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn imports_candump_standard_extended_remote_and_fd() {
        let text = "\
(1633072800.123456) can0 123#DEADBEEF
(1633072800.234567) can0 18FEF100#0102030405060708
(1633072800.345678) can1 200#R8
(1633072800.567890) can0 123##11122334455667788\n";
        let frames = parse(Format::Candump, text).expect("valid candump");
        assert_eq!(frames.len(), 4);

        assert_eq!(frames[0].id, 0x123);
        assert!(!frames[0].extended);
        assert_eq!(frames[0].data, vec![0xDE, 0xAD, 0xBE, 0xEF]);
        assert_eq!(frames[0].timestamp_micros, 1_633_072_800_123_456);

        assert_eq!(frames[1].id, 0x18FE_F100 & 0x1FFF_FFFF);
        assert!(frames[1].extended);

        assert_eq!(frames[2].kind, FrameKind::Remote);
        assert!(frames[2].data.is_empty());
        assert_eq!(frames[2].channel, "can1");

        assert!(frames[3].fd);
        assert_eq!(
            frames[3].data,
            vec![0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88]
        );
    }

    #[test]
    fn candump_rejects_malformed_frame() {
        let text = "(1.0) can0 123#ZZ\n";
        assert!(parse(Format::Candump, text).is_err());
    }

    #[test]
    fn candump_rejects_non_ascii_hex_without_panicking() {
        let text = "(1.0) can0 123#AéB\n";
        assert!(parse(Format::Candump, text).is_err());
    }

    #[test]
    fn candump_rejects_trailing_timestamp_text() {
        let text = "(1.123456garbage) can0 123#00\n";
        assert!(parse(Format::Candump, text).is_err());
    }

    #[test]
    fn candump_enforces_classic_fd_and_remote_frame_limits() {
        assert!(parse(Format::Candump, "(1.0) can0 123#000102030405060708\n").is_err());
        assert!(parse(Format::Candump, "(1.0) can0 123##Z0011\n").is_err());
        assert!(parse(Format::Candump, "(1.0) can0 123#R9\n").is_err());
    }

    #[test]
    fn candump_rejects_impossible_fd_payload_sizes() {
        let line = |len: usize| format!("(1.0) can0 123##0{}\n", "AA".repeat(len));
        for len in (0..=8).chain([12, 16, 20, 24, 32, 48, 64]) {
            assert!(parse(Format::Candump, &line(len)).is_ok(), "length {len}");
        }
        for len in [9, 10, 11, 13, 15, 17, 25, 33, 49, 63, 65] {
            assert!(parse(Format::Candump, &line(len)).is_err(), "length {len}");
        }
    }

    #[test]
    fn imports_vector_asc_classic() {
        let text = "\
date Wed Sep 27 10:00:00.000 2017
base hex  timestamps absolute
Begin Triggerblock
0.123456 1 7DF Rx d 3 12 34 56
0.234000 1 18DB33F1x Tx d 2 02 10
0.240000 1 300 Rx r 8
0.250000 1 400 Rx ErrorFrame
End TriggerBlock\n";
        let frames = parse(Format::VectorAsc, text).expect("valid asc");
        assert_eq!(frames.len(), 3);
        assert_eq!(frames[0].id, 0x7DF);
        assert_eq!(frames[0].data, vec![0x12, 0x34, 0x56]);
        assert_eq!(frames[0].direction, Some(Direction::Rx));
        assert!(frames[1].extended);
        assert_eq!(frames[1].direction, Some(Direction::Tx));
        assert_eq!(frames[2].kind, FrameKind::Remote);
    }

    #[test]
    fn vector_asc_requires_the_declared_number_of_bytes() {
        let text = "base hex timestamps absolute\n0.1 1 123 Rx d 3 AA BB\n";
        assert!(parse(Format::VectorAsc, text).is_err());
    }

    #[test]
    fn vector_asc_rejects_ids_outside_the_declared_frame_format() {
        let standard = "base hex timestamps absolute\n0.1 1 FFF Rx d 1 AA\n";
        assert!(parse(Format::VectorAsc, standard).is_err());

        let extended = "base hex timestamps absolute\n0.1 1 20000000x Rx d 1 AA\n";
        assert!(parse(Format::VectorAsc, extended).is_err());
    }

    #[test]
    fn imports_crtd() {
        let text = "\
1542473901.020305 1R11 213 00 11 22 33
1542473901.030 2T29 18FEF100 AA BB
1542473901.040 CXX vehicle started\n";
        let frames = parse(Format::Crtd, text).expect("valid crtd");
        assert_eq!(frames.len(), 2);
        assert_eq!(frames[0].id, 0x213);
        assert_eq!(frames[0].channel, "1");
        assert_eq!(frames[0].direction, Some(Direction::Rx));
        assert_eq!(frames[0].data, vec![0x00, 0x11, 0x22, 0x33]);
        assert!(frames[1].extended);
        assert_eq!(frames[1].channel, "2");
        assert_eq!(frames[1].direction, Some(Direction::Tx));
    }

    #[test]
    fn crtd_rejects_oversized_classic_frames() {
        let text = "1.0 1R11 123 00 01 02 03 04 05 06 07 08\n";
        assert!(parse(Format::Crtd, text).is_err());
    }

    #[test]
    fn imports_gvret_csv() {
        let text = "\
Time Stamp,ID,Extended,Bus,LEN,D1,D2,D3,D4,D5,D6,D7,D8
166064000,0000021A,false,0,8,FE,36,12,FE,69,05,07,AD,
166064000,0000027A,false,0,7,30,30,0D,8C,09,15,00,00,\n";
        let frames = parse(Format::GvretCsv, text).expect("valid gvret csv");
        assert_eq!(frames.len(), 2);
        assert_eq!(frames[0].id, 0x21A);
        assert!(!frames[0].extended);
        assert_eq!(frames[0].channel, "0");
        assert_eq!(
            frames[0].data,
            vec![0xFE, 0x36, 0x12, 0xFE, 0x69, 0x05, 0x07, 0xAD]
        );
        assert_eq!(frames[1].data.len(), 7);
    }

    #[test]
    fn gvret_requires_the_declared_number_of_bytes() {
        let text = "Time Stamp,ID,Extended,Bus,LEN,D1,D2,D3\n1,123,false,0,3,AA,BB\n";
        assert!(parse(Format::GvretCsv, text).is_err());
    }

    #[test]
    fn gvret_rejects_invalid_flags_lengths_and_ids() {
        assert!(parse(Format::GvretCsv, "1,123,maybe,0,1,AA\n").is_err());
        assert!(parse(
            Format::GvretCsv,
            "1,123,false,0,9,00,01,02,03,04,05,06,07,08\n"
        )
        .is_err());
        assert!(parse(Format::GvretCsv, "1,FFF,false,0,1,AA\n").is_err());
        assert!(parse(Format::GvretCsv, "1,20000000,true,0,1,AA\n").is_err());
    }

    #[test]
    fn seconds_to_micros_normalizes_fraction_width() {
        assert_eq!(seconds_to_micros("5.5"), Some(5_500_000));
        assert_eq!(seconds_to_micros("5.000123"), Some(5_000_123));
        assert_eq!(seconds_to_micros("5"), Some(5_000_000));
    }

    #[test]
    fn gvret_csv_with_a_direction_column_keeps_its_payload() {
        // Current SavvyCAN exports carry `Dir` before `Bus`; reading the row at
        // the older offsets took Bus for LEN and returned no data at all.
        let text = "\
Time Stamp,ID,Extended,Dir,Bus,LEN,D1,D2,D3,D4,D5,D6,D7,D8
166064000,000000C9,false,Rx,0,4,80,21,C0,07,
166065000,18DAF110,true,Tx,1,3,02,3E,00,\n";
        let frames = parse(Format::GvretCsv, text).expect("valid gvret csv");
        assert_eq!(frames[0].data, vec![0x80, 0x21, 0xC0, 0x07]);
        assert_eq!(frames[0].channel, "0");
        assert_eq!(frames[0].direction, Some(Direction::Rx));
        assert_eq!(frames[1].data, vec![0x02, 0x3E, 0x00]);
        assert_eq!(frames[1].channel, "1");
        assert_eq!(frames[1].direction, Some(Direction::Tx));
    }

    #[test]
    fn vector_asc_relative_timestamps_accumulate_over_every_event() {
        let text = "\
base hex timestamps relative
0.000000 Start of measurement
0.010000 1 0C9 Rx d 1 00
0.020000 1 ErrorFrame
0.010000 1 0C9 Rx d 1 01\n";
        let frames = parse(Format::VectorAsc, text).expect("valid asc");
        assert_eq!(frames[0].timestamp_micros, 10_000);
        assert_eq!(frames[1].timestamp_micros, 40_000);
    }

    #[test]
    fn vector_asc_remote_frame_without_a_dlc_is_kept() {
        let text = "base hex timestamps absolute\n0.1 1 200 Rx r\n";
        let frames = parse(Format::VectorAsc, text).expect("valid asc");
        assert_eq!(frames.len(), 1);
        assert_eq!(frames[0].kind, FrameKind::Remote);
    }

    #[test]
    fn vector_asc_data_frame_without_a_dlc_is_malformed() {
        let text = "base hex timestamps absolute\n0.1 1 200 Rx d\n";
        assert!(parse(Format::VectorAsc, text).is_err());
    }

    #[test]
    fn unsupported_vector_asc_can_fd_frames_are_counted() {
        let text = "\
base hex timestamps absolute
0.1 1 200 Rx d 1 AA
0.2 CANFD 1 Rx 1A0 1 0 8 8 11 22 33 44 55 66 77 88\n";
        assert_eq!(parse(Format::VectorAsc, text).unwrap().len(), 1);
        assert_eq!(skipped_frames(Format::VectorAsc, text), 1);
        assert_eq!(skipped_frames(Format::Candump, "(1.0) can0 123#00\n"), 0);
    }

    #[test]
    fn candump_ids_are_three_or_eight_digits() {
        assert!(parse(Format::Candump, "(1.0) can0 12345#11\n").is_err());
        assert!(parse(Format::Candump, "(1.0) can0 FFF#11\n").is_err());
        assert!(parse(Format::Candump, "(1.0) can0 7FF#11\n").is_ok());
    }

    #[test]
    fn candump_records_the_direction_when_the_log_has_it() {
        let text = "(1.0) can0 123#00 R\n(1.1) can0 123#01 T\n(1.2) can0 123#02\n";
        let frames = parse(Format::Candump, text).unwrap();
        assert_eq!(frames[0].direction, Some(Direction::Rx));
        assert_eq!(frames[1].direction, Some(Direction::Tx));
        assert_eq!(frames[2].direction, None);
    }

    #[test]
    fn candump_accepts_a_raw_dlc_suffix_on_an_eight_byte_frame_only() {
        let frames = parse(Format::Candump, "(1.0) can0 123#1122334455667788_E\n").unwrap();
        assert_eq!(frames[0].data.len(), 8);
        assert!(parse(Format::Candump, "(1.0) can0 123#1122_E\n").is_err());
        assert!(parse(Format::Candump, "(1.0) can0 123#1122334455667788_8\n").is_err());
        let remote = parse(Format::Candump, "(1.0) can0 123#R8_E\n").unwrap();
        assert_eq!(remote[0].kind, FrameKind::Remote);
    }

    #[test]
    fn crtd_rejects_ids_outside_the_declared_frame_format() {
        assert!(parse(Format::Crtd, "1.0 1R11 FFF 00\n").is_err());
        assert!(parse(Format::Crtd, "1.0 1R29 20000000 00\n").is_err());
    }
}
