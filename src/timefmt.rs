use jiff::tz::TimeZone;
use jiff::{Timestamp, Zoned};

#[derive(Clone, Debug)]
pub struct TimeFormatter {
    tz: TimeZone,
}

impl Default for TimeFormatter {
    fn default() -> Self {
        Self::system()
    }
}

impl TimeFormatter {
    pub fn system() -> Self {
        #[cfg(windows)]
        if let Some(tz) = windows_system_timezone() {
            return Self { tz };
        }
        Self {
            tz: TimeZone::system(),
        }
    }

    pub fn utc() -> Self {
        Self { tz: TimeZone::UTC }
    }

    pub fn from_iana(name: &str) -> Result<Self, String> {
        let tz = TimeZone::get(name)
            .map_err(|error| format!("invalid timezone '{}': {}", name, error))?;
        Ok(Self { tz })
    }

    pub fn from_args(utc: bool, tz_name: Option<&str>) -> Result<Self, String> {
        if utc {
            return Ok(Self::utc());
        }
        match tz_name {
            Some(name) => Self::from_iana(name),
            None => Ok(Self::system()),
        }
    }

    pub fn format_clock(&self, timestamp_ms: u64) -> String {
        let zdt = self.zoned(timestamp_ms);
        let abbr = self.zone_label(&zdt);
        format!("{} {}", zdt.strftime("%H:%M:%S%.3f"), abbr)
    }

    pub fn format_iso(&self, timestamp_ms: u64) -> String {
        let zdt = self.zoned(timestamp_ms);
        zdt.strftime("%Y-%m-%dT%H:%M:%S%.3f%:z").to_string()
    }

    pub fn zone_name(&self) -> String {
        self.tz
            .iana_name()
            .map(str::to_string)
            .unwrap_or_else(|| "local".to_string())
    }

    pub fn current_abbr(&self, timestamp_ms: u64) -> String {
        self.zone_label(&self.zoned(timestamp_ms))
    }

    fn zoned(&self, timestamp_ms: u64) -> Zoned {
        let millis = i64::try_from(timestamp_ms).unwrap_or(i64::MAX);
        let ts = Timestamp::from_millisecond(millis).unwrap_or(Timestamp::UNIX_EPOCH);
        ts.to_zoned(self.tz.clone())
    }

    fn zone_label(&self, zdt: &Zoned) -> String {
        let info = self.tz.to_offset_info(zdt.timestamp());
        let abbr = info.abbreviation();
        if abbr.bytes().any(|b| b.is_ascii_alphabetic()) {
            abbr.to_string()
        } else {
            format_numeric_offset(zdt.offset().seconds())
        }
    }
}

#[cfg(any(windows, test))]
fn windows_timezone(zone: &str, territory: Option<&str>) -> Option<TimeZone> {
    let iana = territory
        .and_then(|territory| localzone::win_zone_to_iana(zone, Some(territory)))
        .or_else(|| localzone::win_zone_to_iana(zone, None))?;
    TimeZone::get(iana).ok()
}

#[cfg(windows)]
fn windows_system_timezone() -> Option<TimeZone> {
    use windows_sys::Win32::Globalization::GetUserDefaultGeoName;
    use windows_sys::Win32::System::Time::{
        GetDynamicTimeZoneInformation, DYNAMIC_TIME_ZONE_INFORMATION,
    };

    let mut information = DYNAMIC_TIME_ZONE_INFORMATION::default();
    if unsafe { GetDynamicTimeZoneInformation(&mut information) } == u32::MAX {
        return None;
    }
    let key_len = information
        .TimeZoneKeyName
        .iter()
        .position(|unit| *unit == 0)?;
    let windows_zone = String::from_utf16(&information.TimeZoneKeyName[..key_len]).ok()?;

    let required = unsafe { GetUserDefaultGeoName(std::ptr::null_mut(), 0) };
    if required <= 0 {
        return None;
    }
    let mut geo_name = vec![0u16; required as usize + 1];
    let copied = unsafe { GetUserDefaultGeoName(geo_name.as_mut_ptr(), geo_name.len() as i32) };
    if copied <= 0 {
        return None;
    }
    let geo_len = geo_name
        .iter()
        .position(|unit| *unit == 0)
        .unwrap_or(copied as usize)
        .min(geo_name.len());
    let territory = String::from_utf16(&geo_name[..geo_len]).ok()?;
    windows_timezone(&windows_zone, Some(&territory))
}

fn format_numeric_offset(total_seconds: i32) -> String {
    let sign = if total_seconds >= 0 { '+' } else { '-' };
    let abs = total_seconds.unsigned_abs();
    let hours = abs / 3600;
    let minutes = (abs % 3600) / 60;
    format!("{}{:02}:{:02}", sign, hours, minutes)
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE_MS: u64 = 1_795_346_000_123;

    #[test]
    fn formats_indonesian_zones_with_abbreviations() {
        let wib = TimeFormatter::from_iana("Asia/Jakarta").unwrap();
        let wita = TimeFormatter::from_iana("Asia/Makassar").unwrap();
        let wit = TimeFormatter::from_iana("Asia/Jayapura").unwrap();

        assert!(wib.format_clock(SAMPLE_MS).ends_with(" WIB"));
        assert!(wita.format_clock(SAMPLE_MS).ends_with(" WITA"));
        assert!(wit.format_clock(SAMPLE_MS).ends_with(" WIT"));

        assert!(wib.format_iso(SAMPLE_MS).ends_with("+07:00"));
        assert!(wita.format_iso(SAMPLE_MS).ends_with("+08:00"));
        assert!(wit.format_iso(SAMPLE_MS).ends_with("+09:00"));
    }

    #[test]
    fn formats_utc() {
        let utc = TimeFormatter::utc();
        assert_eq!(utc.format_clock(SAMPLE_MS), "11:13:20.123 UTC");
        assert_eq!(utc.format_iso(SAMPLE_MS), "2026-11-22T11:13:20.123+00:00");
    }

    #[test]
    fn formats_zone_without_letters_as_numeric_offset() {
        let kathmandu = TimeFormatter::from_iana("Asia/Kathmandu").unwrap();
        assert!(kathmandu.format_clock(SAMPLE_MS).ends_with(" +05:45"));
        assert!(kathmandu.format_iso(SAMPLE_MS).ends_with("+05:45"));
    }

    #[test]
    fn rejects_invalid_iana_timezone() {
        assert!(TimeFormatter::from_iana("Invalid/Zone_Does_Not_Exist").is_err());
    }

    #[test]
    fn maps_windows_zones_by_cldr_territory() {
        for (windows_zone, territory, expected) in [
            ("SE Asia Standard Time", "ID", "Asia/Jakarta"),
            ("SE Asia Standard Time", "TH", "Asia/Bangkok"),
            ("Singapore Standard Time", "ID", "Asia/Makassar"),
            ("Tokyo Standard Time", "ID", "Asia/Jayapura"),
        ] {
            let timezone = windows_timezone(windows_zone, Some(territory)).unwrap();
            assert_eq!(timezone.iana_name(), Some(expected));
        }
    }
}
