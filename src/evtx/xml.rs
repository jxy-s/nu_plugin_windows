use chrono::{DateTime, FixedOffset};
use nu_protocol::{Record, Span, Value, record};
use quick_xml::Reader;
use quick_xml::events::Event;

#[derive(Debug, Default)]
pub struct ParsedEvent {
    pub time: Option<DateTime<FixedOffset>>,
    pub record_id: Option<i64>,
    pub event_id: Option<i64>,
    pub level: Option<u8>,
    pub provider: String,
    pub channel: String,
    pub computer: String,
    pub pid: Option<i64>,
    pub tid: Option<i64>,
    pub data: Vec<(String, String)>,
}

impl ParsedEvent {
    pub fn into_nu_value(
        self,
        message: Option<String>,
        include_message: bool,
        raw_xml: Option<String>,
        span: Span,
    ) -> Value {
        let time_val = match self.time {
            Some(dt) => Value::date(dt, span),
            None => Value::nothing(span),
        };
        let record_id_val = match self.record_id {
            Some(id) => Value::int(id, span),
            None => Value::nothing(span),
        };
        let event_id_val = match self.event_id {
            Some(id) => Value::int(id, span),
            None => Value::nothing(span),
        };
        let level_val = match self.level {
            Some(l) => Value::string(level_to_str(l), span),
            None => Value::nothing(span),
        };
        let pid_val = match self.pid {
            Some(p) => Value::int(p, span),
            None => Value::nothing(span),
        };
        let tid_val = match self.tid {
            Some(t) => Value::int(t, span),
            None => Value::nothing(span),
        };

        let mut data_rec = Record::new();
        for (k, v) in self.data {
            let new_val = Value::string(v, span);
            if let Some(existing) = data_rec.get_mut(&k) {
                match existing {
                    Value::List { vals, .. } => {
                        let mut v = vals.to_vec();
                        v.push(new_val);
                        *vals = v.into();
                    }
                    other => {
                        let prev = std::mem::replace(other, Value::nothing(span));
                        *other = Value::list(vec![prev, new_val], span);
                    }
                }
            } else {
                data_rec.insert(k, new_val);
            }
        }

        let mut rec = record! {
            "time" => time_val,
            "record_id" => record_id_val,
            "event_id" => event_id_val,
            "level" => level_val,
            "provider" => Value::string(self.provider, span),
            "channel" => Value::string(self.channel, span),
            "computer" => Value::string(self.computer, span),
            "pid" => pid_val,
            "tid" => tid_val,
            "data" => Value::record(data_rec, span),
        };

        if include_message {
            let msg_val = match message {
                Some(m) => Value::string(m, span),
                None => Value::nothing(span),
            };
            rec.push("message", msg_val);
        }

        if let Some(xml) = raw_xml {
            rec.push("xml", Value::string(xml, span));
        }

        Value::record(rec, span)
    }
}

pub fn level_to_str(level: u8) -> &'static str {
    match level {
        0 => "log_always",
        1 => "critical",
        2 => "error",
        3 => "warning",
        4 => "info",
        5 => "verbose",
        _ => "unknown",
    }
}

pub fn parse_level_str(s: &str) -> Result<u8, String> {
    match s.to_ascii_lowercase().as_str() {
        "critical" | "crit" | "1" => Ok(1),
        "error" | "err" | "2" => Ok(2),
        "warning" | "warn" | "3" => Ok(3),
        "info" | "information" | "4" => Ok(4),
        "verbose" | "5" => Ok(5),
        other => Err(format!(
            "invalid --level '{other}'; expected critical, error, warning, info, or verbose"
        )),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Section {
    Root,
    System,
    EventData,
    UserData,
}

/// Parse rendered Windows Event XML (`EvtRenderEventXml`) into structured fields.
pub fn parse_event_xml(xml: &str) -> ParsedEvent {
    let mut reader = Reader::from_str(xml);
    reader.config_mut().trim_text(true);

    let mut out = ParsedEvent::default();
    let mut section = Section::Root;
    let mut current_tag = String::new();
    let mut current_data_name: Option<String> = None;
    let mut unnamed_idx = 0usize;

    let mut buf = Vec::new();
    loop {
        match reader.read_event_into(&mut buf) {
            Ok(Event::Start(ref e)) => {
                let name = String::from_utf8_lossy(e.local_name().as_ref()).into_owned();
                match name.as_str() {
                    "System" => section = Section::System,
                    "EventData" => section = Section::EventData,
                    "UserData" => section = Section::UserData,
                    _ => {
                        if section == Section::System {
                            parse_system_attrs(&name, e, &mut out);
                            current_tag = name;
                        } else if section == Section::EventData && name == "Data" {
                            let attr_name = e.attributes().flatten().find_map(|a| {
                                if a.key.as_ref() == b"Name" {
                                    a.unescape_value().ok().map(|v| v.into_owned())
                                } else {
                                    None
                                }
                            });
                            current_data_name = Some(match attr_name {
                                Some(n) if !n.is_empty() => n,
                                _ => {
                                    let key = format!("Data{unnamed_idx}");
                                    unnamed_idx += 1;
                                    key
                                }
                            });
                            current_tag = name;
                        } else if section == Section::EventData && name == "Binary" {
                            current_data_name = Some("Binary".into());
                            current_tag = name;
                        } else if section == Section::UserData {
                            current_tag = name;
                        }
                    }
                }
            }
            Ok(Event::Empty(ref e)) => {
                let name = String::from_utf8_lossy(e.local_name().as_ref()).into_owned();
                if section == Section::System {
                    parse_system_attrs(&name, e, &mut out);
                } else if section == Section::EventData && name == "Data" {
                    let attr_name = e.attributes().flatten().find_map(|a| {
                        if a.key.as_ref() == b"Name" {
                            a.unescape_value().ok().map(|v| v.into_owned())
                        } else {
                            None
                        }
                    });
                    let key = match attr_name {
                        Some(n) if !n.is_empty() => n,
                        _ => {
                            let k = format!("Data{unnamed_idx}");
                            unnamed_idx += 1;
                            k
                        }
                    };
                    out.data.push((key, String::new()));
                }
            }
            Ok(Event::Text(e)) => {
                let Ok(text) = e.unescape() else {
                    continue;
                };
                let val = text.into_owned();
                match section {
                    Section::System => match current_tag.as_str() {
                        "EventID" => out.event_id = val.parse().ok(),
                        "EventRecordID" => out.record_id = val.parse().ok(),
                        "Level" => out.level = val.parse().ok(),
                        "Channel" => out.channel = val,
                        "Computer" => out.computer = val,
                        _ => {}
                    },
                    Section::EventData => {
                        if let Some(key) = current_data_name.take() {
                            out.data.push((key, val));
                        }
                    }
                    Section::UserData => {
                        if !current_tag.is_empty() && !val.is_empty() {
                            out.data.push((current_tag.clone(), val));
                        }
                    }
                    Section::Root => {}
                }
            }
            Ok(Event::End(ref e)) => {
                let name = String::from_utf8_lossy(e.local_name().as_ref()).into_owned();
                match name.as_str() {
                    "System" | "EventData" | "UserData" => section = Section::Root,
                    "Data" => {
                        if let Some(key) = current_data_name.take() {
                            out.data.push((key, String::new()));
                        }
                    }
                    _ => {}
                }
                current_tag.clear();
            }
            Ok(Event::Eof) | Err(_) => break,
            _ => {}
        }
        buf.clear();
    }

    out
}

fn parse_system_attrs(tag: &str, e: &quick_xml::events::BytesStart<'_>, out: &mut ParsedEvent) {
    match tag {
        "Provider" => {
            for attr in e.attributes().flatten() {
                if attr.key.as_ref() == b"Name"
                    && let Ok(v) = attr.unescape_value()
                {
                    out.provider = v.into_owned();
                }
            }
        }
        "TimeCreated" => {
            for attr in e.attributes().flatten() {
                if attr.key.as_ref() == b"SystemTime"
                    && let Ok(v) = attr.unescape_value()
                {
                    out.time = DateTime::parse_from_rfc3339(v.as_ref()).ok();
                }
            }
        }
        "Execution" => {
            for attr in e.attributes().flatten() {
                if attr.key.as_ref() == b"ProcessID" {
                    if let Ok(v) = attr.unescape_value() {
                        out.pid = v.parse().ok();
                    }
                } else if attr.key.as_ref() == b"ThreadID"
                    && let Ok(v) = attr.unescape_value()
                {
                    out.tid = v.parse().ok();
                }
            }
        }
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_standard_event_xml() {
        let xml = r#"<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
  <System>
    <Provider Name="Microsoft-Windows-Kernel-General" Guid="{a68ca8b7-004f-d7b6-a698-07e2de0f1f5d}"/>
    <EventID>12</EventID>
    <Level>4</Level>
    <TimeCreated SystemTime="2026-12-06T20:00:00.1234567Z"/>
    <EventRecordID>1042</EventRecordID>
    <Execution ProcessID="4" ThreadID="8"/>
    <Channel>System</Channel>
    <Computer>TEST-PC</Computer>
  </System>
  <EventData>
    <Data Name="MajorVersion">10</Data>
    <Data Name="MinorVersion">0</Data>
  </EventData>
</Event>"#;

        let parsed = parse_event_xml(xml);
        assert_eq!(parsed.provider, "Microsoft-Windows-Kernel-General");
        assert_eq!(parsed.event_id, Some(12));
        assert_eq!(parsed.record_id, Some(1042));
        assert_eq!(parsed.level, Some(4));
        assert_eq!(parsed.channel, "System");
        assert_eq!(parsed.computer, "TEST-PC");
        assert_eq!(parsed.pid, Some(4));
        assert_eq!(parsed.tid, Some(8));
        assert!(parsed.time.is_some());
        assert_eq!(
            parsed.data,
            vec![
                ("MajorVersion".into(), "10".into()),
                ("MinorVersion".into(), "0".into()),
            ]
        );
    }

    #[test]
    fn duplicate_event_data_keys_promote_to_list() {
        let xml = r#"<Event>
  <System><EventID>1</EventID></System>
  <EventData>
    <Data Name="Item">first</Data>
    <Data Name="Item">second</Data>
  </EventData>
</Event>"#;
        let val = parse_event_xml(xml).into_nu_value(None, false, None, Span::test_data());
        let data = val
            .as_record()
            .unwrap()
            .get("data")
            .unwrap()
            .as_record()
            .unwrap();
        let items = data.get("Item").unwrap().as_list().unwrap();
        assert_eq!(items.len(), 2);
        assert_eq!(items[0].as_str().unwrap(), "first");
        assert_eq!(items[1].as_str().unwrap(), "second");
    }

    #[test]
    fn parses_binary_payload_in_event_data() {
        let xml = r#"<Event>
  <System><Provider Name="Test"/><EventID>100</EventID><Level>0</Level></System>
  <EventData>
    <Data Name="Key">val</Data>
    <Binary>DEADBEEF</Binary>
  </EventData>
</Event>"#;
        let parsed = parse_event_xml(xml);
        assert!(
            parsed
                .data
                .iter()
                .any(|(k, v)| k == "Binary" && v == "DEADBEEF")
        );
        assert!(parsed.data.iter().any(|(k, v)| k == "Key" && v == "val"));
    }
}
