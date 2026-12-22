use super::{
    Denial, Profile,
    scan::{Changes, Rules},
};
use serde::{
    Deserializer,
    de::{self, DeserializeSeed, MapAccess, SeqAccess, Visitor},
};
use serde_json::Value;
use std::{collections::HashSet, fmt};

// serde_json::Value discards duplicate names. Walk the input before building
// the tree (including JSON strings carrying function arguments).
#[derive(Clone, Copy)]
struct Depth(u8);

impl<'de> DeserializeSeed<'de> for Depth {
    type Value = ();
    fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<(), D::Error> {
        if self.0 > 32 {
            return Err(de::Error::custom("nesting limit"));
        }
        d.deserialize_any(self)
    }
}
impl<'de> Visitor<'de> for Depth {
    type Value = ();
    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("bounded JSON")
    }
    fn visit_map<M: MapAccess<'de>>(self, mut m: M) -> Result<(), M::Error> {
        let mut keys = HashSet::new();
        while let Some(k) = m.next_key::<String>()? {
            if !keys.insert(k) {
                return Err(de::Error::custom("duplicate field"));
            }
            m.next_value_seed(Depth(self.0 + 1))?;
        }
        Ok(())
    }
    fn visit_seq<S: SeqAccess<'de>>(self, mut list: S) -> Result<(), S::Error> {
        while list.next_element_seed(Depth(self.0 + 1))?.is_some() {}
        Ok(())
    }
    fn visit_unit<E>(self) -> Result<(), E> {
        Ok(())
    }
    fn visit_bool<E>(self, _: bool) -> Result<(), E> {
        Ok(())
    }
    fn visit_u64<E>(self, _: u64) -> Result<(), E> {
        Ok(())
    }
    fn visit_i64<E>(self, _: i64) -> Result<(), E> {
        Ok(())
    }
    fn visit_f64<E>(self, _: f64) -> Result<(), E> {
        Ok(())
    }
    fn visit_str<E>(self, _: &str) -> Result<(), E> {
        Ok(())
    }
}

pub(in crate::proxy) fn strict(bytes: &[u8]) -> Result<Value, Denial> {
    let mut input = serde_json::Deserializer::from_slice(bytes);
    Depth(0)
        .deserialize(&mut input)
        .and_then(|_| input.end())
        .map_err(|_| Denial::INVALID)?;
    serde_json::from_slice(bytes).map_err(|_| Denial::INVALID)
}

fn fields(v: &Value, allowed: &[&str]) -> Result<(), Denial> {
    if v.as_object()
        .is_some_and(|o| o.keys().all(|k| allowed.contains(&k.as_str())))
    {
        Ok(())
    } else {
        Err(Denial::UNSUPPORTED)
    }
}

fn looks_structured(text: &str) -> bool {
    let text = text.trim_start();
    // A numeric log tag followed by prose is not a JSON array. Do not
    // exempt quoted, escaped or nested payloads from strict decoding.
    if text.starts_with('[') && !text.contains(['\\', '"', '{']) {
        static LOG: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
        if LOG.get_or_init(|| regex::Regex::new(
            r"^\[(?:[1-5][0-9]{2}|[0-9]{4}-[0-9]{2}-[0-9]{2}[ T][0-9]{2}:[0-9]{2}:[0-9]{2})\][ \t]+\pL"
        ).unwrap()).is_match(text) {
            return false;
        }
    }
    text.starts_with('{')
        || text.strip_prefix('[').is_some_and(|tail| {
            let start = tail.trim_start();
            start.starts_with(['{', '[', '"', ']', '-'])
                || start.as_bytes().first().is_some_and(u8::is_ascii_digit)
                || ["true", "false", "null"]
                    .iter()
                    .any(|v| start.starts_with(v))
        })
}

struct Scan<'a> {
    rules: &'a Rules,
    profile: &'a Profile,
    changes: Changes,
}
type ResultOfScan = Result<(), Denial>;

impl Scan<'_> {
    fn fixed(&mut self, text: &str, source: &'static str) -> ResultOfScan {
        if self
            .rules
            .inspect(&Profile::default(), text, source, &mut self.changes)?
            .is_some()
        {
            return Err(Denial::block("structured", source));
        }
        Ok(())
    }

    fn tree(&mut self, value: &Value, source: &'static str) -> ResultOfScan {
        match value {
            Value::String(t) => {
                self.fixed(t, source)?;
                if source != "tool_schema" && looks_structured(t) {
                    // Ignore neither escaped keys nor repeated encodings. Allow only
                    // one additional layer of JSON inside a structured string.
                    if source == "nested_json" {
                        return Err(Denial::UNSUPPORTED);
                    }
                    self.tree(&strict(t.as_bytes())?, "nested_json")?;
                }
            }
            Value::Number(n) => self.fixed(&n.to_string(), source)?,
            Value::Array(a) => {
                for item in a {
                    self.tree(item, source)?;
                }
            }
            Value::Object(o) => {
                for (k, v) in o {
                    self.fixed(k, source)?;
                    if self.rules.credential_key(k)
                        && !v.is_null()
                        && !(source == "tool_schema" && v.is_object())
                    {
                        return Err(Denial::block("credential", source));
                    }
                    // Keep the label when checking a document number. A field
                    // labelled INN must be blocked even with a bad check digit.
                    match v {
                        Value::String(s)
                            if s.trim_start().starts_with(|c: char| c.is_ascii_digit()) =>
                        {
                            self.fixed(&format!("{k}: {s}"), source)?
                        }
                        Value::Number(n) => self.fixed(&format!("{k}: {n}"), source)?,
                        _ => (),
                    }
                    self.tree(v, source)?;
                }
            }
            _ => (),
        }
        Ok(())
    }

    fn text(&mut self, value: &mut Value, source: &'static str) -> ResultOfScan {
        let text = value.as_str().ok_or(Denial::UNSUPPORTED)?;
        if looks_structured(text) {
            return self.tree(&strict(text.as_bytes())?, "structured_text");
        }
        if let Some(clean) = self
            .rules
            .inspect(self.profile, text, source, &mut self.changes)?
        {
            *value = Value::String(clean);
        }
        Ok(())
    }

    fn message(&mut self, m: &mut Value) -> ResultOfScan {
        fields(
            m,
            &[
                "role",
                "content",
                "name",
                "tool_call_id",
                "tool_calls",
                "reasoning_content",
                "prefix",
            ],
        )?;
        let src = match m["role"].as_str() {
            Some("system" | "developer") => "system_text",
            Some("user") => "user_text",
            Some("assistant") => "assistant_text",
            Some("tool") => "tool_text",
            _ => return Err(Denial::UNSUPPORTED),
        };
        for key in ["name", "tool_call_id", "reasoning_content"] {
            if !m[key].is_null() {
                self.fixed(m[key].as_str().ok_or(Denial::INVALID)?, key)?;
            }
        }
        if !m["prefix"].is_null() && !m["prefix"].is_boolean() {
            return Err(Denial::INVALID);
        }
        let has_calls = !m["tool_calls"].is_null();
        if has_calls {
            if src != "assistant_text" {
                return Err(Denial::INVALID);
            }
            for call in m["tool_calls"].as_array().ok_or(Denial::INVALID)? {
                fields(call, &["id", "type", "function"])?;
                let f = &call["function"];
                fields(f, &["name", "arguments"])?;
                if call["type"] != "function" {
                    return Err(Denial::UNSUPPORTED);
                }
                self.fixed(call["id"].as_str().ok_or(Denial::INVALID)?, "tool_metadata")?;
                self.fixed(f["name"].as_str().ok_or(Denial::INVALID)?, "tool_metadata")?;
                let args = f["arguments"].as_str().ok_or(Denial::INVALID)?;
                let args = strict(args.as_bytes())?;
                if !args.is_object() {
                    return Err(Denial::INVALID);
                }
                self.tree(&args, "tool_arguments")?;
            }
        }
        match &mut m["content"] {
            Value::Null if has_calls => Ok(()),
            Value::Array(parts) if !parts.is_empty() => {
                let mut joined = String::new();
                for part in parts.iter() {
                    fields(part, &["type", "text"])?;
                    if part["type"] != "text" {
                        return Err(Denial::UNSUPPORTED);
                    }
                    if parts.len() > 1 {
                        joined.push_str(part["text"].as_str().ok_or(Denial::INVALID)?);
                    }
                }
                if parts.len() > 1 {
                    // Scan across boundaries before changing any part. Ambiguous
                    // offsets in a multipart content array are never masked.
                    if looks_structured(&joined) {
                        self.tree(&strict(joined.as_bytes())?, "structured_text")?;
                    }
                    self.fixed(&joined, "text_parts")?;
                }
                for part in parts {
                    self.text(&mut part["text"], src)?;
                }
                Ok(())
            }
            v => self.text(v, src),
        }
    }

    fn check(&mut self, v: &mut Value) -> ResultOfScan {
        let obj = v.as_object_mut().ok_or(Denial::INVALID)?;
        for (k, item) in obj {
            match k.as_str() {
                "model" if item.is_string() => (),
                "messages" => {
                    let messages = item
                        .as_array_mut()
                        .filter(|a| !a.is_empty())
                        .ok_or(Denial::INVALID)?;
                    for (index, msg) in messages.iter_mut().enumerate() {
                        self.message(msg)
                            .map_err(|err| err.in_message(index, msg))?;
                    }
                }
                "tools" => {
                    for tool in item.as_array().ok_or(Denial::INVALID)? {
                        fields(tool, &["type", "function"])?;
                        if tool["type"] != "function" {
                            return Err(Denial::UNSUPPORTED);
                        }
                        fields(
                            &tool["function"],
                            &["name", "description", "parameters", "strict"],
                        )?;
                        self.tree(tool, "tool_schema")?;
                    }
                }
                "tool_choice" if matches!(item.as_str(), Some("auto" | "none" | "required")) => (),
                "stream" | "parallel_tool_calls" if item.is_boolean() => (),
                "stream_options" => {
                    fields(item, &["include_usage"])?;
                    if !item["include_usage"].is_boolean() {
                        return Err(Denial::INVALID);
                    }
                }
                "max_tokens" | "max_completion_tokens"
                    if item.as_u64().is_some_and(|n| n > 0 && n <= 4_000_000) => {}
                "temperature" | "top_p" | "presence_penalty" | "frequency_penalty"
                    if item.as_f64().is_some_and(|x| x.abs() <= 2.)
                        && item.to_string().len() <= 12 => {}
                "n" if item == 1 => (),
                "thinking" => {
                    fields(item, &["type"])?;
                    if !matches!(item["type"].as_str(), Some("enabled" | "disabled")) {
                        return Err(Denial::UNSUPPORTED);
                    }
                }
                "reasoning_effort"
                    if matches!(
                        item.as_str(),
                        Some("low" | "medium" | "high" | "max" | "xhigh")
                    ) => {}
                "response_format" => {
                    fields(item, &["type"])?;
                    if !matches!(item["type"].as_str(), Some("text" | "json_object")) {
                        return Err(Denial::UNSUPPORTED);
                    }
                }
                _ => return Err(Denial::UNSUPPORTED),
            }
        }
        if !v["messages"].is_array() {
            return Err(Denial::INVALID);
        }
        Ok(())
    }
}

pub(super) fn inspect(
    rules: &Rules,
    profile: &Profile,
    value: &mut Value,
) -> Result<Changes, Denial> {
    let mut scan = Scan {
        rules,
        profile,
        changes: Changes::default(),
    };
    scan.check(value)?;
    if !scan.changes.counts.is_empty() {
        Scan {
            rules,
            profile: &Profile::default(),
            changes: Changes::default(),
        }
        .check(value)?;
    }
    Ok(scan.changes)
}
