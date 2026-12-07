use crate::cli::Result;
use serde::Serialize;
use serde_json::Value;
use serde_json::ser::{Formatter, Serializer};
use std::io::{self, Write};

pub struct PythonJson {
    spaced: bool,
}

impl Formatter for PythonJson {
    fn begin_array_value<W: ?Sized + Write>(
        &mut self,
        writer: &mut W,
        first: bool,
    ) -> io::Result<()> {
        if first {
            Ok(())
        } else {
            writer.write_all(if self.spaced { b", " } else { b"," })
        }
    }

    fn begin_object_key<W: ?Sized + Write>(
        &mut self,
        writer: &mut W,
        first: bool,
    ) -> io::Result<()> {
        self.begin_array_value(writer, first)
    }

    fn begin_object_value<W: ?Sized + Write>(&mut self, writer: &mut W) -> io::Result<()> {
        writer.write_all(if self.spaced { b": " } else { b":" })
    }

    fn write_string_fragment<W: ?Sized + Write>(
        &mut self,
        writer: &mut W,
        fragment: &str,
    ) -> io::Result<()> {
        ascii_fragment(writer, fragment)
    }

    fn write_number_str<W: ?Sized + Write>(
        &mut self,
        writer: &mut W,
        value: &str,
    ) -> io::Result<()> {
        if !value.contains(['.', 'e', 'E']) {
            return writer.write_all(value.as_bytes());
        }
        let float = value
            .parse::<f64>()
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
        let text = format!("{float:?}");
        if let Some((mantissa, exponent)) = text.split_once('e') {
            let exponent: i32 = exponent.parse().expect("formatted float exponent");
            write!(writer, "{mantissa}e{exponent:+03}")
        } else if float.is_infinite() {
            writer.write_all(if float.is_sign_negative() {
                b"-Infinity"
            } else {
                b"Infinity"
            })
        } else {
            writer.write_all(text.as_bytes())
        }
    }
}

fn ascii_fragment(writer: &mut (impl Write + ?Sized), fragment: &str) -> io::Result<()> {
    for unit in fragment.encode_utf16() {
        if unit < 0x7f {
            writer.write_all(&[unit as u8])?;
        } else {
            write!(writer, "\\u{unit:04x}")?;
        }
    }
    Ok(())
}

pub fn python_json(value: &(impl Serialize + ?Sized), spaced: bool) -> Result<String> {
    let mut output = Vec::new();
    value.serialize(&mut Serializer::with_formatter(
        &mut output,
        PythonJson { spaced },
    ))?;
    Ok(String::from_utf8(output).expect("JSON is UTF-8"))
}

pub fn print(value: &(impl Serialize + ?Sized)) -> Result<()> {
    let mut stdout = io::stdout().lock();
    value.serialize(&mut Serializer::with_formatter(
        &mut stdout,
        PythonJson { spaced: true },
    ))?;
    stdout.write_all(b"\n")?;
    Ok(())
}

pub fn sort(value: &mut Value) {
    match value {
        Value::Array(values) => values.iter_mut().for_each(sort),
        Value::Object(object) => {
            object.sort_keys();
            object.values_mut().for_each(sort);
        }
        _ => {}
    }
}

struct PrettyAscii(serde_json::ser::PrettyFormatter<'static>);

impl Formatter for PrettyAscii {
    fn begin_array<W: ?Sized + Write>(&mut self, writer: &mut W) -> io::Result<()> {
        self.0.begin_array(writer)
    }
    fn end_array<W: ?Sized + Write>(&mut self, writer: &mut W) -> io::Result<()> {
        self.0.end_array(writer)
    }
    fn begin_array_value<W: ?Sized + Write>(
        &mut self,
        writer: &mut W,
        first: bool,
    ) -> io::Result<()> {
        self.0.begin_array_value(writer, first)
    }
    fn end_array_value<W: ?Sized + Write>(&mut self, writer: &mut W) -> io::Result<()> {
        self.0.end_array_value(writer)
    }
    fn begin_object<W: ?Sized + Write>(&mut self, writer: &mut W) -> io::Result<()> {
        self.0.begin_object(writer)
    }
    fn end_object<W: ?Sized + Write>(&mut self, writer: &mut W) -> io::Result<()> {
        self.0.end_object(writer)
    }
    fn begin_object_key<W: ?Sized + Write>(
        &mut self,
        writer: &mut W,
        first: bool,
    ) -> io::Result<()> {
        self.0.begin_object_key(writer, first)
    }
    fn begin_object_value<W: ?Sized + Write>(&mut self, writer: &mut W) -> io::Result<()> {
        self.0.begin_object_value(writer)
    }
    fn end_object_value<W: ?Sized + Write>(&mut self, writer: &mut W) -> io::Result<()> {
        self.0.end_object_value(writer)
    }
    fn write_string_fragment<W: ?Sized + Write>(
        &mut self,
        writer: &mut W,
        text: &str,
    ) -> io::Result<()> {
        ascii_fragment(writer, text)
    }
    fn write_number_str<W: ?Sized + Write>(
        &mut self,
        writer: &mut W,
        value: &str,
    ) -> io::Result<()> {
        PythonJson { spaced: true }.write_number_str(writer, value)
    }
}

pub fn print_sorted(mut value: Value) -> Result<()> {
    sort(&mut value);
    let mut stdout = io::stdout().lock();
    value.serialize(&mut Serializer::with_formatter(
        &mut stdout,
        PrettyAscii(serde_json::ser::PrettyFormatter::new()),
    ))?;
    stdout.write_all(b"\n")?;
    Ok(())
}
