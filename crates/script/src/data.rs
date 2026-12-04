//! Settings written in Lua: a file that returns a table, read with the
//! script engine, so that no other format needs a parser of its own.
//!
//! The file runs once, with `string`, `table` and `math` and nothing that
//! reaches outside, within the steps and memory a script has. What it
//! returns is taken as plain values: booleans, numbers, strings, and
//! tables of them, nested 16 deep at most.

use mlua::{HookTriggers, Lua, LuaOptions, StdLib, Value, VmState};
use std::cell::Cell;
use std::rc::Rc;

/// A value a settings file returned.
#[derive(Clone, Debug, PartialEq)]
pub enum Data {
    Bool(bool),
    Integer(i64),
    Number(f64),
    Text(String),
    Table(Table),
}

impl Data {
    /// What kind of value it is, for errors.
    pub fn kind(&self) -> &'static str {
        match self {
            Self::Bool(_) => "a boolean",
            Self::Integer(_) | Self::Number(_) => "a number",
            Self::Text(_) => "a string",
            Self::Table(_) => "a table",
        }
    }
}

/// A table: its list, at 1, 2, 3 and on, and its values by name, in the
/// order of their names.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Table {
    pub list: Vec<Data>,
    pub named: Vec<(String, Data)>,
}

impl Table {
    /// The value of this name.
    pub fn get(&self, name: &str) -> Option<&Data> {
        self.named
            .iter()
            .find(|(each, _)| each == name)
            .map(|(_, value)| value)
    }
}

/// Tables nested deeper are refused.
const DEEPEST: usize = 16;

/// Runs `source` and takes what it returns. `name` is what errors call
/// it.
pub fn read(source: &str, name: &str) -> Result<Data, String> {
    let problem = |error: mlua::Error| format!("{name}: {error}");
    let lua = Lua::new_with(
        StdLib::STRING | StdLib::TABLE | StdLib::MATH,
        LuaOptions::new(),
    )
    .map_err(problem)?;
    lua.set_memory_limit(super::MEMORY).map_err(problem)?;
    let globals = lua.globals();
    for taken in super::TAKEN_AWAY {
        globals.set(taken, Value::Nil).map_err(problem)?;
    }
    let left = Rc::new(Cell::new(super::STEPS / 1_000));
    lua.set_hook(
        HookTriggers::new().every_nth_instruction(1_000),
        move |_, _| match left.get() {
            0 => Err(mlua::Error::runtime("too many steps")),
            more => {
                left.set(more - 1);
                Ok(VmState::Continue)
            }
        },
    );
    let value: Value = lua
        .load(source)
        .set_name(format!("={name}"))
        .eval()
        .map_err(problem)?;
    if value.is_nil() {
        return Err(format!("{name}: returns nothing; it should return a table"));
    }
    data_of(&value, 0).map_err(|error| format!("{name}: {error}"))
}

fn data_of(value: &Value, depth: usize) -> Result<Data, String> {
    Ok(match value {
        Value::Boolean(value) => Data::Bool(*value),
        Value::Integer(value) => Data::Integer(*value),
        Value::Number(value) => Data::Number(*value),
        Value::String(text) => Data::Text(
            text.to_str()
                .map_err(|_| "a string that is not UTF-8".to_string())?
                .to_string(),
        ),
        Value::Table(table) => {
            if depth >= DEEPEST {
                return Err(format!("tables nested more than {DEEPEST} deep"));
            }
            let length = table.raw_len();
            let mut read = Table::default();
            for pair in table.clone().pairs::<Value, Value>() {
                let (key, value) = pair.map_err(|error| error.to_string())?;
                match key {
                    Value::Integer(place) if place >= 1 && place as usize <= length => {}
                    Value::String(name) => {
                        let name = name
                            .to_str()
                            .map_err(|_| "a name that is not UTF-8".to_string())?
                            .to_string();
                        let value = data_of(&value, depth + 1)
                            .map_err(|error| format!("{name}: {error}"))?;
                        read.named.push((name, value));
                    }
                    other => {
                        return Err(format!(
                            "a key that is neither a name nor a place in a list: {}",
                            other.type_name()
                        ))
                    }
                }
            }
            for place in 1..=length {
                let value: Value = table.raw_get(place).map_err(|error| error.to_string())?;
                read.list.push(
                    data_of(&value, depth + 1).map_err(|error| format!("[{place}]: {error}"))?,
                );
            }
            read.named.sort_by(|a, b| a.0.cmp(&b.0));
            Data::Table(read)
        }
        other => return Err(format!("a {} cannot be a setting", other.type_name())),
    })
}
