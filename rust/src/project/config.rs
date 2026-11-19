use std::{collections::BTreeMap, fs, path::Path, sync::OnceLock};

use regex::Regex;
use toml::Value;

#[derive(Debug, Clone)]
pub struct ImportBoundary {
    pub files: Vec<String>,
    pub forbidden: Vec<String>,
    pub message: String,
}

#[derive(Debug, Clone)]
pub struct Config {
    pub lint: bool,
    pub dead_code: bool,
    pub verbose: bool,
    pub fail_on: String,
    pub ignore_rules: Vec<String>,
    pub ignore_files: Vec<String>,
    pub profile: Option<String>,
    pub per_file_suppress: BTreeMap<String, Vec<String>>,
    pub max_deduction: BTreeMap<String, i64>,
    pub import_boundaries: Vec<ImportBoundary>,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            lint: true,
            dead_code: true,
            verbose: false,
            fail_on: "none".into(),
            ignore_rules: Vec::new(),
            ignore_files: Vec::new(),
            profile: None,
            per_file_suppress: BTreeMap::new(),
            max_deduction: BTreeMap::new(),
            import_boundaries: Vec::new(),
        }
    }
}

pub(super) fn strings(value: Option<&Value>) -> impl Iterator<Item = &str> {
    value
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
}

fn text_list(value: Option<&Value>) -> Vec<String> {
    strings(value).map(str::to_owned).collect()
}

fn read_toml(path: &Path) -> Result<Value, String> {
    let text = fs::read_to_string(path).map_err(|error| format!("{}: {error}", path.display()))?;
    toml::from_str(&text).map_err(|error| format!("{}: {error}", path.display()))
}

pub fn load_config(root: &Path) -> Result<Config, String> {
    let dedicated = root.join("pycodegate.toml");
    if dedicated.exists() {
        let data = read_toml(&dedicated)?;
        return settings(&data, data.get("options"));
    }
    let path = root.join("pyproject.toml");
    if !path.exists() {
        return Ok(Config::default());
    }
    let data = read_toml(&path)?;
    match data.get("tool").and_then(|tool| tool.get("pycodegate")) {
        Some(section) => settings(section, Some(section)),
        None => Ok(Config::default()),
    }
}

fn settings(section: &Value, options: Option<&Value>) -> Result<Config, String> {
    let option = |name| options.and_then(|table| table.get(name));
    let ignore = section.get("ignore");
    let suppress = section
        .get("per-file-suppress")
        .and_then(Value::as_table)
        .filter(|table| !table.is_empty())
        .or_else(|| section.get("per-file-ignores").and_then(Value::as_table));
    let caps = section
        .get("scoring")
        .and_then(|value| value.get("max-deduction"))
        .or_else(|| section.get("max-deduction"))
        .and_then(Value::as_table);
    Ok(Config {
        lint: option("lint").and_then(Value::as_bool).unwrap_or(true),
        dead_code: option("dead_code").and_then(Value::as_bool).unwrap_or(true),
        verbose: option("verbose").and_then(Value::as_bool).unwrap_or(false),
        fail_on: option("fail_on")
            .and_then(Value::as_str)
            .unwrap_or("none")
            .into(),
        profile: option("profile").and_then(Value::as_str).map(str::to_owned),
        ignore_files: text_list(ignore.and_then(|table| table.get("files"))),
        ignore_rules: text_list(ignore.and_then(|table| table.get("rules"))),
        max_deduction: caps
            .into_iter()
            .flatten()
            .filter_map(|(key, value)| Some((key.clone(), value.as_integer()?)))
            .collect(),
        per_file_suppress: suppress
            .into_iter()
            .flatten()
            .map(|(key, value)| (key.clone(), text_list(Some(value))))
            .collect(),
        import_boundaries: boundaries(section)?,
    })
}

fn boundary_list(item: &Value, key: &str) -> Result<Vec<String>, String> {
    let array = item
        .get(key)
        .and_then(Value::as_array)
        .filter(|array| !array.is_empty())
        .ok_or_else(|| format!("Import boundary {key} must be a nonempty array of strings"))?;
    array
        .iter()
        .map(|value| {
            value
                .as_str()
                .filter(|value| !value.trim().is_empty())
                .map(str::to_owned)
                .ok_or_else(|| format!("Import boundary {key} must contain nonempty strings"))
        })
        .collect()
}

fn boundaries(section: &Value) -> Result<Vec<ImportBoundary>, String> {
    let Some(value) = section.get("import-boundaries") else {
        return Ok(Vec::new());
    };
    let array = value
        .as_array()
        .ok_or("import-boundaries must be an array of tables")?;
    static IDENTIFIER: OnceLock<Regex> = OnceLock::new();
    let identifier =
        IDENTIFIER.get_or_init(|| Regex::new(r"^[_\p{XID_Start}]\p{XID_Continue}*$").unwrap());
    array
        .iter()
        .map(|item| {
            if !item.is_table() {
                return Err("Each import boundary must be a table".into());
            }
            let files = boundary_list(item, "files")?;
            let forbidden = boundary_list(item, "forbidden")?;
            if !forbidden
                .iter()
                .all(|module| module.split('.').all(|part| identifier.is_match(part)))
            {
                return Err("Import boundary forbidden entries must be dotted module names".into());
            }
            let message = match item.get("message") {
                None => "Move shared code behind the allowed layer's API",
                Some(value) => value
                    .as_str()
                    .filter(|text| !text.trim().is_empty())
                    .ok_or("Import boundary message must be a nonempty string")?,
            };
            Ok(ImportBoundary {
                files,
                forbidden,
                message: message.into(),
            })
        })
        .collect()
}
