//! Схема описывает вывод, а не более терпимый импорт старых документов.

use std::fs;
use std::io;
use std::path::Path;
use std::process::ExitCode;

use output::{Report, SCHEMA_VERSION};
use schemars::Schema;
use schemars::generate::SchemaSettings;
use schemars::transform::RecursiveTransform;
use serde_json::Value;

pub(super) fn run(root: &Path, args: &[String]) -> ExitCode {
    let check = match args {
        [] => false,
        [arg] if arg == "--check" => true,
        _ => {
            eprintln!("Использование: cargo xtask schema [--check]");
            return ExitCode::from(crate::EXIT_USAGE);
        }
    };
    match generate(root, check) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("xtask schema: {err}");
            ExitCode::from(crate::EXIT_FAILURE)
        }
    }
}

fn generate(root: &Path, check: bool) -> io::Result<()> {
    let mut schema = SchemaSettings::draft2020_12()
        .for_serialize()
        .with_transform(RecursiveTransform(|node: &mut Schema| {
            // У строгих валидаторов нет форматов uint8/uint64. Тип и границы
            // числа уже отражены стандартными ключами схемы.
            if node
                .get("format")
                .and_then(Value::as_str)
                .is_some_and(|f| f.starts_with("uint"))
            {
                node.remove("format");
            }
            // Не переносим служебные комментарии Rust в публичный документ.
            node.remove("description");
        }))
        .into_generator()
        .into_root_schema_for::<Report>();
    schema.insert(
        "title".to_owned(),
        format!("certscan {SCHEMA_VERSION} report").into(),
    );
    schema.insert(
        "description".to_owned(),
        "Native JSON output, not the testssl.sh compatibility layouts or NDJSON events.".into(),
    );
    let mut document = serde_json::to_value(schema)?;
    let version = document
        .pointer_mut("/properties/schema_version")
        .and_then(Value::as_object_mut)
        .ok_or_else(|| io::Error::other("нет свойства schema_version"))?;
    version.insert("const".to_owned(), SCHEMA_VERSION.into());
    let bytes = serde_json::to_string_pretty(&document)? + "\n";
    let dir = root.join("docs/schema");
    let path = dir.join(format!("certscan-{SCHEMA_VERSION}.schema.json"));
    if check {
        if fs::read_to_string(&path)? != bytes {
            return Err(io::Error::other("обновите схему: cargo xtask schema"));
        }
    } else {
        fs::create_dir_all(dir)?;
        fs::write(&path, bytes)?;
    }
    eprintln!("xtask schema: {}: OK", path.display());
    Ok(())
}

#[cfg(test)]
mod tests {
    #[test]
    fn published_schema_matches_output_types() {
        super::generate(&crate::workspace_root(), true).unwrap();
    }
}
