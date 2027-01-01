//! `set-item`: replace one existing scalar field of exactly one list
//! item, in place (REQ-YE-207). Item order, sibling fields, and comments
//! survive, which `remove` plus `add` cannot guarantee for ordered
//! policy tables.

use noyalib::compat::serde_yaml::Value;

use crate::engine::{self, Access, Spec};
use crate::ops::{fail, key_err, mutate, Cli};
use crate::unset::splice_field;

/// Selection failure, split by exit code: 3 for no match, 1 for a
/// missing field, 2 for an unusable selector or target.
#[derive(Debug, PartialEq, Eq)]
pub struct SelectError {
    pub code: i32,
    pub msg: String,
}

fn err(code: i32, msg: String) -> SelectError {
    SelectError { code, msg }
}

/// Index of the single item matching `spec` whose `field` is an
/// existing scalar.
pub fn select(items: &[Value], spec: &Spec, field: &str) -> Result<usize, SelectError> {
    match spec {
        Spec::Scalar { name, .. } if name == field => {
            return Err(err(2, format!("cannot change the match field: {field}")));
        }
        Spec::Scalar { .. } => {}
        _ => {
            return Err(err(2, "match must be a scalar name=value spec".to_string()));
        }
    }
    let idx = engine::matching_indexes(items, std::slice::from_ref(spec));
    let at = match idx.as_slice() {
        [] => return Err(err(3, "no matching entry".to_string())),
        [one] => *one,
        many => {
            return Err(err(
                2,
                format!("match is ambiguous: {} entries", many.len()),
            ));
        }
    };
    match items[at].get(field) {
        None => Err(err(1, format!("field not found: {field}"))),
        Some(Value::Mapping(_) | Value::Sequence(_)) => {
            Err(err(2, format!("refusing set-item on block field: {field}")))
        }
        Some(_) => Ok(at),
    }
}

pub fn run(cli: &Cli) {
    let key = cli.key.as_deref().unwrap_or_default();
    let field = cli.new_key.as_deref().unwrap_or_default();
    let specs = engine::parse_specs(&cli.specs).unwrap_or_else(|e| fail(2, &e));
    let value = engine::typed_value(cli.value.as_deref().unwrap_or_default(), cli.force_string)
        .unwrap_or_else(|e| fail(2, &e));
    mutate(cli, &mut |doc, original| {
        let items = engine::list_items(doc, key).unwrap_or_else(|e| key_err(e, key));
        let at = select(items, &specs[0], field)
            .unwrap_or_else(|e| fail(e.code, &format!("{key}: {}", e.msg)));
        let mut expected = doc.clone();
        *expected
            .as_mapping_mut()
            .and_then(|m| m.get_mut(key))
            .and_then(|v| v.as_sequence_mut())
            .and_then(|s| s.get_mut(at))
            .and_then(|v| v.as_mapping_mut())
            .and_then(|m| m.get_mut(field))
            .ok_or_else(|| format!("field not found: {field}"))? = value.clone();
        let path = [
            Access::Key(key.to_string()),
            Access::Index(at),
            Access::Key(field.to_string()),
        ];
        splice_field(original, &path, &value).map(|out| (out, expected))
    });
}

#[cfg(test)]
mod tests {
    use super::select;
    use crate::engine::{self, Access};
    use crate::unset::splice_field;
    use noyalib::compat::serde_yaml::Value;

    const RAW: &str = "# table\npatterns:\n  # first\n  - id: one\n    regex: '\\ba: b\\b'\n    hint: \"old\" # keep\n  - hint: lead\n    id: two\n  - id: dup\n    tags: [a]\n  - id: dup\n";

    fn items() -> Vec<Value> {
        let doc: Value = noyalib::compat::serde_yaml::from_str(RAW).expect("parse");
        engine::list_items(&doc, "patterns").expect("list").clone()
    }

    fn code(spec: &str, field: &str) -> i32 {
        let spec = engine::parse_spec(spec).expect("spec");
        select(&items(), &spec, field).expect_err("must fail").code
    }

    fn set(index: usize, text: &str) -> String {
        let path = [
            Access::Key("patterns".to_string()),
            Access::Index(index),
            Access::Key("hint".to_string()),
        ];
        splice_field(RAW, &path, &Value::String(text.to_string())).expect("splice")
    }

    #[test]
    fn selects_exactly_one_item() {
        let spec = engine::parse_spec("id=two").expect("spec");
        assert_eq!(select(&items(), &spec, "hint"), Ok(1));
    }

    #[test]
    fn selection_failures_have_distinct_codes() {
        assert_eq!(code("id=none", "hint"), 3);
        assert_eq!(code("id=dup", "hint"), 2);
        assert_eq!(code("id=one", "missing"), 1);
        assert_eq!(code("id=one", "id"), 2);
        assert_eq!(code("bare", "hint"), 2);
    }

    #[test]
    fn block_fields_are_refused() {
        let raw = "patterns:\n  - id: one\n    tags: [a]\n";
        let doc: Value = noyalib::compat::serde_yaml::from_str(raw).expect("parse");
        let items = engine::list_items(&doc, "patterns").expect("list");
        let spec = engine::parse_spec("id=one").expect("spec");
        assert_eq!(select(items, &spec, "tags").expect_err("block").code, 2);
    }

    #[test]
    fn replaces_only_the_field_and_keeps_its_comment() {
        let out = set(0, "new: text");
        assert_eq!(out, RAW.replace("\"old\" # keep", "'new: text' # keep"));
    }

    #[test]
    fn replaces_a_field_on_the_dash_line() {
        assert_eq!(set(1, "new"), RAW.replace("- hint: lead", "- hint: new"));
    }
}
