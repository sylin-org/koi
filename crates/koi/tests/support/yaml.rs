use saphyr::{LoadableYamlNode, Scalar, Yaml};
use serde_json::{Map, Number, Value};

pub fn parse(text: &str) -> Value {
    let mut docs = Yaml::load_from_str(text).expect("valid YAML");
    assert_eq!(docs.len(), 1, "expected exactly one YAML document");
    to_json(&docs.remove(0))
}

fn to_json(node: &Yaml<'_>) -> Value {
    match node {
        Yaml::Value(Scalar::Null) => Value::Null,
        Yaml::Value(Scalar::Boolean(b)) => Value::Bool(*b),
        Yaml::Value(Scalar::Integer(i)) => Value::Number((*i).into()),
        Yaml::Value(Scalar::FloatingPoint(f)) => {
            Value::Number(Number::from_f64(f.0).expect("finite YAML float"))
        }
        Yaml::Value(Scalar::String(s)) | Yaml::Representation(s, _, _) => {
            Value::String(s.as_ref().to_owned())
        }
        Yaml::Sequence(seq) => Value::Array(seq.iter().map(to_json).collect()),
        Yaml::Mapping(map) => {
            let mut obj = Map::with_capacity(map.len());
            for (k, v) in map {
                let key = match k {
                    Yaml::Value(Scalar::String(s)) | Yaml::Representation(s, _, _) => {
                        s.as_ref().to_owned()
                    }
                    Yaml::Value(Scalar::Integer(i)) => i.to_string(),
                    Yaml::Value(Scalar::Boolean(b)) => b.to_string(),
                    other => panic!("unsupported YAML mapping key: {other:?}"),
                };
                assert!(
                    obj.insert(key.clone(), to_json(v)).is_none(),
                    "duplicate YAML key `{key}`"
                );
            }
            Value::Object(obj)
        }
        Yaml::Tagged(_, inner) => to_json(inner),
        other => panic!("unsupported YAML node: {other:?}"),
    }
}
