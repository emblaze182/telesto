//! Settings files read with the script engine (`script::data`): what
//! they return, and what they may not do.

use script::data::{read, Data, Table};

#[test]
fn a_file_returns_plain_values() {
    let read = read(
        r#"local base = 600
           return { { name = "a", expires = base * 2, on = true, ratio = 0.5,
                      list = { "x", "y" } }, "last" }"#,
        "settings.lua",
    )
    .unwrap();
    let Data::Table(top) = read else {
        panic!("{read:?}")
    };
    assert!(top.named.is_empty());
    assert_eq!(top.list.len(), 2);
    assert_eq!(top.list[1], Data::Text("last".into()));
    let Data::Table(first) = &top.list[0] else {
        panic!()
    };
    // In the order of their names.
    let names: Vec<&str> = first.named.iter().map(|(name, _)| name.as_str()).collect();
    assert_eq!(names, ["expires", "list", "name", "on", "ratio"]);
    assert_eq!(first.get("expires"), Some(&Data::Integer(1200)));
    assert_eq!(first.get("on"), Some(&Data::Bool(true)));
    assert_eq!(first.get("ratio"), Some(&Data::Number(0.5)));
    assert_eq!(
        first.get("list"),
        Some(&Data::Table(Table {
            list: vec![Data::Text("x".into()), Data::Text("y".into())],
            named: Vec::new(),
        }))
    );
}

#[test]
fn what_a_file_may_not_do_or_return() {
    for (source, part) in [
        ("return nil", "returns nothing"),
        ("", "returns nothing"),
        (
            "return { f = function() end }",
            "f: a function cannot be a setting",
        ),
        (
            "return { [true] = 1 }",
            "neither a name nor a place in a list",
        ),
        ("return { [5] = 1 }", "neither a name nor a place in a list"),
        ("while true do end", "too many steps"),
        ("return io.open('/etc/passwd')", "io"),
        ("return os.getenv('HOME')", "os"),
        ("return require('x')", "require"),
        ("return load('return 1')()", "load"),
        ("return \"\\255\"", "not UTF-8"),
        ("return {", "settings.lua"),
    ] {
        let error = read(source, "settings.lua").unwrap_err();
        assert!(error.starts_with("settings.lua"), "{error}");
        assert!(
            error.contains(part),
            "{source}: {error:?} should say {part:?}"
        );
    }
    let mut deep = String::from("return ");
    for _ in 0..20 {
        deep.push('{');
    }
    for _ in 0..20 {
        deep.push('}');
    }
    assert!(read(&deep, "settings.lua")
        .unwrap_err()
        .contains("nested more than 16 deep"));
}
