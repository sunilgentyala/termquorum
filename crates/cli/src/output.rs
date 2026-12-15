//! Text and JSON output.

use serde::Serialize;

pub struct Out {
    pub json: bool,
}

impl Out {
    /// Print a value as JSON, or the text form.
    pub fn value<T: Serialize>(&self, v: &T, text: impl FnOnce() -> String) {
        if self.json {
            print_json(v);
        } else {
            println!("{}", text());
        }
    }

    /// Print a short confirmation.
    pub fn message(&self, m: &str) {
        if self.json {
            print_json(&serde_json::json!({ "ok": true, "message": m }));
        } else {
            println!("{m}");
        }
    }
}

pub fn print_json<T: Serialize + ?Sized>(v: &T) {
    match serde_json::to_string_pretty(v) {
        Ok(s) => println!("{s}"),
        Err(e) => eprintln!("termquorum: cannot encode output: {e}"),
    }
}

/// First 8 characters of an id.
pub fn short(id: &str) -> String {
    id.chars().take(8).collect()
}

/// Print an aligned text table. Cells are cut at 60 characters.
pub fn table(headers: &[&str], rows: Vec<Vec<String>>) {
    if rows.is_empty() {
        println!("(none)");
        return;
    }
    let cut = |s: &str| -> String {
        let one_line = s.replace(['\n', '\r'], " ");
        if one_line.chars().count() > 60 { format!("{}...", one_line.chars().take(57).collect::<String>()) } else { one_line }
    };
    let rows: Vec<Vec<String>> = rows.into_iter().map(|r| r.iter().map(|c| cut(c)).collect()).collect();
    let mut widths: Vec<usize> = headers.iter().map(|h| h.len()).collect();
    for r in &rows {
        for (i, c) in r.iter().enumerate() {
            if i < widths.len() {
                widths[i] = widths[i].max(c.chars().count());
            }
        }
    }
    let line = |cells: Vec<String>| {
        let parts: Vec<String> =
            cells.iter().enumerate().map(|(i, c)| format!("{:<w$}", c, w = widths.get(i).copied().unwrap_or(0))).collect();
        println!("{}", parts.join("  ").trim_end());
    };
    line(headers.iter().map(|h| h.to_string()).collect());
    for r in rows {
        line(r);
    }
}
