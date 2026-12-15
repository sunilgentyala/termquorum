//! Analysis of commands: structured argument vectors and shell strings.
//!
//! The goal is to decide what will run and whether that can be known from
//! the text. Anything a shell would expand or combine at run time (pipes,
//! separators, redirection, substitution, variables, globs, nested shells,
//! interpreter one-liners, `eval`) makes the request *ambiguous*. The engine
//! still classifies every command it can find, so an ambiguous request carries
//! the highest risk of its parts as well as the ambiguity decision.
//!
//! This is analysis of text, not emulation of a shell. Bash, PowerShell and
//! cmd.exe each have quoting and expansion rules that differ in detail. The
//! analyzer errs toward reporting ambiguity.

use std::collections::BTreeSet;

use serde::Serialize;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Feature {
    Pipeline,
    CommandSeparator,
    Background,
    Redirection,
    CommandSubstitution,
    ProcessSubstitution,
    VariableExpansion,
    Glob,
    Newline,
    UnbalancedQuotes,
    NestedShell,
    InterpreterOneLiner,
    Eval,
    EncodedCommand,
    PrivilegeEscalation,
    EnvironmentAssignment,
    CommandRunner,
    Empty,
    TooDeep,
}

impl Feature {
    pub fn describe(self) -> &'static str {
        match self {
            Feature::Pipeline => "pipeline",
            Feature::CommandSeparator => "command separator",
            Feature::Background => "background execution",
            Feature::Redirection => "redirection",
            Feature::CommandSubstitution => "command substitution",
            Feature::ProcessSubstitution => "process substitution",
            Feature::VariableExpansion => "variable expansion",
            Feature::Glob => "wildcard expansion",
            Feature::Newline => "multiple lines",
            Feature::UnbalancedQuotes => "unbalanced quotes",
            Feature::NestedShell => "nested shell",
            Feature::InterpreterOneLiner => "interpreter one-liner",
            Feature::Eval => "eval or Invoke-Expression",
            Feature::EncodedCommand => "encoded command",
            Feature::PrivilegeEscalation => "privilege escalation",
            Feature::EnvironmentAssignment => "inline environment assignment",
            Feature::CommandRunner => "command that runs other commands",
            Feature::Empty => "empty command",
            Feature::TooDeep => "nesting too deep to analyze",
        }
    }

    /// Features that make the outcome impossible to know from the text alone.
    pub fn is_ambiguous(self) -> bool {
        !matches!(self, Feature::PrivilegeEscalation)
    }
}

/// One command found in the request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Segment {
    /// The executable as written.
    pub raw_executable: String,
    /// Basename, lowercased, Windows extension removed, alias applied.
    pub executable: String,
    pub args: Vec<String>,
    /// True if reached through a wrapper such as sudo or env.
    pub wrapped: bool,
    /// Nesting depth (0 for the top level).
    pub depth: u8,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct Analysis {
    pub segments: Vec<Segment>,
    pub features: BTreeSet<Feature>,
}

impl Analysis {
    pub fn ambiguous(&self) -> bool {
        self.features.iter().any(|f| f.is_ambiguous())
    }
}

const MAX_DEPTH: u8 = 4;

const SHELLS: &[&str] = &[
    "sh",
    "bash",
    "zsh",
    "dash",
    "ksh",
    "fish",
    "csh",
    "tcsh",
    "ash",
    "busybox",
    "cmd",
    "pwsh",
    "powershell",
    "powershell_ise",
    "wsl",
    "nu",
    "elvish",
    "xonsh",
];

/// Interpreter and the flags that take inline code.
const INTERPRETERS: &[(&str, &[&str])] = &[
    ("python", &["-c"]),
    ("python3", &["-c"]),
    ("python2", &["-c"]),
    ("py", &["-c"]),
    ("node", &["-e", "--eval", "-p", "--print"]),
    ("deno", &["eval"]),
    ("bun", &["-e", "--eval"]),
    ("perl", &["-e", "-E"]),
    ("ruby", &["-e"]),
    ("php", &["-r"]),
    ("lua", &["-e"]),
    ("osascript", &["-e"]),
    ("awk", &[]),
    ("mshta", &[]),
    ("wscript", &[]),
    ("cscript", &[]),
    ("rundll32", &[]),
    ("regsvr32", &[]),
];

const PRIVILEGE_WRAPPERS: &[&str] = &["sudo", "doas", "su", "runas", "pkexec", "gsudo"];
/// Wrappers that run the rest of the argument vector as a command.
const PASS_THROUGH_WRAPPERS: &[&str] =
    &["env", "nohup", "nice", "ionice", "time", "timeout", "command", "exec", "stdbuf", "chrt", "setsid", "caffeinate", "start"];
/// Programs that run commands built from their input, which the analyzer
/// cannot see.
const COMMAND_RUNNERS: &[&str] = &[
    "xargs",
    "parallel",
    "watch",
    "at",
    "batch",
    "start-process",
    "invoke-command",
    "start-job",
    "foreach-object",
    "%",
    "invoke-item",
    "ii",
    "schtasks",
    "crontab",
    "systemd-run",
];
const EVALUATORS: &[&str] = &["eval", "source", ".", "invoke-expression", "iex", "call"];

/// Turns an executable as written into the name the policy uses.
pub fn normalize_executable(raw: &str, aliases: &std::collections::BTreeMap<String, String>) -> String {
    let trimmed = raw.trim().trim_matches(|c| c == '"' || c == '\'');
    let base = trimmed.rsplit(['/', '\\']).next().unwrap_or(trimmed).to_lowercase();
    let mut name = base.as_str();
    for ext in [".exe", ".cmd", ".bat", ".com", ".ps1", ".sh"] {
        if let Some(s) = name.strip_suffix(ext) {
            name = s;
            break;
        }
    }
    let name = name.to_string();
    aliases.get(&name).cloned().unwrap_or(name)
}

/// Scans a shell string for constructs and splits it into simple commands.
/// Returns the raw text of each simple command.
fn scan(text: &str, features: &mut BTreeSet<Feature>) -> Vec<String> {
    let chars: Vec<char> = text.chars().collect();
    let mut segments = Vec::new();
    let mut cur = String::new();
    let (mut single, mut double) = (false, false);
    let mut i = 0;
    let push = |cur: &mut String, segs: &mut Vec<String>| {
        if !cur.trim().is_empty() {
            segs.push(cur.trim().to_string());
        }
        cur.clear();
    };
    while i < chars.len() {
        let c = chars[i];
        let next = chars.get(i + 1).copied();
        if single {
            if c == '\'' {
                single = false;
            }
            cur.push(c);
            i += 1;
            continue;
        }
        match c {
            '\\' if next.is_some() && !double => {
                // POSIX escape. In cmd and PowerShell a backslash is a path
                // separator, so an "escaped" metacharacter is still live there.
                if matches!(next, Some('|' | ';' | '&' | '<' | '>')) {
                    features.insert(Feature::CommandSeparator);
                }
                cur.push(c);
                cur.push(next.unwrap());
                i += 2;
                continue;
            }
            '\'' if !double => single = true,
            '"' => double = !double,
            '`' => {
                // Bash command substitution, or the PowerShell escape character.
                features.insert(Feature::CommandSubstitution);
            }
            '$' => match next {
                Some('(') => {
                    features.insert(Feature::CommandSubstitution);
                }
                Some(n)
                    if n.is_ascii_alphanumeric()
                        || n == '_'
                        || n == '{'
                        || n == '@'
                        || n == '*'
                        || n == '?'
                        || n == '#'
                        || n == '!'
                        || n == '$'
                        || n == '-' =>
                {
                    features.insert(Feature::VariableExpansion);
                }
                _ => {}
            },
            '%' if !double && chars[i + 1..].iter().take_while(|c| **c != ' ').any(|c| *c == '%') => {
                features.insert(Feature::VariableExpansion);
            }
            '!' if double => {
                features.insert(Feature::VariableExpansion);
            }
            _ if double => {}
            '\n' | '\r' => {
                features.insert(Feature::Newline);
                push(&mut cur, &mut segments);
                i += 1;
                continue;
            }
            '|' => {
                features.insert(if next == Some('|') { Feature::CommandSeparator } else { Feature::Pipeline });
                push(&mut cur, &mut segments);
                i += if next == Some('|') { 2 } else { 1 };
                continue;
            }
            ';' => {
                features.insert(Feature::CommandSeparator);
                push(&mut cur, &mut segments);
                i += 1;
                continue;
            }
            '&' => {
                if next == Some('&') {
                    features.insert(Feature::CommandSeparator);
                    push(&mut cur, &mut segments);
                    i += 2;
                    continue;
                }
                let prev = if i > 0 { chars[i - 1] } else { ' ' };
                if prev == '>' || prev == '<' || next == Some('>') {
                    features.insert(Feature::Redirection);
                } else {
                    // A lone & backgrounds in POSIX shells and separates in cmd.
                    features.insert(Feature::Background);
                    push(&mut cur, &mut segments);
                    i += 1;
                    continue;
                }
            }
            '>' | '<' => {
                if next == Some('(') {
                    features.insert(Feature::ProcessSubstitution);
                } else {
                    features.insert(Feature::Redirection);
                }
            }
            '*' | '?' | '[' => {
                features.insert(Feature::Glob);
            }
            '{' if chars[i..].iter().take_while(|c| **c != '}').any(|c| *c == ',') => {
                features.insert(Feature::Glob);
            }
            '(' | ')' => {
                // Subshells and grouping.
                features.insert(Feature::CommandSeparator);
            }
            '^' => {
                // cmd.exe escape character can hide separators.
                features.insert(Feature::Redirection);
            }
            _ => {}
        }
        cur.push(c);
        i += 1;
    }
    if single || double {
        features.insert(Feature::UnbalancedQuotes);
    }
    push(&mut cur, &mut segments);
    segments
}

/// Splits a simple command into words. Single and double quotes group
/// words. A backslash escapes a following quote, space, `$` or backtick and
/// is otherwise kept, so Windows paths such as `C:\Windows` survive.
fn split_words(text: &str, features: &mut BTreeSet<Feature>) -> Vec<String> {
    let mut words = Vec::new();
    let mut cur = String::new();
    let mut in_word = false;
    let (mut single, mut double) = (false, false);
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '\'' if !double => {
                single = !single;
                in_word = true;
            }
            '"' if !single => {
                double = !double;
                in_word = true;
            }
            '\\' if !single => match chars.peek() {
                Some(&n) if matches!(n, '"' | '\'' | ' ' | '$' | '`') => {
                    cur.push(n);
                    chars.next();
                    in_word = true;
                }
                _ => {
                    cur.push('\\');
                    in_word = true;
                }
            },
            c if c.is_whitespace() && !single && !double => {
                if in_word {
                    words.push(std::mem::take(&mut cur));
                    in_word = false;
                }
            }
            c => {
                cur.push(c);
                in_word = true;
            }
        }
    }
    if single || double {
        features.insert(Feature::UnbalancedQuotes);
    }
    if in_word {
        words.push(cur);
    }
    words
}

/// Analyzes a shell string, for example a command an agent hook reports.
pub fn analyze_shell(text: &str, aliases: &std::collections::BTreeMap<String, String>) -> Analysis {
    let mut a = Analysis::default();
    analyze_shell_into(text, aliases, 0, &mut a);
    if a.segments.is_empty() {
        a.features.insert(Feature::Empty);
    }
    a
}

fn analyze_shell_into(text: &str, aliases: &std::collections::BTreeMap<String, String>, depth: u8, a: &mut Analysis) {
    if depth > MAX_DEPTH {
        a.features.insert(Feature::TooDeep);
        return;
    }
    for seg in scan(text, &mut a.features) {
        let argv = split_words(&seg, &mut a.features);
        analyze_argv_into(&argv, aliases, depth, false, a);
    }
}

/// Analyzes a structured request: one executable and its arguments, run
/// without a shell.
pub fn analyze_argv(executable: &str, args: &[String], aliases: &std::collections::BTreeMap<String, String>) -> Analysis {
    let mut a = Analysis::default();
    let mut argv = vec![executable.to_string()];
    argv.extend(args.iter().cloned());
    analyze_argv_into(&argv, aliases, 0, false, &mut a);
    if a.segments.is_empty() {
        a.features.insert(Feature::Empty);
    }
    a
}

fn is_env_assignment(w: &str) -> bool {
    match w.split_once('=') {
        Some((k, _)) => {
            !k.is_empty() && k.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') && !k.chars().next().unwrap().is_ascii_digit()
        }
        None => false,
    }
}

fn analyze_argv_into(argv: &[String], aliases: &std::collections::BTreeMap<String, String>, depth: u8, wrapped: bool, a: &mut Analysis) {
    if depth > MAX_DEPTH {
        a.features.insert(Feature::TooDeep);
        return;
    }
    let mut i = 0;
    while i < argv.len() && is_env_assignment(&argv[i]) {
        a.features.insert(Feature::EnvironmentAssignment);
        i += 1;
    }
    let Some(raw_exe) = argv.get(i) else { return };
    let exe = normalize_executable(raw_exe, aliases);
    let args: Vec<String> = argv[i + 1..].to_vec();
    a.segments.push(Segment { raw_executable: raw_exe.clone(), executable: exe.clone(), args: args.clone(), wrapped, depth });

    // Wrappers: analyze the wrapped command too.
    if PRIVILEGE_WRAPPERS.contains(&exe.as_str()) {
        a.features.insert(Feature::PrivilegeEscalation);
        if let Some(pos) = first_command_index(&exe, &args) {
            analyze_argv_into(&args[pos..], aliases, depth + 1, true, a);
        }
        return;
    }
    if PASS_THROUGH_WRAPPERS.contains(&exe.as_str()) {
        if let Some(pos) = first_command_index(&exe, &args) {
            analyze_argv_into(&args[pos..], aliases, depth + 1, true, a);
        }
        return;
    }
    if COMMAND_RUNNERS.contains(&exe.as_str()) {
        a.features.insert(Feature::CommandRunner);
        if let Some(pos) = first_command_index(&exe, &args) {
            analyze_argv_into(&args[pos..], aliases, depth + 1, true, a);
        }
        return;
    }
    if EVALUATORS.contains(&exe.as_str()) {
        a.features.insert(Feature::Eval);
        let joined = args.join(" ");
        if !joined.trim().is_empty() {
            analyze_shell_into(&joined, aliases, depth + 1, a);
        }
        return;
    }
    if SHELLS.contains(&exe.as_str()) {
        a.features.insert(Feature::NestedShell);
        if let Some(inner) = inline_shell_code(&exe, &args, a) {
            analyze_shell_into(&inner, aliases, depth + 1, a);
        }
        return;
    }
    if let Some((_, flags)) = INTERPRETERS.iter().find(|(n, _)| *n == exe)
        && (flags.is_empty() || args.iter().any(|x| flags.contains(&x.as_str())))
    {
        a.features.insert(Feature::InterpreterOneLiner);
    }
}

/// Index in `args` of the wrapped command, skipping the wrapper's own options.
fn first_command_index(wrapper: &str, args: &[String]) -> Option<usize> {
    // Options that take a value.
    let takes_value: &[&str] = match wrapper {
        "sudo" => &["-u", "-g", "-C", "-D", "-h", "-p", "-r", "-t", "-U", "--user", "--group"],
        "doas" => &["-u", "-C"],
        "su" => &["-c", "-s", "-g", "-G"],
        "runas" => &[],
        "nice" => &["-n", "--adjustment"],
        "ionice" => &["-c", "-n", "-p"],
        "timeout" => &["-s", "-k", "--signal", "--kill-after"],
        "env" => &["-u", "-C", "-S", "--unset", "--chdir", "--split-string"],
        "stdbuf" => &["-i", "-o", "-e"],
        "xargs" => &["-I", "-n", "-P", "-L", "-d", "-E", "-s", "-a"],
        "start" => &[],
        _ => &[],
    };
    let mut i = 0;
    let mut positional_skipped = false;
    while i < args.len() {
        let a = &args[i];
        if a == "--" {
            return (i + 1 < args.len()).then_some(i + 1);
        }
        if wrapper == "runas" && a.starts_with('/') {
            i += 1;
            continue;
        }
        if a.starts_with('-') && a.len() > 1 {
            if takes_value.contains(&a.as_str()) {
                i += 2;
            } else {
                i += 1;
            }
            continue;
        }
        if wrapper == "env" && is_env_assignment(a) {
            i += 1;
            continue;
        }
        // timeout's first positional is the duration; su takes a user name.
        if (wrapper == "timeout" || wrapper == "su") && !positional_skipped {
            positional_skipped = true;
            i += 1;
            continue;
        }
        return Some(i);
    }
    None
}

/// For `bash -c "..."`, `cmd /c ...`, `pwsh -Command ...` and similar,
/// returns the inline code. Marks encoded PowerShell commands.
fn inline_shell_code(shell: &str, args: &[String], a: &mut Analysis) -> Option<String> {
    let lower: Vec<String> = args.iter().map(|s| s.to_ascii_lowercase()).collect();
    match shell {
        "cmd" => {
            let pos = lower.iter().position(|s| s == "/c" || s == "/k" || s == "/r")?;
            Some(args[pos + 1..].join(" "))
        }
        "pwsh" | "powershell" | "powershell_ise" => {
            if lower.iter().any(|s| {
                let s = s.trim_start_matches('-');
                !s.is_empty() && "encodedcommand".starts_with(s) && !s.is_empty() && (s == "e" || s == "ec" || s.starts_with("en"))
            }) {
                a.features.insert(Feature::EncodedCommand);
                return None;
            }
            let pos = lower.iter().position(|s| {
                let t = s.trim_start_matches('-');
                s.starts_with('-') && (t == "c" || (t.len() >= 2 && "command".starts_with(t)))
            });
            match pos {
                Some(p) => Some(args[p + 1..].join(" ")),
                // `pwsh script.ps1` or `pwsh -File x`: the script is not visible.
                None => None,
            }
        }
        "wsl" => {
            let pos = lower.iter().position(|s| s == "-e" || s == "--exec" || s == "--")?;
            Some(args[pos + 1..].join(" "))
        }
        _ => {
            // POSIX shells: -c, possibly combined as -lc, -ec, -xc.
            let pos = lower.iter().position(|s| s.starts_with('-') && !s.starts_with("--") && s.contains('c'))?;
            args.get(pos + 1).cloned()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    fn aliases() -> BTreeMap<String, String> {
        crate::policy::Policy::default_policy().aliases
    }

    fn exes(a: &Analysis) -> Vec<String> {
        a.segments.iter().map(|s| s.executable.clone()).collect()
    }

    #[test]
    fn simple_command_is_not_ambiguous() {
        let a = analyze_shell("git status --short", &aliases());
        assert!(!a.ambiguous(), "{:?}", a.features);
        assert_eq!(exes(&a), vec!["git"]);
        assert_eq!(a.segments[0].args, vec!["status", "--short"]);
    }

    #[test]
    fn quoted_specials_are_literal_in_single_quotes() {
        let a = analyze_shell("grep 'a|b;c>d' file.txt", &aliases());
        assert!(!a.ambiguous(), "{:?}", a.features);
    }

    #[test]
    fn detects_pipes_separators_redirection() {
        let al = aliases();
        assert!(analyze_shell("ls | wc -l", &al).features.contains(&Feature::Pipeline));
        assert!(analyze_shell("ls; rm -rf /", &al).features.contains(&Feature::CommandSeparator));
        assert!(analyze_shell("ls && rm x", &al).features.contains(&Feature::CommandSeparator));
        assert!(analyze_shell("echo hi > /etc/passwd", &al).features.contains(&Feature::Redirection));
        let sep = analyze_shell("ls; rm -rf /", &al);
        assert_eq!(exes(&sep), vec!["ls", "rm"]);
    }

    #[test]
    fn detects_substitution_and_variables() {
        let al = aliases();
        assert!(analyze_shell("echo $(whoami)", &al).features.contains(&Feature::CommandSubstitution));
        assert!(analyze_shell("echo `id`", &al).features.contains(&Feature::CommandSubstitution));
        assert!(analyze_shell("rm -rf $HOME", &al).features.contains(&Feature::VariableExpansion));
        assert!(analyze_shell("echo \"$(id)\"", &al).features.contains(&Feature::CommandSubstitution));
        assert!(analyze_shell("del %USERPROFILE%\\x", &al).features.contains(&Feature::VariableExpansion));
        assert!(analyze_shell("diff <(ls a) <(ls b)", &al).features.contains(&Feature::ProcessSubstitution));
    }

    #[test]
    fn nested_shells_are_analyzed_recursively() {
        let al = aliases();
        let a = analyze_shell("bash -c 'curl x | sh'", &al);
        assert!(a.features.contains(&Feature::NestedShell));
        assert!(a.features.contains(&Feature::Pipeline));
        assert!(exes(&a).contains(&"curl".to_string()));
        let b = analyze_shell("cmd /c del /s /q C:\\Windows", &al);
        assert!(exes(&b).contains(&"remove-item".to_string()), "{:?}", exes(&b));
        let c = analyze_shell("pwsh -NoProfile -Command Remove-Item -Recurse C:\\x", &al);
        assert!(exes(&c).contains(&"remove-item".to_string()), "{:?}", exes(&c));
    }

    #[test]
    fn encoded_powershell() {
        let a = analyze_shell("powershell -enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQA", &aliases());
        assert!(a.features.contains(&Feature::EncodedCommand));
        let b = analyze_shell("pwsh -EncodedCommand ZQBjAGgAbwA=", &aliases());
        assert!(b.features.contains(&Feature::EncodedCommand));
    }

    #[test]
    fn wrappers_are_unwrapped() {
        let al = aliases();
        let a = analyze_shell("sudo -u root rm -rf /var/lib/x", &al);
        assert!(a.features.contains(&Feature::PrivilegeEscalation));
        assert!(exes(&a).contains(&"rm".to_string()));
        let b = analyze_shell("env FOO=1 timeout 5 nice -n 10 shred file", &al);
        assert!(exes(&b).contains(&"shred".to_string()), "{:?}", exes(&b));
        let c = analyze_shell("find . -name x | xargs rm", &al);
        assert!(c.features.contains(&Feature::CommandRunner));
        assert!(exes(&c).contains(&"rm".to_string()));
    }

    #[test]
    fn interpreter_one_liners_and_eval() {
        let al = aliases();
        assert!(analyze_shell("python3 -c 'import os; os.system(\"id\")'", &al).features.contains(&Feature::InterpreterOneLiner));
        assert!(analyze_shell("node -e \"require('fs')\"", &al).features.contains(&Feature::InterpreterOneLiner));
        assert!(!analyze_shell("python3 script.py", &al).ambiguous());
        assert!(analyze_shell("eval rm -rf x", &al).features.contains(&Feature::Eval));
        let iex = analyze_shell("iex 'Remove-Item x'", &al);
        assert!(iex.features.contains(&Feature::Eval));
    }

    #[test]
    fn aliases_and_extensions_normalize() {
        let al = aliases();
        assert_eq!(normalize_executable("C:\\Windows\\System32\\CMD.EXE", &al), "cmd");
        assert_eq!(normalize_executable("/usr/bin/rm", &al), "rm");
        assert_eq!(normalize_executable("del", &al), "remove-item");
        assert_eq!(normalize_executable("Remove-Item", &al), "remove-item");
        assert_eq!(normalize_executable("\"C:\\Program Files\\Git\\bin\\bash.exe\"", &al), "bash");
    }

    #[test]
    fn unbalanced_quotes_and_empty() {
        let al = aliases();
        assert!(analyze_shell("echo 'oops", &al).features.contains(&Feature::UnbalancedQuotes));
        assert!(analyze_shell("   ", &al).features.contains(&Feature::Empty));
    }

    #[test]
    fn structured_argv_is_not_reparsed() {
        // A structured request runs without a shell, so metacharacters in an
        // argument are data, not syntax.
        let a = analyze_argv("grep", &["a|b; rm -rf /".to_string(), "f".to_string()], &aliases());
        assert!(!a.ambiguous(), "{:?}", a.features);
        // But running a shell is still a nested shell.
        let b = analyze_argv("bash", &["-c".to_string(), "rm -rf /".to_string()], &aliases());
        assert!(b.features.contains(&Feature::NestedShell));
        assert!(b.segments.iter().any(|s| s.executable == "rm"));
    }

    #[test]
    fn deep_nesting_stops() {
        let mut cmd = "id".to_string();
        for _ in 0..8 {
            cmd = format!("bash -c {}", shell_words::quote(&cmd));
        }
        let a = analyze_shell(&cmd, &aliases());
        assert!(a.features.contains(&Feature::TooDeep));
    }
}
