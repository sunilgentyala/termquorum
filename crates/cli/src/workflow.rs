//! Workflows: a dependency graph (DAG) of agent jobs, run by the CLI.
//!
//! Each step is one structured command run as a registered agent, so every
//! step goes through QuorumGuard, approvals and the audit log like any other
//! agent job. Steps whose dependencies have all completed run in parallel. A
//! failed, denied, cancelled or expired step skips everything that depends
//! on it.
//!
//! The runner lives in the CLI process in 0.1.0. If the CLI exits, steps
//! already started keep running in the daemon, but no new steps start. Each
//! run's state is saved under the data directory for `workflow status`.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use termquorum_protocol::*;

use crate::output::{print_json, short, table};
use crate::{Ctx, Result, WorkflowCmd, exit, fail, rpc_err};

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkflowFile {
    pub name: String,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(rename = "step")]
    pub steps: Vec<Step>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Step {
    pub id: String,
    pub agent: String,
    pub executable: String,
    #[serde(default)]
    pub args: Vec<String>,
    /// Relative paths are resolved from the workflow file's directory.
    #[serde(default)]
    pub cwd: Option<String>,
    #[serde(default)]
    pub environment: EnvironmentClass,
    #[serde(default)]
    pub needs: Vec<String>,
    #[serde(default)]
    pub timeout_secs: Option<u64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StepState {
    Waiting,
    Running,
    WaitingForApproval,
    Completed,
    Failed,
    Skipped,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StepRecord {
    pub id: String,
    pub agent: String,
    pub command: String,
    pub state: StepState,
    pub job_id: Option<String>,
    pub approval_id: Option<String>,
    pub detail: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RunRecord {
    pub run_id: String,
    pub workflow: String,
    pub file: String,
    pub started_at: String,
    pub finished_at: Option<String>,
    pub ok: Option<bool>,
    pub steps: Vec<StepRecord>,
}

/// Parse and check a workflow: unique ids, known dependencies, no cycles.
/// Returns the steps in a valid execution order.
pub fn load(path: &Path) -> Result<(WorkflowFile, Vec<String>)> {
    let text = std::fs::read_to_string(path)?;
    let wf: WorkflowFile = toml::from_str(&text).map_err(|e| fail(exit::USAGE, format!("{}: {e}", path.display())))?;
    let order = check(&wf)?;
    Ok((wf, order))
}

pub fn check(wf: &WorkflowFile) -> Result<Vec<String>> {
    if wf.steps.is_empty() {
        return Err(fail(exit::USAGE, "the workflow has no steps"));
    }
    let mut ids = HashSet::new();
    for s in &wf.steps {
        if s.id.is_empty() || !s.id.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_') {
            return Err(fail(exit::USAGE, format!("step id {:?} must use letters, digits, '-' or '_'", s.id)));
        }
        if !ids.insert(s.id.as_str()) {
            return Err(fail(exit::USAGE, format!("step id {} is used twice", s.id)));
        }
    }
    for s in &wf.steps {
        for n in &s.needs {
            if !ids.contains(n.as_str()) {
                return Err(fail(exit::USAGE, format!("step {} needs unknown step {n}", s.id)));
            }
            if n == &s.id {
                return Err(fail(exit::USAGE, format!("step {} depends on itself", s.id)));
            }
        }
    }
    // Kahn's algorithm, in file order for ties so the order is stable.
    let mut indeg: BTreeMap<&str, usize> = wf.steps.iter().map(|s| (s.id.as_str(), s.needs.len())).collect();
    let mut order = Vec::new();
    loop {
        let ready: Vec<&str> = wf.steps.iter().map(|s| s.id.as_str()).filter(|id| indeg.get(id) == Some(&0)).collect();
        if ready.is_empty() {
            break;
        }
        for id in ready {
            indeg.remove(id);
            order.push(id.to_string());
            for s in &wf.steps {
                if s.needs.iter().any(|n| n == id)
                    && let Some(d) = indeg.get_mut(s.id.as_str())
                {
                    *d -= 1;
                }
            }
        }
    }
    if !indeg.is_empty() {
        let stuck: Vec<&str> = indeg.keys().copied().collect();
        return Err(fail(exit::USAGE, format!("the workflow has a dependency cycle among: {}", stuck.join(", "))));
    }
    Ok(order)
}

fn runs_dir(ctx: &Ctx) -> PathBuf {
    ctx.paths.data_dir.join("workflows")
}

fn save(ctx: &Ctx, r: &RunRecord) -> Result<()> {
    let dir = runs_dir(ctx);
    termquorum_protocol::paths::ensure_private_dir(&dir)?;
    termquorum_protocol::paths::write_private_file(&dir.join(format!("{}.json", r.run_id)), serde_json::to_string_pretty(r)?.as_bytes())?;
    Ok(())
}

fn token_for(agent: &str) -> Option<String> {
    let specific = format!("TERMQUORUM_AGENT_TOKEN_{}", agent.to_ascii_uppercase().replace(['-', '.'], "_"));
    std::env::var(specific).ok().or_else(|| std::env::var("TERMQUORUM_AGENT_TOKEN").ok()).filter(|t| !t.is_empty())
}

pub async fn run_cmd(ctx: &Ctx, cmd: WorkflowCmd) -> Result<i32> {
    match cmd {
        WorkflowCmd::Validate { file } => {
            let (wf, order) = load(&file)?;
            ctx.out.value(&serde_json::json!({"ok": true, "name": wf.name, "description": wf.description, "order": order}), || {
                format!("{}: {} steps, valid; order {}", wf.name, wf.steps.len(), order.join(" then "))
            });
            Ok(exit::OK)
        }
        WorkflowCmd::List => {
            let mut runs: Vec<RunRecord> = Vec::new();
            if let Ok(rd) = std::fs::read_dir(runs_dir(ctx)) {
                for e in rd.flatten() {
                    if let Ok(t) = std::fs::read_to_string(e.path())
                        && let Ok(r) = serde_json::from_str::<RunRecord>(&t)
                    {
                        runs.push(r);
                    }
                }
            }
            runs.sort_by(|a, b| b.started_at.cmp(&a.started_at));
            if ctx.out.json {
                print_json(&runs);
            } else {
                table(
                    &["RUN", "WORKFLOW", "STARTED", "RESULT"],
                    runs.iter()
                        .map(|r| {
                            let res = match r.ok {
                                Some(true) => "completed",
                                Some(false) => "failed",
                                None => "not finished",
                            };
                            vec![short(&r.run_id), r.workflow.clone(), r.started_at.clone(), res.into()]
                        })
                        .collect(),
                );
            }
            Ok(exit::OK)
        }
        WorkflowCmd::Status { run } => {
            let dir = runs_dir(ctx);
            let mut hit = None;
            if let Ok(rd) = std::fs::read_dir(&dir) {
                for e in rd.flatten() {
                    let name = e.file_name().to_string_lossy().to_string();
                    if name.starts_with(&run) && name.ends_with(".json") {
                        if hit.is_some() {
                            return Err(fail(exit::USAGE, format!("more than one run matches {run}")));
                        }
                        hit = Some(e.path());
                    }
                }
            }
            let path = hit.ok_or_else(|| fail(exit::NOT_FOUND, format!("no workflow run matches {run}")))?;
            let r: RunRecord = serde_json::from_str(&std::fs::read_to_string(path)?)?;
            print_run(ctx, &r);
            Ok(exit::OK)
        }
        WorkflowCmd::Run { file } => {
            let (wf, _order) = load(&file)?;
            let base = std::path::absolute(&file)?.parent().map(Path::to_path_buf).unwrap_or_else(|| PathBuf::from("."));
            for s in &wf.steps {
                if token_for(&s.agent).is_none() {
                    return Err(fail(
                        exit::USAGE,
                        format!(
                            "no token for agent {}: set TERMQUORUM_AGENT_TOKEN_{} or TERMQUORUM_AGENT_TOKEN",
                            s.agent,
                            s.agent.to_ascii_uppercase().replace(['-', '.'], "_")
                        ),
                    ));
                }
            }
            let (c, _ev) = ctx.client().await?;
            let mut rec = RunRecord {
                run_id: uuid::Uuid::new_v4().to_string(),
                workflow: wf.name.clone(),
                file: std::path::absolute(&file)?.display().to_string(),
                started_at: format!("{:.3}", jiff::Timestamp::now()),
                finished_at: None,
                ok: None,
                steps: wf
                    .steps
                    .iter()
                    .map(|s| StepRecord {
                        id: s.id.clone(),
                        agent: s.agent.clone(),
                        command: std::iter::once(s.executable.clone()).chain(s.args.iter().cloned()).collect::<Vec<_>>().join(" "),
                        state: StepState::Waiting,
                        job_id: None,
                        approval_id: None,
                        detail: None,
                    })
                    .collect(),
            };
            save(ctx, &rec)?;
            if !ctx.out.json {
                eprintln!("workflow {} run {}", wf.name, short(&rec.run_id));
            }
            let by_id: HashMap<String, Step> = wf.steps.iter().map(|s| (s.id.clone(), s.clone())).collect();
            loop {
                let mut changed = false;
                // Skip steps whose dependencies failed or were skipped.
                let states: HashMap<String, StepState> = rec.steps.iter().map(|s| (s.id.clone(), s.state)).collect();
                for st in rec.steps.iter_mut().filter(|s| s.state == StepState::Waiting) {
                    let step = &by_id[&st.id];
                    if step.needs.iter().any(|n| matches!(states[n], StepState::Failed | StepState::Skipped)) {
                        st.state = StepState::Skipped;
                        st.detail = Some("a step it depends on did not complete".into());
                        changed = true;
                    }
                }
                // Start ready steps.
                let states: HashMap<String, StepState> = rec.steps.iter().map(|s| (s.id.clone(), s.state)).collect();
                for st in rec.steps.iter_mut().filter(|s| s.state == StepState::Waiting) {
                    let step = &by_id[&st.id];
                    if !step.needs.iter().all(|n| states[n] == StepState::Completed) {
                        continue;
                    }
                    let cwd = match &step.cwd {
                        Some(p) if Path::new(p).is_absolute() => PathBuf::from(p),
                        Some(p) => base.join(p),
                        None => base.clone(),
                    };
                    let spec = ExecSpec {
                        executable: step.executable.clone(),
                        args: step.args.clone(),
                        cwd: Some(cwd.display().to_string()),
                        target: "local".into(),
                        environment: step.environment,
                        env: Vec::new(),
                        timeout_secs: step.timeout_secs,
                    };
                    let token = token_for(&step.agent).unwrap_or_default();
                    match c.call::<JobInfo>(Request::AgentRun { agent_id: step.agent.clone(), agent_token: token, spec }).await {
                        Ok(j) => {
                            st.job_id = Some(j.id.clone());
                            st.approval_id = j.approval_id.clone();
                            st.state = StepState::Running;
                            if !ctx.out.json {
                                eprintln!("  {} started ({})", st.id, j.evaluation.decision.as_str());
                            }
                        }
                        Err(e) => {
                            st.state = StepState::Failed;
                            st.detail = Some(e.to_string());
                        }
                    }
                    changed = true;
                }
                // Poll running steps.
                for st in rec.steps.iter_mut().filter(|s| matches!(s.state, StepState::Running | StepState::WaitingForApproval)) {
                    let Some(job_id) = st.job_id.clone() else { continue };
                    let j: JobInfo = c.call(Request::JobStatus { job_id }).await.map_err(rpc_err)?;
                    let new = match j.status {
                        JobStatus::Completed => StepState::Completed,
                        JobStatus::WaitingForApproval => StepState::WaitingForApproval,
                        JobStatus::Pending | JobStatus::Running => StepState::Running,
                        _ => StepState::Failed,
                    };
                    if new != st.state {
                        if new == StepState::WaitingForApproval && !ctx.out.json {
                            eprintln!("  {} waits for approval {}", st.id, j.approval_id.clone().unwrap_or_default());
                        }
                        if matches!(new, StepState::Completed | StepState::Failed) {
                            st.detail =
                                Some(format!("{:?}{}", j.status, j.exit_code.map(|c| format!(", exit code {c}")).unwrap_or_default()));
                            if !ctx.out.json {
                                eprintln!("  {} {}", st.id, st.detail.clone().unwrap_or_default());
                            }
                        }
                        st.state = new;
                        changed = true;
                    }
                }
                if changed {
                    save(ctx, &rec)?;
                }
                let active =
                    rec.steps.iter().any(|s| matches!(s.state, StepState::Waiting | StepState::Running | StepState::WaitingForApproval));
                if !active {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(400)).await;
            }
            let ok = rec.steps.iter().all(|s| s.state == StepState::Completed);
            rec.ok = Some(ok);
            rec.finished_at = Some(format!("{:.3}", jiff::Timestamp::now()));
            save(ctx, &rec)?;
            print_run(ctx, &rec);
            Ok(if ok { exit::OK } else { exit::ERROR })
        }
    }
}

fn print_run(ctx: &Ctx, r: &RunRecord) {
    if ctx.out.json {
        print_json(r);
        return;
    }
    println!(
        "run {} of {} ({})",
        r.run_id,
        r.workflow,
        match r.ok {
            Some(true) => "completed",
            Some(false) => "failed",
            None => "not finished",
        }
    );
    table(
        &["STEP", "AGENT", "STATE", "JOB", "COMMAND", "DETAIL"],
        r.steps
            .iter()
            .map(|s| {
                vec![
                    s.id.clone(),
                    s.agent.clone(),
                    format!("{:?}", s.state),
                    s.job_id.as_deref().map(short).unwrap_or_default(),
                    s.command.clone(),
                    s.detail.clone().unwrap_or_default(),
                ]
            })
            .collect(),
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    fn wf(text: &str) -> Result<Vec<String>> {
        let w: WorkflowFile = toml::from_str(text).unwrap();
        check(&w)
    }

    #[test]
    fn orders_steps_and_rejects_bad_graphs() {
        let ok = r#"
name = "ci"
[[step]]
id = "test"
agent = "a"
executable = "cargo"
needs = ["fmt", "lint"]
[[step]]
id = "fmt"
agent = "a"
executable = "cargo"
[[step]]
id = "lint"
agent = "a"
executable = "cargo"
needs = ["fmt"]
"#;
        assert_eq!(wf(ok).unwrap(), vec!["fmt", "lint", "test"]);
        let cycle = r#"
name = "x"
[[step]]
id = "a"
agent = "a"
executable = "x"
needs = ["b"]
[[step]]
id = "b"
agent = "a"
executable = "x"
needs = ["a"]
"#;
        assert!(wf(cycle).unwrap_err().to_string().contains("cycle"));
        let unknown = "name = \"x\"\n[[step]]\nid = \"a\"\nagent = \"a\"\nexecutable = \"x\"\nneeds = [\"zz\"]\n";
        assert!(wf(unknown).unwrap_err().to_string().contains("unknown step"));
        let dup = "name = \"x\"\n[[step]]\nid = \"a\"\nagent = \"a\"\nexecutable = \"x\"\n[[step]]\nid = \"a\"\nagent = \"a\"\nexecutable = \"y\"\n";
        assert!(wf(dup).unwrap_err().to_string().contains("twice"));
    }
}
