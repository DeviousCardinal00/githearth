use crate::pushes::valid_oid;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{collections::BTreeMap, fmt};

pub const MAX_WORKFLOW_BYTES: usize = 64 * 1024;

#[derive(Debug, PartialEq, Eq)]
pub struct Refusal {
    pub reason: &'static str,
    pub detail: String,
}

impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.reason, self.detail)
    }
}

impl std::error::Error for Refusal {}

pub(super) fn refuse(reason: &'static str, detail: impl Into<String>) -> Refusal {
    Refusal {
        reason,
        detail: detail.into(),
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Event {
    Push,
    PullRequest,
    WorkflowDispatch,
    Schedule,
}

impl Event {
    pub fn parse(name: &str) -> Result<Self, Refusal> {
        match name {
            "push" => Ok(Self::Push),
            "pull_request" => Ok(Self::PullRequest),
            "workflow_dispatch" => Ok(Self::WorkflowDispatch),
            "schedule" => Ok(Self::Schedule),
            _ => Err(refuse("unsupported_event", name)),
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::Push => "push",
            Self::PullRequest => "pull_request",
            Self::WorkflowDispatch => "workflow_dispatch",
            Self::Schedule => "schedule",
        }
    }
}

#[derive(Debug)]
pub struct Workflow {
    events: BTreeMap<Event, EventFilter>,
    pub(super) jobs: BTreeMap<String, JobSpec>,
}

impl Workflow {
    pub fn matches(&self, event: Event, branch: &str) -> bool {
        self.events.get(&event).is_some_and(|filter| {
            filter.branches.is_empty() || filter.branches.iter().any(|allowed| allowed == branch)
        })
    }
}

#[derive(Debug, Deserialize, Serialize)]
pub struct JobSpec {
    pub needs: Vec<String>,
    pub timeout_minutes: u16,
    pub steps: Vec<Step>,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Step {
    Run(String),
    Uses(Action),
}

#[derive(Debug, Deserialize, Serialize)]
pub struct Action {
    pub repository: String,
    pub path: String,
    pub commit: String,
    pub external: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Definition {
    version: u32,
    #[serde(rename = "name")]
    _name: Option<String>,
    on: EventSyntax,
    jobs: BTreeMap<String, RawJob>,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum EventSyntax {
    One(String),
    Many(Vec<String>),
    Filtered(BTreeMap<String, Option<EventFilter>>),
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct EventFilter {
    #[serde(default)]
    branches: Vec<String>,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum Needs {
    One(String),
    Many(Vec<String>),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
struct RawJob {
    #[serde(rename = "name")]
    _name: Option<String>,
    #[serde(default)]
    needs: Option<Needs>,
    runs_on: String,
    timeout_minutes: Option<u16>,
    steps: Vec<RawStep>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawStep {
    #[serde(rename = "name")]
    _name: Option<String>,
    run: Option<String>,
    uses: Option<String>,
}

fn component(name: &str) -> bool {
    !name.is_empty()
        && !matches!(name, "." | "..")
        && name
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"._-".contains(&c))
}

fn action(source: &str, external_allowlist: &[String]) -> Result<Action, Refusal> {
    let (location, pin) = source
        .rsplit_once('@')
        .filter(|(_, pin)| valid_oid(pin) && pin.bytes().any(|c| c != b'0'))
        .ok_or_else(|| refuse("action_pin_required", source))?;
    let (location, external) = location
        .strip_prefix("https://")
        .map_or((location, false), |location| (location, true));
    let parts: Vec<_> = location.split('/').collect();
    let repository_parts = if external { 3 } else { 2 };
    if parts.len() < repository_parts || !parts.iter().all(|name| component(name)) {
        return Err(refuse("unsupported_action_source", source));
    }
    let repository = if external {
        format!("https://{}", parts[..repository_parts].join("/"))
    } else {
        parts[..repository_parts].join("/")
    };
    if external && !external_allowlist.contains(&repository) {
        return Err(refuse("external_action_denied", repository));
    }
    Ok(Action {
        repository,
        path: parts[repository_parts..].join("/"),
        commit: pin.into(),
        external,
    })
}

/// Compiles a deliberately bounded GitHub Actions YAML subset. The allowlist
/// comes from installation policy, never the workflow or runner.
pub fn parse(yaml: &str, external_allowlist: &[String]) -> Result<Workflow, Refusal> {
    if yaml.len() > MAX_WORKFLOW_BYTES {
        return Err(refuse("workflow_too_large", "maximum size is 64 KiB"));
    }
    // Reject anchor definitions and alias events during parsing, before the
    // deserializer can replay a subtree or copy an aliased scalar.
    let options = serde_saphyr::options! {
        budget: serde_saphyr::budget! {
            max_anchors: 0,
            max_aliases: 0,
            max_total_scalar_bytes: MAX_WORKFLOW_BYTES,
        },
        merge_keys: serde_saphyr::MergeKeyPolicy::Error,
        reject_unsupported_tags: true,
    };
    let value: Value = serde_saphyr::from_str_with_options(yaml, options)
        .map_err(|err| refuse("invalid_yaml", err.to_string()))?;
    if value.get("version").and_then(|v| v.as_u64()) != Some(1) {
        return Err(refuse("unsupported_version", "expected integer version: 1"));
    }
    // Report an unknown event even when the event's options are also unknown.
    if let Some(events) = value.get("on") {
        if let Some(name) = events.as_str() {
            Event::parse(name)?;
        } else if let Some(names) = events.as_array() {
            for name in names.iter().filter_map(|v| v.as_str()) {
                Event::parse(name)?;
            }
        } else if let Some(names) = events.as_object() {
            for name in names.keys() {
                Event::parse(name)?;
            }
        }
    }
    if contains_expression(&value) {
        return Err(refuse("unsupported_syntax", "expressions"));
    }
    let definition: Definition = serde_json::from_value(value)
        .map_err(|err| refuse("unsupported_syntax", err.to_string()))?;
    debug_assert_eq!(definition.version, 1);
    let events = match definition.on {
        EventSyntax::One(event) => vec![(event, None)],
        EventSyntax::Many(events) => events.into_iter().map(|event| (event, None)).collect(),
        EventSyntax::Filtered(events) => events.into_iter().collect(),
    };
    let mut filters = BTreeMap::new();
    for (name, filter) in events {
        let event = Event::parse(&name)?;
        let filter = filter.unwrap_or_default();
        if (!filter.branches.is_empty() && !matches!(event, Event::Push | Event::PullRequest))
            || filter.branches.iter().any(|name| {
                name.is_empty()
                    || name
                        .chars()
                        .any(|c| c.is_whitespace() || "*?[]!+\\".contains(c))
            })
        {
            return Err(refuse("unsupported_event_filter", name));
        }
        if filters.insert(event, filter).is_some() {
            return Err(refuse("invalid_workflow", "duplicate event"));
        }
    }
    if filters.is_empty() || !(1..=64).contains(&definition.jobs.len()) {
        return Err(refuse("invalid_workflow", "expected events and 1–64 jobs"));
    }
    let mut jobs = BTreeMap::new();
    for (id, job) in definition.jobs {
        if !component(&id) || id.len() > 64 || !(1..=64).contains(&job.steps.len()) {
            return Err(refuse("invalid_workflow", "invalid job id or step count"));
        }
        if job.runs_on != "dedicated" {
            return Err(refuse("unsupported_runner", job.runs_on));
        }
        let timeout_minutes = job.timeout_minutes.unwrap_or(10);
        if !(1..=60).contains(&timeout_minutes) {
            return Err(refuse("invalid_workflow", "timeout-minutes must be 1–60"));
        }
        let needs = match job.needs {
            None => vec![],
            Some(Needs::One(id)) => vec![id],
            Some(Needs::Many(ids)) => ids,
        };
        let steps = job
            .steps
            .into_iter()
            .map(|step| match (step.run, step.uses) {
                (Some(script), None) if !script.trim().is_empty() => Ok(Step::Run(script)),
                (None, Some(source)) => action(&source, external_allowlist).map(Step::Uses),
                _ => Err(refuse("invalid_workflow", "expected one of run or uses")),
            })
            .collect::<Result<_, _>>()?;
        jobs.insert(
            id,
            JobSpec {
                needs,
                timeout_minutes,
                steps,
            },
        );
    }
    validate_graph(&jobs)?;
    Ok(Workflow {
        events: filters,
        jobs,
    })
}

fn contains_expression(value: &Value) -> bool {
    match value {
        Value::String(text) => text.contains("${{"),
        Value::Array(items) => items.iter().any(contains_expression),
        Value::Object(fields) => fields
            .iter()
            .any(|(key, value)| key.contains("${{") || contains_expression(value)),
        _ => false,
    }
}

fn validate_graph(jobs: &BTreeMap<String, JobSpec>) -> Result<(), Refusal> {
    let mut ready = std::collections::BTreeSet::new();
    for (name, job) in jobs {
        if job.needs.iter().any(|id| !jobs.contains_key(id)) {
            return Err(refuse(
                "invalid_workflow",
                format!("unknown dependency in {name}"),
            ));
        }
    }
    loop {
        let seen = ready.len();
        for (name, job) in jobs {
            if job.needs.iter().all(|need| ready.contains(need)) {
                ready.insert(name);
            }
        }
        if ready.len() == jobs.len() {
            return Ok(());
        }
        if ready.len() == seen {
            return Err(refuse("invalid_workflow", "cyclic job dependencies"));
        }
    }
}
