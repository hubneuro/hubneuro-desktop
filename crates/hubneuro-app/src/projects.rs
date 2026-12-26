//! Project folder registry, session grouping by folder, and local usage stats.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use hubneuro_core::{Session, Storage};

const PROJECTS_FILE: &str = "projects.json";
const DAY_SECS: i64 = 86_400;
pub const HEATMAP_WEEKS: usize = 36;

/// Persistent list of project folder paths pinned in the left sidebar.
pub fn projects_file_path() -> Option<PathBuf> {
    dirs::config_dir().map(|dir| dir.join("hubneuro").join(PROJECTS_FILE))
}

pub fn load_projects() -> Vec<String> {
    let Some(path) = projects_file_path() else {
        return Vec::new();
    };
    load_projects_from(&path)
}

pub fn load_projects_from(path: &Path) -> Vec<String> {
    let Ok(raw) = fs::read_to_string(path) else {
        return Vec::new();
    };
    let Ok(items) = serde_json::from_str::<Vec<String>>(&raw) else {
        return Vec::new();
    };
    dedup_paths(items)
}

pub fn save_projects(projects: &[String]) {
    let Some(path) = projects_file_path() else {
        return;
    };
    let _ = save_projects_to(&path, projects);
}

pub fn save_projects_to(path: &Path, projects: &[String]) -> std::io::Result<()> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    let clean = dedup_paths(projects.to_vec());
    let json = serde_json::to_vec_pretty(&clean).map_err(std::io::Error::other)?;
    let mut file = fs::File::create(path)?;
    file.write_all(&json)?;
    file.flush()?;
    Ok(())
}

fn dedup_paths(items: Vec<String>) -> Vec<String> {
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    for item in items {
        let trimmed = normalize_project_key(&item);
        if !trimmed.is_empty() && seen.insert(trimmed.clone()) {
            out.push(trimmed);
        }
    }
    out
}

pub fn normalize_project_key(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    if trimmed == "/" {
        return "/".to_owned();
    }
    let stripped = trimmed.trim_end_matches(['/', '\\']);
    if stripped.len() == 2 && stripped.as_bytes().get(1) == Some(&b':') {
        format!("{stripped}\\")
    } else if stripped.is_empty() {
        trimmed.to_owned()
    } else {
        stripped.to_owned()
    }
}

/// Short human-friendly folder label (basename) shown in the sidebar tree.
pub fn folder_display_name(raw_path: &str) -> String {
    let trimmed = normalize_project_key(raw_path);
    if trimmed.is_empty() {
        return "Без папки".to_owned();
    }
    Path::new(&trimmed)
        .file_name()
        .and_then(|name| name.to_str())
        .filter(|name| !name.is_empty())
        .map(str::to_owned)
        .unwrap_or(trimmed)
}

#[derive(Debug, Clone)]
pub struct ProjectGroup {
    pub path: String,
    pub name: String,
    pub sessions: Vec<Session>,
}

/// Builds the ordered sidebar tree of `folder -> sessions`.
///
/// Pinned folders appear even when they have no chats yet. Sessions from
/// additional folders are appended automatically so nothing is ever hidden.
pub fn group_sessions_by_project(
    pinned_projects: &[String],
    sessions: &[Session],
    active_workspace: &str,
) -> Vec<ProjectGroup> {
    let mut map: BTreeMap<String, Vec<Session>> = BTreeMap::new();
    let mut order: Vec<String> = Vec::new();
    let mut push_key = |key: String| {
        if !key.is_empty() && !map.contains_key(&key) {
            map.insert(key.clone(), Vec::new());
            order.push(key);
        }
    };

    for path in pinned_projects {
        push_key(normalize_project_key(path));
    }
    if !active_workspace.trim().is_empty() {
        push_key(normalize_project_key(active_workspace));
    }
    for session in sessions {
        let key = normalize_project_key(&session.workspace_root);
        let group_key = if key.is_empty() {
            "Без папки".to_owned()
        } else {
            key
        };
        if !map.contains_key(&group_key) {
            map.insert(group_key.clone(), Vec::new());
            order.push(group_key.clone());
        }
        if let Some(bucket) = map.get_mut(&group_key) {
            bucket.push(session.clone());
        }
    }

    let mut groups: Vec<ProjectGroup> = order
        .into_iter()
        .filter_map(|path| {
            let mut group_sessions = map.remove(&path)?;
            group_sessions.sort_by(|a, b| {
                b.updated_at
                    .cmp(&a.updated_at)
                    .then_with(|| b.id.cmp(&a.id))
            });
            let name = if path == "Без папки" {
                path.clone()
            } else {
                folder_display_name(&path)
            };
            Some(ProjectGroup {
                path,
                name,
                sessions: group_sessions,
            })
        })
        .collect();

    // Show folders with the most recent activity first, keeping pinned order on ties.
    groups.sort_by(|a, b| {
        let a_ts = a.sessions.first().map_or(i64::MIN, |s| s.updated_at);
        let b_ts = b.sessions.first().map_or(i64::MIN, |s| s.updated_at);
        b_ts.cmp(&a_ts)
    });
    groups
}

/// Compact Russian relative timestamp for sidebar rows (`5м`, `2ч`, `3д`).
pub fn format_relative_time(unix_secs: i64, now_secs: i64) -> String {
    let diff = now_secs.saturating_sub(unix_secs);
    if diff < 60 {
        "сейчас".to_owned()
    } else if diff < 3600 {
        format!("{}м", diff / 60)
    } else if diff < DAY_SECS {
        format!("{}ч", diff / 3600)
    } else {
        format!("{}д", diff / DAY_SECS)
    }
}

pub fn now_unix_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

#[derive(Debug, Clone, Default)]
pub struct UsageStats {
    pub projects_count: usize,
    pub sessions_count: usize,
    pub messages_count: usize,
    pub messages_7d: usize,
    pub tool_calls_count: usize,
    pub checkpoints_count: usize,
    pub undone_count: usize,
    /// `HEATMAP_WEEKS` columns × `7` rows (oldest week first), intensity level 0..=4.
    pub heatmap: Vec<[u8; 7]>,
    pub active_days: usize,
}

pub fn compute_usage_stats(
    storage: Option<&Storage>,
    pinned_projects: &[String],
    sessions: &[Session],
    now_secs: i64,
) -> UsageStats {
    let mut projects: BTreeSet<String> = pinned_projects
        .iter()
        .map(|p| normalize_project_key(p))
        .filter(|p| !p.is_empty())
        .collect();
    for session in sessions {
        let key = normalize_project_key(&session.workspace_root);
        if !key.is_empty() {
            projects.insert(key);
        }
    }

    let total_days = HEATMAP_WEEKS * 7;
    let mut daily_counts = vec![0usize; total_days];
    let today_idx = now_secs.div_euclid(DAY_SECS);
    let mut messages_count = 0usize;
    let mut messages_7d = 0usize;
    let mut tool_calls_count = 0usize;
    let mut checkpoints_count = 0usize;
    let mut undone_count = 0usize;

    if let Some(storage) = storage {
        for session in sessions {
            if let Ok(messages) = storage.list_messages(session.id) {
                messages_count += messages.len();
                for message in messages {
                    let age = now_secs.saturating_sub(message.created_at);
                    if age <= 7 * DAY_SECS {
                        messages_7d += 1;
                    }
                    let msg_day = message.created_at.div_euclid(DAY_SECS);
                    let days_ago = today_idx - msg_day;
                    if (0..total_days as i64).contains(&days_ago) {
                        let slot = total_days - 1 - days_ago as usize;
                        daily_counts[slot] += 1;
                    }
                }
            }
            if let Ok(calls) = storage.list_tool_calls(session.id) {
                tool_calls_count += calls.len();
            }
            if let Ok(checkpoints) = storage.list_checkpoints(session.id) {
                checkpoints_count += checkpoints.len();
                undone_count += checkpoints.iter().filter(|cp| cp.undone).count();
            }
        }
    }

    let max_day = daily_counts.iter().copied().max().unwrap_or(0);
    let active_days = daily_counts.iter().filter(|&&c| c > 0).count();
    let mut heatmap = Vec::with_capacity(HEATMAP_WEEKS);
    for week in 0..HEATMAP_WEEKS {
        let mut col = [0u8; 7];
        for (day, cell) in col.iter_mut().enumerate() {
            let count = daily_counts[week * 7 + day];
            *cell = bucket_level(count, max_day);
        }
        heatmap.push(col);
    }

    UsageStats {
        projects_count: projects.len(),
        sessions_count: sessions.len(),
        messages_count,
        messages_7d,
        tool_calls_count,
        checkpoints_count,
        undone_count,
        heatmap,
        active_days,
    }
}

fn bucket_level(count: usize, max_count: usize) -> u8 {
    if count == 0 || max_count == 0 {
        return 0;
    }
    let ratio = count as f32 / max_count as f32;
    if ratio <= 0.25 {
        1
    } else if ratio <= 0.5 {
        2
    } else if ratio <= 0.75 {
        3
    } else {
        4
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_session(id: i64, workspace: &str, title: &str, updated_at: i64) -> Session {
        Session {
            id,
            title: title.to_owned(),
            workspace_root: workspace.to_owned(),
            mode: "auto".to_owned(),
            model: "deepseek".to_owned(),
            created_at: updated_at,
            updated_at,
        }
    }

    #[test]
    fn folder_name_and_normalization_work_cross_platform() {
        assert_eq!(folder_display_name("/work/my-site/"), "my-site");
        assert_eq!(folder_display_name("мой проект"), "мой проект");
        assert_eq!(folder_display_name(""), "Без папки");
        assert_eq!(normalize_project_key("/work/app///"), "/work/app");
        assert_eq!(normalize_project_key("C:\\"), "C:\\");
    }

    #[test]
    fn groups_sessions_under_projects_and_keeps_empty_pinned() {
        let pinned = vec!["/work/empty".to_owned(), "/work/alpha/".to_owned()];
        let sessions = vec![
            sample_session(1, "/work/alpha", "Старый чат", 100),
            sample_session(2, "/work/beta", "Новый проект", 300),
            sample_session(3, "/work/alpha", "Свежий чат", 200),
        ];

        let groups = group_sessions_by_project(&pinned, &sessions, "");
        assert_eq!(groups.len(), 3);
        assert_eq!(groups[0].name, "beta");
        assert_eq!(groups[1].name, "alpha");
        assert_eq!(groups[1].sessions[0].title, "Свежий чат");
        assert_eq!(groups[1].sessions[1].title, "Старый чат");
        assert_eq!(groups[2].name, "empty");
        assert!(groups[2].sessions.is_empty());
    }

    #[test]
    fn relative_time_formats_compact_russian_units() {
        assert_eq!(format_relative_time(950, 1000), "сейчас");
        assert_eq!(format_relative_time(700, 1000), "5м");
        assert_eq!(format_relative_time(1000 - 7200, 1000), "2ч");
        assert_eq!(format_relative_time(1000 - 3 * DAY_SECS, 1000), "3д");
    }

    #[test]
    fn usage_stats_counts_sessions_and_heatmap_from_sqlite() {
        let storage = Storage::in_memory().unwrap();
        let s1 = storage
            .create_session("Чат 1", "/work/app", "code", "deepseek")
            .unwrap();
        storage.add_message(s1, "user", "Привет").unwrap();
        storage.add_message(s1, "assistant", "Здравствуйте").unwrap();
        let sessions = storage.list_sessions().unwrap();
        let now = sessions[0].updated_at;

        let stats = compute_usage_stats(Some(&storage), &["/work/other".to_owned()], &sessions, now);
        assert_eq!(stats.projects_count, 2);
        assert_eq!(stats.sessions_count, 1);
        assert_eq!(stats.messages_count, 2);
        assert_eq!(stats.messages_7d, 2);
        assert_eq!(stats.active_days, 1);
        assert_eq!(stats.heatmap.len(), HEATMAP_WEEKS);
        assert_eq!(stats.heatmap[HEATMAP_WEEKS - 1][6], 4);
    }

    #[test]
    fn projects_roundtrip_deduplicates_paths() {
        let dir = std::env::temp_dir().join(format!(
            "hubneuro-projects-test-{}",
            std::process::id()
        ));
        let path = dir.join("projects.json");
        save_projects_to(
            &path,
            &[
                "/work/one/".to_owned(),
                "/work/one".to_owned(),
                "/work/два".to_owned(),
            ],
        )
        .unwrap();
        let loaded = load_projects_from(&path);
        assert_eq!(loaded, vec!["/work/one", "/work/два"]);
        let _ = fs::remove_dir_all(&dir);
    }
}
