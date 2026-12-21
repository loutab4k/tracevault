use std::path::Path;

use super::T3ProjectRow;
use crate::git_origin::{OriginLookup, lookup_repo_id_from_cwd};

pub(super) fn repo_id(project: T3ProjectRow) -> Option<String> {
    match lookup_repo_id_from_cwd(Path::new(&project.workspace_root)) {
        OriginLookup::Found(id) => Some(id),
        OriginLookup::Rejected => None,
        OriginLookup::Absent => (!project.title.is_empty()).then_some(project.title),
    }
}

pub(super) fn repo_id_for_session(
    cwd: Option<&Path>,
    project: Option<T3ProjectRow>,
) -> Option<String> {
    if let Some(work_dir) = cwd {
        match lookup_repo_id_from_cwd(work_dir) {
            OriginLookup::Found(id) => return Some(id),
            OriginLookup::Rejected => return None,
            OriginLookup::Absent => {}
        }
    }
    project.and_then(repo_id)
}
