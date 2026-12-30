use crate::models::{FileInfo, PurposeRisk};
use std::collections::HashSet;

const LOCALE_CONTAINERS: &[&str] = &[
    "locale",
    "locales",
    "l10n",
    "i18n",
    "localization",
    "localizations",
    "lang",
    "langs",
];

/// Evaluate purpose risk (locale variants or sibling-module same role) to avoid
/// auto-marking intentional multi-locale or multi-product files for deletion.
pub fn evaluate_purpose_risk(files: &[FileInfo]) -> PurposeRisk {
    if files.len() < 2 {
        return PurposeRisk::None;
    }

    if looks_like_locale_variants(files) || looks_like_path_locale_variants(files) {
        return PurposeRisk::LocaleVariants;
    }

    if looks_like_sibling_module_role(files) {
        return PurposeRisk::MultiProductRole;
    }

    PurposeRisk::None
}

/// Sort files in a duplicate group so index 0 is the best copy to keep:
/// local > network, shorter path > longer path, non-copy name > copy/副本, newer mtime > older.
pub fn sort_for_keep_preference(files: &mut [FileInfo]) {
    files.sort_by(|a, b| {
        a.is_network
            .cmp(&b.is_network)
            .then_with(|| a.path_key.len().cmp(&b.path_key.len()))
            .then_with(|| is_copy_name(&a.name).cmp(&is_copy_name(&b.name)))
            .then_with(|| b.mtime_epoch.cmp(&a.mtime_epoch))
            .then_with(|| a.path_key.cmp(&b.path_key))
    });
}

fn is_copy_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower.contains(" copy")
        || lower.contains("_copy")
        || lower.contains("-copy")
        || name.contains("副本")
        || lower.contains(" (1)")
        || lower.contains(" (2)")
}

fn parse_locale_token(token: &str) -> Option<String> {
    let parts: Vec<&str> = token.split(['_', '-']).collect();
    if parts.len() < 2 {
        return None;
    }
    let lang = parts[0];
    let region = parts[1];
    if !(2..=3).contains(&lang.len()) || !lang.chars().all(|c| c.is_ascii_alphabetic()) {
        return None;
    }
    let region_ok = (region.len() == 2 && region.chars().all(|c| c.is_ascii_uppercase()))
        || (region.len() >= 4
            && region.chars().next().map(|c| c.is_ascii_uppercase()).unwrap_or(false)
            && !region.chars().all(|c| c.is_ascii_digit()));
    if !region_ok {
        return None;
    }
    Some(format!("{}_{}", lang.to_ascii_lowercase(), region))
}

fn looks_like_locale_variants(files: &[FileInfo]) -> bool {
    let mut tags = HashSet::new();
    for f in files {
        let stem = f
            .path
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or(&f.name);
        let found = stem
            .split(['.', '-', '_'])
            .collect::<Vec<_>>()
            .windows(2)
            .rev()
            .find_map(|w| parse_locale_token(&format!("{}_{}", w[0], w[1])));
        match found {
            Some(tag) => {
                tags.insert(tag);
            }
            None => return false,
        }
    }
    tags.len() > 1
}

fn looks_like_path_locale_variants(files: &[FileInfo]) -> bool {
    let mut slots = HashSet::new();
    let mut present = 0usize;
    for f in files {
        let comps: Vec<&str> = f
            .path_key
            .split(['/', '\\'])
            .filter(|c| !c.is_empty())
            .collect();
        let mut slot = None;
        for (i, comp) in comps.iter().enumerate() {
            let lower = comp.to_ascii_lowercase();
            if lower.ends_with(".lproj") {
                slot = Some(lower);
                break;
            }
            if LOCALE_CONTAINERS.contains(&lower.as_str()) && i + 1 < comps.len() {
                if i + 1 == comps.len() - 1 {
                    slot = Some("__default__".to_string());
                } else {
                    slot = Some(comps[i + 1].to_ascii_lowercase());
                }
                break;
            }
            if i + 1 < comps.len() {
                if let Some(tag) = parse_locale_token(comp) {
                    slot = Some(tag);
                    break;
                }
            }
        }
        if let Some(s) = slot {
            present += 1;
            slots.insert(s);
        }
    }
    if present < 2 || slots.len() <= 1 {
        return false;
    }
    let names: HashSet<String> = files.iter().map(|f| f.name.to_ascii_lowercase()).collect();
    names.len() == 1
}

fn looks_like_sibling_module_role(files: &[FileInfo]) -> bool {
    let names: HashSet<String> = files.iter().map(|f| f.name.to_ascii_lowercase()).collect();
    if names.len() != 1 {
        return false;
    }
    let split_paths: Vec<Vec<&str>> = files
        .iter()
        .map(|f| {
            f.path_key
                .split(['/', '\\'])
                .filter(|c| !c.is_empty())
                .collect()
        })
        .collect();
    if split_paths.is_empty() {
        return false;
    }
    let mut prefix_len = split_paths[0].len().saturating_sub(1);
    for comps in &split_paths[1..] {
        let limit = prefix_len.min(comps.len().saturating_sub(1));
        let mut i = 0;
        while i < limit && split_paths[0][i].eq_ignore_ascii_case(comps[i]) {
            i += 1;
        }
        prefix_len = i;
    }
    if prefix_len < 3 {
        return false;
    }
    let mut modules = HashSet::new();
    let mut expected_rel: Option<String> = None;
    for comps in &split_paths {
        let rest = &comps[prefix_len..];
        if rest.len() < 3 {
            return false;
        }
        modules.insert(rest[0].to_ascii_lowercase());
        let rel = rest[1..].join("/").to_ascii_lowercase();
        match &expected_rel {
            Some(prev) if prev != &rel => return false,
            None => expected_rel = Some(rel),
            _ => {}
        }
    }
    modules.len() >= 2
}
