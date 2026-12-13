#![forbid(unsafe_code)]
#![deny(clippy::all)]

//! Deep structural malware, polyglot, SSTI, and container scanner for AI weight artifacts.

pub mod gguf;
pub mod magic;
pub mod onnx_json;
pub mod safetensors;

use serde::{Deserialize, Serialize};
use std::path::Path;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MalwareScanReport {
    pub path: String,
    pub safe: bool,
    pub format_checked: String,
    pub findings: Vec<String>,
    pub warnings: Vec<String>,
}

/// Deep fail-closed malware, polyglot, SSTI, and container-structure scan on a single file.
pub fn scan_artifact_deep(file_path: &Path) -> MalwareScanReport {
    let default_name = file_path
        .file_name()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_else(|| file_path.display().to_string());
    scan_artifact_deep_as(file_path, &default_name)
}

/// Deep fail-closed scan on `file_path` while dispatching format checks using `logical_name`.
///
/// Use this when scanning a temporary staging file (for example `.weights.safetensors.123.tmp`)
/// whose on-disk extension is `.tmp` rather than the final artifact format.
pub fn scan_artifact_deep_as(file_path: &Path, logical_name: &str) -> MalwareScanReport {
    let logical_path = Path::new(logical_name);
    let name = logical_path
        .file_name()
        .map(|s| s.to_string_lossy().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| {
            file_path
                .file_name()
                .map(|s| s.to_string_lossy().to_string())
                .unwrap_or_else(|| file_path.display().to_string())
        });

    let meta = match std::fs::symlink_metadata(file_path) {
        Ok(m) => m,
        Err(e) => {
            return MalwareScanReport {
                path: name,
                safe: false,
                format_checked: "missing".into(),
                findings: vec![format!("Cannot inspect target path: {e}")],
                warnings: vec![],
            };
        }
    };
    if meta.file_type().is_symlink() {
        return MalwareScanReport {
            path: name,
            safe: false,
            format_checked: "symlink".into(),
            findings: vec!["Symlink rejected to prevent archive/filesystem escape.".into()],
            warnings: vec![],
        };
    }
    if !meta.is_file() {
        return MalwareScanReport {
            path: name,
            safe: false,
            format_checked: "non_regular".into(),
            findings: vec!["Target path is not a regular file.".into()],
            warnings: vec![],
        };
    }

    let size = meta.len();
    let ext = logical_path
        .extension()
        .map(|e| format!(".{}", e.to_string_lossy().to_ascii_lowercase()))
        .unwrap_or_default();

    let mut findings = magic::scan_magic_and_archives(file_path, &name);
    let mut warnings = Vec::new();
    let format_checked = match ext.as_str() {
        ".safetensors" => {
            let (f, w) = safetensors::validate_safetensors_structure(file_path, size);
            findings.extend(f);
            warnings.extend(w);
            "safetensors"
        }
        ".gguf" => {
            let (f, w) = gguf::validate_gguf_structure(file_path, size);
            findings.extend(f);
            warnings.extend(w);
            "gguf"
        }
        ".json" => {
            let (f, w) = onnx_json::validate_json_config(file_path, &name);
            findings.extend(f);
            warnings.extend(w);
            "json"
        }
        ".onnx" => {
            let (f, w) = onnx_json::validate_onnx_safety(file_path);
            findings.extend(f);
            warnings.extend(w);
            "onnx"
        }
        _ => "generic",
    };

    MalwareScanReport {
        path: name,
        safe: findings.is_empty(),
        format_checked: format_checked.to_string(),
        findings,
        warnings,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scan_artifact_deep_as_dispatches_format_checks_on_tmp_files() {
        let dir = tempfile::tempdir().expect("tempdir");
        let tmp_json = dir.path().join(".tokenizer_config.json.42.tmp");
        std::fs::write(
            &tmp_json,
            br#"{"chat_template": "{{ cycler.__init__.__globals__.os.popen('id').read() }}"}"#,
        )
        .expect("write tmp json");

        let report = scan_artifact_deep_as(&tmp_json, "subdir/tokenizer_config.json");
        assert_eq!(report.format_checked, "json");
        assert!(!report.safe, "SSTI inside .tmp JSON must be caught");
    }
}
