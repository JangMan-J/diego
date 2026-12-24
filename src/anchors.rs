//! Doc cross-reference anchor sheet: a compact, typed view of the symbols, types, fields,
//! dispatch keys, and string literals a binary exposes, keyed for joining against
//! documentation term indexes (e.g. JohnWiki `tags.jsonl`).

use crate::image::BinaryImage;
use crate::{
    Arch, BinaryFormat, CallGraph, FunctionIndex, IndexKind, NameOrigin, VtableKind,
    detect_dispatch, extract_rtti, extract_strings, extract_vtables, isa,
};
use anyhow::Result;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, HashSet, VecDeque};
use std::path::Path;

pub const SCHEMA: &str = "diego.anchors/1";

#[derive(Debug, Clone, Default)]
pub struct AnchorOptions {
    /// Function selectors (name, 0x<va>, substring; regex when `regex` is set).
    /// Empty = whole-binary anchors.
    pub functions: Vec<String>,
    pub regex: bool,
    /// Callee hops around selected functions (0 = selected functions only).
    pub depth: usize,
    /// Minimum literal byte length.
    pub min_len: usize,
    /// Total anchor cap (0 = no limit).
    pub limit: usize,
    /// Include string literal anchors.
    pub strings: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnchorBinary {
    pub path: String,
    pub sha256: String,
    pub sha16: String,
    pub format: BinaryFormat,
    pub arch: Arch,
    pub index_kind: IndexKind,
    pub languages: Vec<String>,
    pub function_count: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnchorRecord {
    pub anchor: String,
    /// `symbol` | `type` | `field` | `vtable` | `dispatch_key` | `literal`
    pub kind: String,
    /// How the anchor was recovered (`symbol`, `metadata`, `rtti`, `string`, `data_table`, ...).
    pub origin: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub va: Option<String>,
    /// Owning/referencing function when known (symbol name, dispatch handler, scoped literal owner).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub function: Option<String>,
    /// Owning type for fields, vtable class otherwise null.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub owner: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnchorSheet {
    pub schema: String,
    pub binary: AnchorBinary,
    pub anchors: Vec<AnchorRecord>,
}

fn name_origin_label(origin: NameOrigin) -> &'static str {
    match origin {
        NameOrigin::None => "none",
        NameOrigin::Symbol => "symbol",
        NameOrigin::Metadata => "metadata",
        NameOrigin::CppVtable => "cpp_vtable",
        NameOrigin::StringTable => "string_table",
        NameOrigin::PanicLocation => "panic_location",
        NameOrigin::RustVtable => "rust_vtable",
        NameOrigin::Propagated => "propagated",
    }
}

fn vtable_origin_label(kind: VtableKind) -> &'static str {
    match kind {
        VtableKind::CppRtti => "cpp_rtti",
        VtableKind::RustTrait => "rust_trait",
    }
}

fn dispatch_origin_label(kind: crate::DispatchKind) -> &'static str {
    match kind {
        crate::DispatchKind::DataTable => "data_table",
        crate::DispatchKind::CodeRouter => "code_router",
    }
}

fn sha256_of(path: &Path) -> Result<String> {
    use std::io::Read;
    let mut file = std::fs::File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 1 << 20];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(format!("{:x}", hasher.finalize()))
}

fn record(
    anchor: impl Into<String>,
    kind: &str,
    origin: &str,
    va: Option<u64>,
    function: Option<String>,
    owner: Option<String>,
    source: Option<String>,
) -> AnchorRecord {
    AnchorRecord {
        anchor: anchor.into(),
        kind: kind.to_string(),
        origin: origin.to_string(),
        va: va.map(|v| format!("0x{v:x}")),
        function,
        owner,
        source,
    }
}

#[inline]
fn is_printable(b: u8) -> bool {
    (0x20..=0x7e).contains(&b)
}

fn token_cont(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'_' | b'$' | b'@' | b'.' | b'-' | b'/' | b':' | b'[' | b']')
}

fn token_starts(bytes: &[u8], i: usize) -> bool {
    let b = bytes[i];
    if b.is_ascii_alphanumeric() || matches!(b, b'_' | b'$' | b'@') {
        return true;
    }
    if b == b'-' && i + 1 < bytes.len() {
        let n = bytes[i + 1];
        return n.is_ascii_alphanumeric() || n == b'-' || n == b'[';
    }
    false
}

/// Classify an anchor-shaped token; `None` drops narrative words and junk.
fn token_kind(s: &str) -> Option<&'static str> {
    let b = s.as_bytes();
    if b.is_empty() || s.len() > 128 {
        return None;
    }
    if s.starts_with('-') {
        if s.starts_with("---") || s.len() > 64 {
            return None;
        }
        let rest = s.trim_start_matches('-');
        if rest.is_empty() {
            return None;
        }
        if rest.starts_with('[') {
            return rest.starts_with("[no-]").then_some("flag");
        }
        if rest.bytes().next().is_some_and(|c| c.is_ascii_lowercase()) {
            return Some("flag");
        }
        if rest.bytes().all(|c| c.is_ascii_digit()) {
            return Some("code");
        }
        return None;
    }
    if s.contains("://") {
        return None;
    }
    if s.bytes().all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == b'_')
        && (s.len() >= 4 || s.contains('_'))
    {
        return Some("env");
    }
    if s.contains('.') || s.contains('/') || s.contains(':') {
        let segs: Vec<&str> = s.split(|c| c == '.' || c == '/' || c == ':').collect();
        if segs.len() >= 2 && segs.iter().all(|seg| !seg.is_empty()) {
            return Some("dotted");
        }
    }
    if s.contains('-') && s.bytes().any(|c| c.is_ascii_digit()) {
        return Some("hyphen");
    }
    if s.contains('_') {
        return Some("snake");
    }
    if s.bytes().skip(1).any(|c| c.is_ascii_uppercase()) {
        return Some("camel");
    }
    if b[0].is_ascii_uppercase() && b[1..].iter().all(|c| c.is_ascii_lowercase()) && s.len() >= 4 {
        return Some("title");
    }
    if s.bytes().all(|c| c.is_ascii_lowercase()) && s.len() >= 4 {
        return Some("lower");
    }
    None
}

/// Anchor-shaped tokens in a byte run, with their byte offsets in the run.
fn scan_tokens(bytes: &[u8], min_len: usize) -> Vec<(String, usize)> {
    let mut out = Vec::new();
    let mut i = 0usize;
    while i < bytes.len() {
        if !token_starts(bytes, i) {
            i += 1;
            continue;
        }
        let start = i;
        i += 1;
        let flag = bytes[start] == b'-';
        while i < bytes.len() && token_cont(bytes[i]) {
            // Glued flag runs (`--setting-sources--add-dir--brief`) start a new anchor at `--`.
            if flag && i >= start + 2 && bytes[i] == b'-' && i + 1 < bytes.len() && bytes[i + 1] == b'-' {
                break;
            }
            i += 1;
        }
        let mut end = i;
        while end > start
            && matches!(bytes[end - 1], b'.' | b',' | b':' | b';' | b'/' | b'-' | b']' | b')' | b'>')
        {
            end -= 1;
        }
        if end - start < min_len {
            continue;
        }
        let Ok(s) = std::str::from_utf8(&bytes[start..end]) else {
            continue;
        };
        if !s.bytes().any(|c| c.is_ascii_alphabetic()) {
            continue;
        }
        if token_kind(s).is_some() {
            out.push((s.to_string(), start));
        }
    }
    out
}

/// Printable string prefix at `va` (NUL/control delimited), plus its byte length.
fn printable_at(img: &BinaryImage, va: u64, max_len: usize) -> Option<(Vec<u8>, u64)> {
    let bytes = img.slice_at_va(va, max_len)?;
    let end = bytes.iter().position(|&b| !is_printable(b)).unwrap_or(bytes.len());
    let trimmed_end = bytes[..end]
        .iter()
        .rposition(|&b| b != b' ')
        .map(|i| i + 1)
        .unwrap_or(0);
    (trimmed_end > 0).then(|| (bytes[..trimmed_end].to_vec(), va))
}

/// Literals referenced by one function's direct data loads (C/Rust/NUL-delimited strings).
fn scoped_function_literals(
    img: &BinaryImage,
    f: &crate::FunctionEntry,
    min_len: usize,
) -> Vec<(String, u64)> {
    let mut out = Vec::new();
    if let Some(code) = img.slice_at_va(f.start_va, f.size().min(1 << 20) as usize) {
        isa::visit_code_refs(img, f.start_va, code, |r| {
            if matches!(r.kind, isa::CodeRefKind::AddrLoad)
                && let Some((bytes, base_va)) = printable_at(img, r.target_va, 512)
            {
                for (tok, off) in scan_tokens(&bytes, min_len) {
                    out.push((tok, base_va + off as u64));
                }
            }
        });
    }
    out
}

pub fn build_anchor_sheet(
    img: &BinaryImage,
    idx: &FunctionIndex,
    options: &AnchorOptions,
) -> Result<AnchorSheet> {
    let path = idx
        .binary_path
        .canonicalize()
        .unwrap_or_else(|_| idx.binary_path.clone());
    let sha256 = sha256_of(&path)?;
    let sha16 = sha256[..16].to_string();
    let binary = AnchorBinary {
        path: path.to_string_lossy().into_owned(),
        sha256,
        sha16,
        format: idx.format,
        arch: idx.arch,
        index_kind: idx.kind,
        languages: idx.toolchain.languages.clone(),
        function_count: idx.functions.len(),
    };

    let scoped = !options.functions.is_empty();
    let mut selected: Vec<usize> = Vec::new();
    if scoped {
        let roots = idx.select(&options.functions, options.regex, 0)?;
        let idx_by_va: BTreeMap<u64, usize> = idx
            .functions
            .iter()
            .enumerate()
            .map(|(i, f)| (f.start_va, i))
            .collect();
        let mut set = BTreeSet::new();
        let mut queue = VecDeque::new();
        for f in &roots {
            if let Some(&i) = idx_by_va.get(&f.start_va)
                && set.insert(i)
            {
                queue.push_back((i, 0usize));
            }
        }
        if options.depth > 0 && !queue.is_empty() {
            let cg = CallGraph::build(img, idx);
            while let Some((cur, d)) = queue.pop_front() {
                if d >= options.depth {
                    continue;
                }
                for e in cg.callees_of(cur) {
                    if set.insert(e.callee_idx) {
                        queue.push_back((e.callee_idx, d + 1));
                    }
                }
            }
        }
        selected = set.into_iter().collect();
    }
    let selected_names: HashSet<String> = selected
        .iter()
        .map(|&i| idx.functions[i].name.clone())
        .collect();

    let mut anchors: BTreeMap<(String, String), AnchorRecord> = BTreeMap::new();
    let mut insert = |rec: AnchorRecord| {
        anchors
            .entry((rec.kind.clone(), rec.anchor.clone()))
            .or_insert(rec);
    };

    // 1. Function symbols.
    if scoped {
        for &i in &selected {
            let f = &idx.functions[i];
            if f.origin == NameOrigin::None || f.name.is_empty() {
                continue;
            }
            insert(record(
                f.name.clone(),
                "symbol",
                name_origin_label(f.origin),
                Some(f.start_va),
                Some(f.name.clone()),
                None,
                (!f.source.is_empty()).then(|| f.source.clone()),
            ));
        }
    } else {
        for f in &idx.functions {
            if f.origin == NameOrigin::None || f.name.is_empty() {
                continue;
            }
            insert(record(
                f.name.clone(),
                "symbol",
                name_origin_label(f.origin),
                Some(f.start_va),
                Some(f.name.clone()),
                None,
                (!f.source.is_empty()).then(|| f.source.clone()),
            ));
        }
    }

    // 2. Go RTTI types and struct fields (whole-binary mode only).
    if !scoped && idx.kind == IndexKind::GoPclntab && let Ok(rtti) = extract_rtti(img, idx) {
        for t in &rtti.types {
            if !t.name.is_empty() {
                insert(record(
                    t.name.clone(),
                    "type",
                    "rtti",
                    Some(t.va),
                    None,
                    None,
                    None,
                ));
            }
            for field in &t.fields {
                if !field.name.is_empty() {
                    insert(record(
                        field.name.clone(),
                        "field",
                        "rtti",
                        None,
                        None,
                        Some(t.name.clone()),
                        None,
                    ));
                }
            }
        }
    }

    // 3. Vtables.
    let vtables = extract_vtables(img, idx);
    for v in &vtables {
        if v.name.is_empty() || v.name.starts_with("rust_vtable_0x") {
            continue;
        }
        if scoped {
            let touches = v
                .slots
                .iter()
                .any(|s| selected_names.contains(&s.target_name));
            if !touches {
                continue;
            }
        }
        insert(record(
            v.name.clone(),
            "vtable",
            vtable_origin_label(v.kind),
            Some(v.va),
            None,
            None,
            None,
        ));
    }

    // 4. Dispatch table keys.
    if let Ok(groups) = detect_dispatch(img, idx, None, 2, false, 0) {
        for group in &groups {
            for entry in &group.entries {
                let handler = entry.handler_name.clone();
                let in_scope = !scoped
                    || handler
                        .as_ref()
                        .is_some_and(|name| selected_names.contains(name))
                    || selected_names.contains(&group.anchor_name);
                if !in_scope {
                    continue;
                }
                insert(record(
                    entry.key.clone(),
                    "dispatch_key",
                    dispatch_origin_label(group.kind),
                    Some(entry.key_va),
                    handler,
                    None,
                    None,
                ));
            }
        }
    }

    // 5. String literal tokens: anchor-shaped identifiers/flags/env names scanned from data
    // sections (whole binary) or referenced strings (function scope).
    if options.strings {
        let mut add_token = |tok: String, va: u64, function: Option<&str>| {
            insert(record(
                tok,
                "literal",
                "string",
                Some(va),
                function.map(str::to_string),
                None,
                None,
            ));
        };
        if scoped {
            for &i in &selected {
                let f = &idx.functions[i];
                for s in extract_strings(
                    img,
                    idx,
                    Some(std::slice::from_ref(f)),
                    options.min_len,
                    0,
                ) {
                    for (tok, off) in scan_tokens(s.value.as_bytes(), options.min_len) {
                        add_token(tok, s.va + off as u64, Some(&f.name));
                    }
                }
                for (tok, va) in scoped_function_literals(img, f, options.min_len) {
                    add_token(tok, va, Some(&f.name));
                }
            }
        } else {
            for s in extract_strings(img, idx, None, options.min_len, 0) {
                for (tok, off) in scan_tokens(s.value.as_bytes(), options.min_len) {
                    add_token(tok, s.va + off as u64, None);
                }
            }
            let mut tokens: Vec<(String, u64)> = Vec::new();
            for dr in img.data_ranges() {
                if dr.size < options.min_len {
                    continue;
                }
                let Some(bytes) = img.range_bytes(dr) else {
                    continue;
                };
                for (tok, off) in scan_tokens(bytes, options.min_len) {
                    tokens.push((tok, dr.vaddr + off as u64));
                }
            }
            for (tok, va) in tokens {
                add_token(tok, va, None);
            }
        }
    }

    let mut list: Vec<AnchorRecord> = anchors.into_values().collect();
    list.sort_by(|a, b| {
        a.anchor
            .cmp(&b.anchor)
            .then_with(|| a.kind.cmp(&b.kind))
            .then_with(|| a.va.cmp(&b.va))
    });
    if options.limit > 0 && list.len() > options.limit {
        list.truncate(options.limit);
    }

    Ok(AnchorSheet {
        schema: SCHEMA.to_string(),
        binary,
        anchors: list,
    })
}
