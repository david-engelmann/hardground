//! Exact, n-gram / MinHash, and structural AST cross-split leakage detection.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use serde_json::Value;

use crate::digest::blake3_hex;
use crate::schema::{
    LeakageKind, LeakageReport, LeakageViolation, SplitConfig, SplitName, TaskDomain, VtbTask,
};

/// Normalize whitespace and case for deterministic text comparison.
pub fn normalize_text(text: &str) -> String {
    text.split_whitespace()
        .map(str::to_ascii_lowercase)
        .collect::<Vec<_>>()
        .join(" ")
}

fn splitmix64_mix(mut x: u64) -> u64 {
    x = x.wrapping_add(0x9e37_79b9_7f4a_7c15);
    x = (x ^ (x >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    x ^ (x >> 31)
}

fn shingle_hashes(normalized: &str, ngram_size: usize) -> HashSet<u64> {
    let k = ngram_size.max(1);
    let chars: Vec<char> = normalized.chars().collect();
    let mut out = HashSet::new();
    if chars.is_empty() {
        return out;
    }
    if chars.len() <= k {
        out.insert(hash_str_u64(normalized));
        return out;
    }
    for win in chars.windows(k) {
        let s: String = win.iter().collect();
        out.insert(hash_str_u64(&s));
    }
    out
}

fn hash_str_u64(s: &str) -> u64 {
    let digest = blake3::hash(s.as_bytes());
    let bytes = digest.as_bytes();
    u64::from_le_bytes([
        bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
    ])
}

/// Compute a deterministic MinHash signature of length `num_perm` over character k-shingles.
pub fn compute_minhash(text: &str, ngram_size: usize, num_perm: usize) -> Vec<u64> {
    let norm = normalize_text(text);
    let shingles = shingle_hashes(&norm, ngram_size);
    let perms = num_perm.max(1);
    if shingles.is_empty() {
        return vec![u64::MAX; perms];
    }
    let mut sig = Vec::with_capacity(perms);
    for p in 0..perms {
        let seed = splitmix64_mix((p as u64).wrapping_add(0x517c_c1b7_2722_0a95));
        let mut min_val = u64::MAX;
        for &h in &shingles {
            let mixed = splitmix64_mix(h ^ seed);
            if mixed < min_val {
                min_val = mixed;
            }
        }
        sig.push(min_val);
    }
    sig
}

/// Estimate Jaccard similarity from two equal-length MinHash signatures.
pub fn minhash_jaccard(a: &[u64], b: &[u64]) -> f64 {
    if a.is_empty() || a.len() != b.len() {
        return 0.0;
    }
    let matches = a.iter().zip(b.iter()).filter(|(x, y)| x == y).count();
    (matches as f64) / (a.len() as f64)
}

/// Compute exact character n-gram Jaccard similarity between two strings.
pub fn ngram_jaccard(a: &str, b: &str, ngram_size: usize) -> f64 {
    let norm_a = normalize_text(a);
    let norm_b = normalize_text(b);
    if norm_a.is_empty() && norm_b.is_empty() {
        return 1.0;
    }
    let sa = shingle_hashes(&norm_a, ngram_size);
    let sb = shingle_hashes(&norm_b, ngram_size);
    if sa.is_empty() || sb.is_empty() {
        return 0.0;
    }
    let inter = sa.intersection(&sb).count();
    let union = sa.len() + sb.len() - inter;
    if union == 0 {
        0.0
    } else {
        (inter as f64) / (union as f64)
    }
}

fn is_domain_keyword(domain: TaskDomain, tok_lower: &str) -> bool {
    match domain {
        TaskDomain::Sql => matches!(
            tok_lower,
            "select"
                | "from"
                | "where"
                | "group"
                | "by"
                | "order"
                | "asc"
                | "desc"
                | "limit"
                | "offset"
                | "join"
                | "inner"
                | "left"
                | "right"
                | "full"
                | "outer"
                | "on"
                | "as"
                | "and"
                | "or"
                | "not"
                | "in"
                | "is"
                | "null"
                | "count"
                | "sum"
                | "avg"
                | "min"
                | "max"
                | "distinct"
                | "having"
                | "union"
                | "all"
                | "insert"
                | "into"
                | "values"
                | "update"
                | "set"
                | "delete"
                | "create"
                | "table"
                | "case"
                | "when"
                | "then"
                | "else"
                | "end"
                | "like"
                | "between"
                | "exists"
                | "with"
        ),
        TaskDomain::Python => matches!(
            tok_lower,
            "def"
                | "return"
                | "if"
                | "elif"
                | "else"
                | "for"
                | "while"
                | "in"
                | "and"
                | "or"
                | "not"
                | "true"
                | "false"
                | "none"
                | "lambda"
                | "import"
                | "from"
                | "as"
                | "class"
                | "assert"
                | "raise"
                | "try"
                | "except"
                | "finally"
                | "with"
                | "yield"
                | "pass"
                | "break"
                | "continue"
                | "len"
                | "sum"
                | "range"
                | "int"
                | "str"
                | "list"
                | "dict"
                | "set"
                | "sorted"
                | "filter"
                | "map"
        ),
        TaskDomain::Lean4 => matches!(
            tok_lower,
            "theorem"
                | "lemma"
                | "def"
                | "example"
                | "by"
                | "intro"
                | "intros"
                | "exact"
                | "apply"
                | "rw"
                | "simp"
                | "ring"
                | "omega"
                | "cases"
                | "induction"
                | "have"
                | "let"
                | "fun"
                | "forall"
                | "exists"
                | "prop"
                | "type"
                | "nat"
                | "int"
                | "bool"
                | "true"
                | "false"
                | "sorry"
                | "admit"
                | "axiom"
                | "unsafe"
                | "match"
                | "with"
                | "where"
        ),
        TaskDomain::Json => matches!(tok_lower, "true" | "false" | "null"),
        TaskDomain::Shell => matches!(
            tok_lower,
            "if" | "then"
                | "else"
                | "elif"
                | "fi"
                | "for"
                | "do"
                | "done"
                | "while"
                | "case"
                | "esac"
                | "in"
                | "function"
                | "return"
                | "exit"
                | "export"
                | "local"
                | "echo"
                | "printf"
                | "true"
                | "false"
                | "grep"
                | "awk"
                | "sed"
                | "jq"
                | "sort"
                | "uniq"
                | "wc"
        ),
        TaskDomain::Math | TaskDomain::General => false,
    }
}

fn canonical_ast_tokens(domain: TaskDomain, text: &str) -> Vec<String> {
    let chars: Vec<char> = text.chars().collect();
    let n = chars.len();
    let mut i = 0;
    let mut tokens = Vec::new();
    let mut ident_map: HashMap<String, String> = HashMap::new();

    while i < n {
        let ch = chars[i];
        if ch.is_whitespace() {
            i += 1;
            continue;
        }
        // Strip comments and docstrings: #, --, //, /* ... */, /- ... -/, """...""", '''...'''
        if domain == TaskDomain::Python
            && i + 2 < n
            && ((ch == '"' && chars[i + 1] == '"' && chars[i + 2] == '"')
                || (ch == '\'' && chars[i + 1] == '\'' && chars[i + 2] == '\''))
        {
            let quote = ch;
            i += 3;
            while i + 2 < n
                && !(chars[i] == quote && chars[i + 1] == quote && chars[i + 2] == quote)
            {
                if chars[i] == '\\' && i + 1 < n {
                    i += 2;
                    continue;
                }
                i += 1;
            }
            i = (i + 3).min(n);
            if !matches!(tokens.last().map(String::as_str), None | Some(":")) {
                tokens.push("<STR>".to_string());
            }
            continue;
        }
        if (ch == '#' && matches!(domain, TaskDomain::Python | TaskDomain::Shell))
            || (ch == '-'
                && i + 1 < n
                && chars[i + 1] == '-'
                && matches!(domain, TaskDomain::Sql | TaskDomain::Lean4))
            || (ch == '/' && i + 1 < n && chars[i + 1] == '/')
        {
            while i < n && chars[i] != '\n' {
                i += 1;
            }
            continue;
        }
        if ch == '/' && i + 1 < n && chars[i + 1] == '*' {
            i += 2;
            while i + 1 < n && !(chars[i] == '*' && chars[i + 1] == '/') {
                i += 1;
            }
            i = (i + 2).min(n);
            continue;
        }
        if ch == '/' && i + 1 < n && chars[i + 1] == '-' && domain == TaskDomain::Lean4 {
            i += 2;
            while i + 1 < n && !(chars[i] == '-' && chars[i + 1] == '/') {
                i += 1;
            }
            i = (i + 2).min(n);
            continue;
        }

        // String literals
        if ch == '"' || (ch == '\'' && domain != TaskDomain::Lean4) {
            let quote = ch;
            i += 1;
            while i < n {
                if chars[i] == '\\' && i + 1 < n {
                    i += 2;
                    continue;
                }
                if chars[i] == quote {
                    i += 1;
                    break;
                }
                i += 1;
            }
            tokens.push("<STR>".to_string());
            continue;
        }

        // Numeric literals
        if ch.is_ascii_digit() {
            while i < n && (chars[i].is_ascii_alphanumeric() || chars[i] == '.' || chars[i] == '_')
            {
                i += 1;
            }
            tokens.push("<NUM>".to_string());
            continue;
        }

        // Identifiers / keywords
        if ch.is_ascii_alphabetic() || ch == '_' {
            let start = i;
            while i < n
                && (chars[i].is_ascii_alphanumeric()
                    || chars[i] == '_'
                    || (domain == TaskDomain::Lean4 && chars[i] == '\''))
            {
                i += 1;
            }
            let raw: String = chars[start..i].iter().collect();
            let lower = raw.to_ascii_lowercase();
            if is_domain_keyword(domain, &lower) {
                tokens.push(lower);
            } else {
                let key = if domain == TaskDomain::Sql {
                    lower
                } else {
                    raw
                };
                let next_idx = ident_map.len();
                let mapped = ident_map
                    .entry(key)
                    .or_insert_with(|| format!("v{next_idx}"))
                    .clone();
                tokens.push(mapped);
            }
            continue;
        }

        // Two-char operators and Python augmented assignment expansion
        if i + 1 < n {
            let two: String = [ch, chars[i + 1]].iter().collect();
            if domain == TaskDomain::Python
                && matches!(two.as_str(), "+=" | "-=" | "*=" | "%=" | "^=" | "&=" | "|=")
                && let Some(lhs) = tokens.last().cloned()
            {
                let op = two[..1].to_string();
                tokens.push("=".to_string());
                tokens.push(lhs);
                tokens.push(op);
                i += 2;
                continue;
            }
            if domain == TaskDomain::Python
                && i + 2 < n
                && two == "//"
                && chars[i + 2] == '='
                && let Some(lhs) = tokens.last().cloned()
            {
                tokens.push("=".to_string());
                tokens.push(lhs);
                tokens.push("//".to_string());
                i += 3;
                continue;
            }
            if matches!(
                two.as_str(),
                "==" | "!=" | "<=" | ">=" | "//" | "**" | "->" | "=>" | "&&" | "||" | "::" | "<>"
            ) {
                tokens.push(if domain == TaskDomain::Sql && two == "<>" {
                    "!=".to_string()
                } else {
                    two
                });
                i += 2;
                continue;
            }
        }

        tokens.push(ch.to_string());
        i += 1;
    }
    normalize_domain_tokens(domain, tokens)
}

fn canonical_json_shape(val: &Value) -> Value {
    match val {
        Value::Null => Value::Null,
        Value::Bool(_) => Value::String("<BOOL>".to_string()),
        Value::Number(_) => Value::String("<NUM>".to_string()),
        Value::String(_) => Value::String("<STR>".to_string()),
        Value::Array(arr) => Value::Array(arr.iter().map(canonical_json_shape).collect()),
        Value::Object(map) => {
            let mut sorted = serde_json::Map::new();
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            for k in keys {
                sorted.insert(k.clone(), canonical_json_shape(&map[k]));
            }
            Value::Object(sorted)
        }
    }
}

fn normalize_sql_tokens(mut tokens: Vec<String>) -> Vec<String> {
    while tokens.last().is_some_and(|t| t == ";") {
        tokens.pop();
    }
    // Normalize `inner join` -> `join`
    let mut collapsed = Vec::with_capacity(tokens.len());
    let mut k = 0;
    while k < tokens.len() {
        if k + 1 < tokens.len() && tokens[k] == "inner" && tokens[k + 1] == "join" {
            collapsed.push("join".to_string());
            k += 2;
        } else {
            collapsed.push(tokens[k].clone());
            k += 1;
        }
    }
    tokens = collapsed;

    // Canonicalize commutative top-level `AND` clauses inside `WHERE ...`
    let Some(where_pos) = tokens.iter().position(|t| t == "where") else {
        return tokens;
    };
    let end_pos = tokens[where_pos + 1..]
        .iter()
        .position(|t| matches!(t.as_str(), "group" | "order" | "having" | "limit" | "union"))
        .map_or(tokens.len(), |off| where_pos + 1 + off);

    let mut clauses: Vec<Vec<String>> = Vec::new();
    let mut cur: Vec<String> = Vec::new();
    let mut depth = 0usize;
    for tok in &tokens[where_pos + 1..end_pos] {
        match tok.as_str() {
            "(" => {
                depth += 1;
                cur.push(tok.clone());
            }
            ")" => {
                depth = depth.saturating_sub(1);
                cur.push(tok.clone());
            }
            "and" if depth == 0 => {
                if !cur.is_empty() {
                    clauses.push(std::mem::take(&mut cur));
                }
            }
            "or" if depth == 0 => {
                // Non-pure-AND predicate; keep original order.
                return tokens;
            }
            _ => cur.push(tok.clone()),
        }
    }
    if !cur.is_empty() {
        clauses.push(cur);
    }
    if clauses.len() <= 1 {
        return tokens;
    }
    // Sort predicates using placeholder-agnostic keys so reordered WHERE a = 1 AND b > 2 matches.
    clauses.sort_by_cached_key(|clause| {
        clause
            .iter()
            .map(|t| {
                if t.starts_with('v') && t.len() > 1 && t[1..].chars().all(|c| c.is_ascii_digit()) {
                    "_v".to_string()
                } else {
                    t.clone()
                }
            })
            .collect::<Vec<_>>()
    });
    let mut rebuilt = Vec::with_capacity(tokens.len());
    rebuilt.extend_from_slice(&tokens[..=where_pos]);
    for (idx, clause) in clauses.into_iter().enumerate() {
        if idx > 0 {
            rebuilt.push("and".to_string());
        }
        rebuilt.extend(clause);
    }
    rebuilt.extend_from_slice(&tokens[end_pos..]);
    // Re-alpha-rename variable placeholders v0, v1... in canonical order.
    let mut remap: BTreeMap<String, String> = BTreeMap::new();
    for tok in &mut rebuilt {
        if tok.starts_with('v') && tok[1..].chars().all(|c| c.is_ascii_digit()) && tok.len() > 1 {
            let next = remap.len();
            let mapped = remap
                .entry(tok.clone())
                .or_insert_with(|| format!("v{next}"))
                .clone();
            *tok = mapped;
        }
    }
    rebuilt
}

fn normalize_domain_tokens(domain: TaskDomain, tokens: Vec<String>) -> Vec<String> {
    match domain {
        TaskDomain::Sql => normalize_sql_tokens(tokens),
        _ => tokens,
    }
}

/// Compute a structural/semantic alpha-renamed AST/skeleton BLAKE3 fingerprint for `text`.
pub fn ast_fingerprint(domain: TaskDomain, text: &str) -> String {
    if domain == TaskDomain::Json
        && let Ok(val) = serde_json::from_str::<Value>(text)
    {
        let shape = canonical_json_shape(&val);
        if let Ok(bytes) = serde_json::to_vec(&shape) {
            return blake3_hex(&bytes);
        }
    }
    let tokens = canonical_ast_tokens(domain, text);
    blake3_hex(tokens.join(" ").as_bytes())
}

/// Return true if `domain` is a structured code/query/spec domain suitable for AST clone checks.
fn is_structured_domain(domain: TaskDomain) -> bool {
    matches!(
        domain,
        TaskDomain::Sql
            | TaskDomain::Python
            | TaskDomain::Lean4
            | TaskDomain::Json
            | TaskDomain::Shell
    )
}

fn task_combined_text(task: &VtbTask) -> String {
    format!("{}\n{}", task.prompt, task.reference)
}

/// Run exact, AST, and n-gram / MinHash cross-split leakage checks over `tasks`.
pub fn check_bundle_leakage(tasks: &[VtbTask], config: &SplitConfig) -> LeakageReport {
    let mut violations = Vec::new();
    let mut exact_collisions = 0usize;
    let mut ast_near_duplicates = 0usize;
    let mut minhash_near_duplicates = 0usize;
    let mut observed_max_jaccard = 0.0f64;

    let mut seen_ids: HashMap<&str, (&str, SplitName)> = HashMap::new();
    let mut seen_content: HashMap<&str, (&str, SplitName)> = HashMap::new();
    let mut seen_prompts: HashMap<String, (&str, SplitName)> = HashMap::new();
    let mut seen_refs: HashMap<String, (&str, SplitName)> = HashMap::new();
    let mut seen_ast: HashMap<(TaskDomain, String), (&str, SplitName)> = HashMap::new();
    let mut flagged_pairs: BTreeSet<(usize, usize)> = BTreeSet::new();

    for (idx, task) in tasks.iter().enumerate() {
        if let Some((prev_id, prev_split)) = seen_ids.get(task.id.as_str()) {
            if *prev_split != task.split {
                exact_collisions += 1;
                violations.push(LeakageViolation {
                    kind: LeakageKind::ExactId,
                    left_id: (*prev_id).to_string(),
                    left_split: *prev_split,
                    right_id: task.id.clone(),
                    right_split: task.split,
                    similarity: 1.0,
                });
            }
        } else {
            seen_ids.insert(task.id.as_str(), (task.id.as_str(), task.split));
        }

        if let Some((prev_id, prev_split)) = seen_content.get(task.digests.content_sha256.as_str())
        {
            if *prev_split != task.split {
                exact_collisions += 1;
                violations.push(LeakageViolation {
                    kind: LeakageKind::ExactContent,
                    left_id: (*prev_id).to_string(),
                    left_split: *prev_split,
                    right_id: task.id.clone(),
                    right_split: task.split,
                    similarity: 1.0,
                });
                observed_max_jaccard = 1.0;
            }
        } else {
            seen_content.insert(
                task.digests.content_sha256.as_str(),
                (task.id.as_str(), task.split),
            );
        }

        let norm_prompt = normalize_text(&task.prompt);
        if norm_prompt.len() >= 12 {
            if let Some((prev_id, prev_split)) = seen_prompts.get(&norm_prompt) {
                if *prev_split != task.split {
                    exact_collisions += 1;
                    violations.push(LeakageViolation {
                        kind: LeakageKind::NormalizedPrompt,
                        left_id: (*prev_id).to_string(),
                        left_split: *prev_split,
                        right_id: task.id.clone(),
                        right_split: task.split,
                        similarity: 1.0,
                    });
                    observed_max_jaccard = 1.0;
                }
            } else {
                seen_prompts.insert(norm_prompt, (task.id.as_str(), task.split));
            }
        }

        let norm_ref = normalize_text(&task.reference);
        if norm_ref.len() >= 16 {
            if let Some((prev_id, prev_split)) = seen_refs.get(&norm_ref) {
                if *prev_split != task.split {
                    exact_collisions += 1;
                    violations.push(LeakageViolation {
                        kind: LeakageKind::NormalizedReference,
                        left_id: (*prev_id).to_string(),
                        left_split: *prev_split,
                        right_id: task.id.clone(),
                        right_split: task.split,
                        similarity: 1.0,
                    });
                    observed_max_jaccard = 1.0;
                }
            } else {
                seen_refs.insert(norm_ref, (task.id.as_str(), task.split));
            }
        }

        if is_structured_domain(task.domain)
            && canonical_ast_tokens(task.domain, &task.reference).len() >= 4
        {
            let fp = ast_fingerprint(task.domain, &task.reference);
            let key = (task.domain, fp);
            if let Some((prev_id, prev_split)) = seen_ast.get(&key) {
                if *prev_split != task.split {
                    ast_near_duplicates += 1;
                    violations.push(LeakageViolation {
                        kind: LeakageKind::AstNearDuplicate,
                        left_id: (*prev_id).to_string(),
                        left_split: *prev_split,
                        right_id: task.id.clone(),
                        right_split: task.split,
                        similarity: 1.0,
                    });
                }
            } else {
                seen_ast.insert(key, (task.id.as_str(), task.split));
            }
        }

        let _ = idx;
    }

    // Candidate near-duplicate evaluation via LSH bands for large bundles, or exhaustive for <= 1500.
    let candidate_pairs: Vec<(usize, usize)> = if tasks.len() <= 1500 {
        let mut pairs = Vec::new();
        for i in 0..tasks.len() {
            for j in (i + 1)..tasks.len() {
                if tasks[i].split != tasks[j].split {
                    pairs.push((i, j));
                }
            }
        }
        pairs
    } else {
        let mut bands: HashMap<(usize, [u64; 4]), Vec<usize>> = HashMap::new();
        for (idx, task) in tasks.iter().enumerate() {
            for (b_idx, &band_key) in task
                .digests
                .minhash_sig
                .as_chunks::<4>()
                .0
                .iter()
                .enumerate()
            {
                bands.entry((b_idx, band_key)).or_default().push(idx);
            }
        }
        let mut pair_set = BTreeSet::new();
        for bucket in bands.values() {
            if bucket.len() < 2 {
                continue;
            }
            for a in 0..bucket.len() {
                for b in (a + 1)..bucket.len() {
                    let i = bucket[a].min(bucket[b]);
                    let j = bucket[a].max(bucket[b]);
                    if tasks[i].split != tasks[j].split {
                        pair_set.insert((i, j));
                    }
                }
            }
        }
        pair_set.into_iter().collect()
    };

    let combined_texts: Vec<String> = tasks.iter().map(task_combined_text).collect();

    for (i, j) in candidate_pairs {
        if !flagged_pairs.insert((i, j)) {
            continue;
        }
        let prompt_sim = ngram_jaccard(&tasks[i].prompt, &tasks[j].prompt, config.ngram_size);
        let combined_sim = ngram_jaccard(&combined_texts[i], &combined_texts[j], config.ngram_size);
        let mh_sim = minhash_jaccard(&tasks[i].digests.minhash_sig, &tasks[j].digests.minhash_sig);
        let sim = prompt_sim.max(combined_sim);
        if sim > observed_max_jaccard {
            observed_max_jaccard = sim;
        }
        if sim >= config.max_cross_split_jaccard
            || (mh_sim >= config.max_cross_split_jaccard
                && sim >= config.max_cross_split_jaccard * 0.9)
        {
            minhash_near_duplicates += 1;
            violations.push(LeakageViolation {
                kind: LeakageKind::MinHashNearDuplicate,
                left_id: tasks[i].id.clone(),
                left_split: tasks[i].split,
                right_id: tasks[j].id.clone(),
                right_split: tasks[j].split,
                similarity: sim,
            });
        }
    }

    let passed = violations.is_empty();
    LeakageReport {
        passed,
        exact_collisions,
        minhash_near_duplicates,
        ast_near_duplicates,
        observed_max_jaccard,
        violations,
    }
}
