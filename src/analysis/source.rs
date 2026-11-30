//! Heuristic static import analysis for Python and JavaScript source trees.
//!
//! This module never executes project code. It only reads source files and
//! compares discovered imports with declared dependencies.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use regex::Regex;
use serde::{Deserialize, Serialize};
use walkdir::{DirEntry, WalkDir};

use crate::core::package::{normalize_name, normalize_python_name, Ecosystem};

/// Classification of a discovered import.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ImportClassification {
    /// Import matches a declared direct dependency.
    Declared,
    /// Import looks like a third-party package that is not declared.
    PotentiallyUndeclared,
    /// Python standard library module.
    StandardLibrary,
    /// Node.js built-in module.
    BuiltinNode,
    /// Project-local module.
    LocalModule,
}

impl ImportClassification {
    /// Stable label.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Declared => "declared",
            Self::PotentiallyUndeclared => "potentially_undeclared",
            Self::StandardLibrary => "standard_library",
            Self::BuiltinNode => "builtin_node",
            Self::LocalModule => "local_module",
        }
    }
}

/// Syntax used to express an import.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ImportKind {
    /// Unknown syntax or syntax added after analysis was written.
    #[default]
    Unknown,
    /// Python `import module`.
    Import,
    /// Python `from module import name`.
    FromImport,
    /// Aliased Python `import module as alias`.
    AliasedImport,
    /// Relative import (`from . import x`).
    Relative,
    /// JavaScript ES module import.
    EsModule,
    /// JavaScript CommonJS `require()`.
    #[serde(rename = "commonjs")]
    CommonJs,
    /// JavaScript dynamic `import()` with a statically visible specifier.
    Dynamic,
}

impl ImportKind {
    /// Stable identifier.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Unknown => "unknown",
            Self::Import => "import",
            Self::FromImport => "from_import",
            Self::AliasedImport => "aliased_import",
            Self::Relative => "relative",
            Self::EsModule => "es_module",
            Self::CommonJs => "commonjs",
            Self::Dynamic => "dynamic",
        }
    }
}

/// A discovered import and its classification.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ImportFinding {
    /// Imported module or package.
    pub module: String,
    /// Files containing the import (relative to the project root).
    pub files: Vec<String>,
    /// Classification.
    pub classification: ImportClassification,
    /// Declared package this import maps to, when applicable.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub declared_package: Option<String>,
    /// Syntax used for the import.
    #[serde(default)]
    pub kind: ImportKind,
}

/// Per-ecosystem source analysis results.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct EcosystemSourceAnalysis {
    /// All discovered imports grouped by module.
    pub imports: Vec<ImportFinding>,
    /// Imports that look third-party but are not declared.
    pub potentially_undeclared: Vec<String>,
    /// Declared dependencies for which no import was detected.
    pub declared_without_detected_import: Vec<String>,
    /// Standard-library or built-in modules.
    pub standard_library: Vec<String>,
    /// Local modules.
    pub local_modules: Vec<String>,
    /// Imports that could not be classified.
    pub unresolved: Vec<String>,
}

/// Full source analysis result.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SourceAnalysis {
    /// Number of source files read.
    pub files_scanned: usize,
    /// Python analysis.
    pub python: EcosystemSourceAnalysis,
    /// JavaScript / TypeScript analysis.
    pub npm: EcosystemSourceAnalysis,
    /// Warnings (file read failures, limits, ...).
    pub warnings: Vec<String>,
    /// Note describing the heuristic nature of this analysis.
    pub note: String,
}

const MAX_FILES: usize = 5_000;
const MAX_FILE_BYTES: u64 = 1_048_576;

/// Analyze a project tree. `python_declared` and `npm_declared` should contain
/// normalized direct dependency names.
pub fn analyze_project(
    root: &Path,
    python_declared: &BTreeSet<String>,
    npm_declared: &BTreeSet<String>,
) -> SourceAnalysis {
    let mut analysis = SourceAnalysis {
        note: "Heuristic static analysis. A missing import does not prove a dependency is unused."
            .to_string(),
        ..SourceAnalysis::default()
    };
    let mut python_imports: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut npm_imports: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut python_kinds: BTreeMap<String, ImportKind> = BTreeMap::new();
    let mut npm_kinds: BTreeMap<String, ImportKind> = BTreeMap::new();
    let mut files_scanned = 0usize;

    for entry in WalkDir::new(root)
        .follow_links(false)
        .into_iter()
        .filter_entry(|entry| !is_ignored(entry))
    {
        let entry = match entry {
            Ok(entry) => entry,
            Err(error) => {
                analysis.warnings.push(format!("walk error: {error}"));
                continue;
            }
        };
        if !entry.file_type().is_file() {
            continue;
        }
        if files_scanned >= MAX_FILES {
            analysis
                .warnings
                .push(format!("source analysis stopped after {MAX_FILES} files"));
            break;
        }
        let path = entry.path();
        let extension = path
            .extension()
            .and_then(|value| value.to_str())
            .unwrap_or_default()
            .to_ascii_lowercase();
        let is_python = extension == "py";
        let is_js = matches!(
            extension.as_str(),
            "js" | "jsx" | "ts" | "tsx" | "mjs" | "cjs"
        );
        if !is_python && !is_js {
            continue;
        }
        if fs::metadata(path)
            .map(|meta| meta.len() > MAX_FILE_BYTES)
            .unwrap_or(true)
        {
            continue;
        }
        let Ok(source) = fs::read_to_string(path) else {
            continue;
        };
        files_scanned += 1;
        let relative = path
            .strip_prefix(root)
            .unwrap_or(path)
            .to_string_lossy()
            .replace('\\', "/");
        if is_python {
            for (module, kind) in python_import_details_in(&source) {
                python_imports
                    .entry(module.clone())
                    .or_default()
                    .insert(relative.clone());
                python_kinds.entry(module).or_insert(kind);
            }
        } else {
            for (specifier, kind) in js_import_details_in(&source) {
                npm_imports
                    .entry(specifier.clone())
                    .or_default()
                    .insert(relative.clone());
                npm_kinds.entry(specifier).or_insert(kind);
            }
        }
    }

    analysis.files_scanned = files_scanned;
    analysis.python = classify_python(root, python_imports, &python_kinds, python_declared);
    analysis.npm = classify_npm(root, npm_imports, &npm_kinds, npm_declared);
    analysis
}

fn is_ignored(entry: &DirEntry) -> bool {
    if entry.depth() == 0 {
        return false;
    }
    let name = entry.file_name().to_string_lossy();
    if !entry.file_type().is_dir() {
        return false;
    }
    matches!(
        name.as_ref(),
        ".git"
            | ".hg"
            | ".svn"
            | "node_modules"
            | "target"
            | "dist"
            | "build"
            | "coverage"
            | ".venv"
            | "venv"
            | "env"
            | "__pycache__"
            | "site-packages"
            | ".tox"
            | ".nox"
            | ".mypy_cache"
            | ".pytest_cache"
            | ".ruff_cache"
            | "vendor"
    ) || name.starts_with('.')
}

#[cfg(test)]
fn python_imports_in(source: &str) -> BTreeSet<String> {
    python_import_details_in(source).into_keys().collect()
}

fn python_import_details_in(source: &str) -> BTreeMap<String, ImportKind> {
    static IMPORT_RE: OnceLock<Regex> = OnceLock::new();
    static FROM_RE: OnceLock<Regex> = OnceLock::new();
    static DYNAMIC_RE: OnceLock<Regex> = OnceLock::new();
    let import_re = IMPORT_RE.get_or_init(|| {
        Regex::new(r"(?m)^\s*import\s+([^\n#;]+)").expect("valid python import regex")
    });
    let from_re = FROM_RE.get_or_init(|| {
        Regex::new(r"(?m)^\s*from\s+(\.*[A-Za-z_][A-Za-z0-9_.]*|\.+)\s+import\b")
            .expect("valid python from-import regex")
    });
    let dynamic_re = DYNAMIC_RE.get_or_init(|| {
        Regex::new(
            r#"(?:importlib\s*\.\s*import_module|__import__)\s*\(\s*(?:'([A-Za-z_][A-Za-z0-9_.]*)'|"([A-Za-z_][A-Za-z0-9_.]*)")\s*\)"#,
        )
        .expect("valid python dynamic-import regex")
    });
    let mut modules = BTreeMap::new();
    for captures in import_re.captures_iter(source) {
        let Some(list) = captures.get(1) else {
            continue;
        };
        for part in list.as_str().split(',') {
            let mut tokens = part.split_whitespace();
            let Some(name) = tokens.next() else {
                continue;
            };
            let kind = if tokens.next() == Some("as") {
                ImportKind::AliasedImport
            } else {
                ImportKind::Import
            };
            let name = name.split('.').next().unwrap_or_default();
            if is_python_identifier(name) {
                modules.entry(name.to_string()).or_insert(kind);
            }
        }
    }
    for captures in from_re.captures_iter(source) {
        if let Some(module) = captures.get(1) {
            let raw = module.as_str();
            let kind = if raw.starts_with('.') {
                ImportKind::Relative
            } else {
                ImportKind::FromImport
            };
            let dots = raw.chars().take_while(|c| *c == '.').collect::<String>();
            let name = raw
                .trim_start_matches('.')
                .split('.')
                .next()
                .unwrap_or_default();
            if raw.chars().all(|ch| ch == '.') {
                // `from . import sibling` has no module component; record the
                // relative anchor so it is never treated as a third-party
                // dependency.
                modules.entry(raw.to_string()).or_insert(kind);
            } else if is_python_identifier(name) {
                modules.entry(format!("{dots}{name}")).or_insert(kind);
            }
        }
    }
    for captures in dynamic_re.captures_iter(source) {
        if let Some(module) = captures.get(1).or_else(|| captures.get(2)) {
            let name = module.as_str().split('.').next().unwrap_or_default();
            if is_python_identifier(name) {
                modules
                    .entry(name.to_string())
                    .or_insert(ImportKind::Dynamic);
            }
        }
    }
    modules
}

fn is_python_identifier(value: &str) -> bool {
    let mut chars = value.chars();
    match chars.next() {
        Some(first) if first == '_' || first.is_ascii_alphabetic() => {
            chars.all(|ch| ch == '_' || ch.is_ascii_alphanumeric())
        }
        _ => false,
    }
}

#[cfg(test)]
fn js_imports_in(source: &str) -> BTreeSet<String> {
    js_import_details_in(source).into_keys().collect()
}

fn js_import_details_in(source: &str) -> BTreeMap<String, ImportKind> {
    static FROM_RE: OnceLock<Regex> = OnceLock::new();
    static SIDE_EFFECT_RE: OnceLock<Regex> = OnceLock::new();
    static REQUIRE_RE: OnceLock<Regex> = OnceLock::new();
    static DYNAMIC_RE: OnceLock<Regex> = OnceLock::new();
    static REQUIRE_TEMPLATE_RE: OnceLock<Regex> = OnceLock::new();
    static DYNAMIC_TEMPLATE_RE: OnceLock<Regex> = OnceLock::new();
    let from_re = FROM_RE.get_or_init(|| {
        Regex::new(
            r#"(?m)(?:^|[^\w$])(?:import|export)\s+(?:type\s+)?[^'";]*?\bfrom\s*['"]([^'"]+)['"]"#,
        )
        .expect("valid js from regex")
    });
    let side_effect_re = SIDE_EFFECT_RE.get_or_init(|| {
        Regex::new(r#"(?m)(?:^|[^\w$])import\s*['"]([^'"]+)['"]"#).expect("valid js import regex")
    });
    let require_re = REQUIRE_RE.get_or_init(|| {
        Regex::new(r#"require\s*\(\s*['"]([^'"]+)['"]\s*\)"#).expect("valid require regex")
    });
    let dynamic_re = DYNAMIC_RE.get_or_init(|| {
        Regex::new(r#"import\s*\(\s*['"]([^'"]+)['"]\s*\)"#).expect("valid dynamic import regex")
    });
    // A template literal without interpolation is statically resolvable.
    // Interpolated specifiers are intentionally ignored rather than guessed.
    let require_template_re = REQUIRE_TEMPLATE_RE.get_or_init(|| {
        Regex::new(r#"require\s*\(\s*`([^`$]+)`\s*\)"#).expect("valid template require regex")
    });
    let dynamic_template_re = DYNAMIC_TEMPLATE_RE.get_or_init(|| {
        Regex::new(r#"import\s*\(\s*`([^`$]+)`\s*\)"#).expect("valid template dynamic import regex")
    });
    let mut modules = BTreeMap::new();
    for (regex, kind) in [
        (from_re, ImportKind::EsModule),
        (side_effect_re, ImportKind::EsModule),
        (require_re, ImportKind::CommonJs),
        (dynamic_re, ImportKind::Dynamic),
        (require_template_re, ImportKind::CommonJs),
        (dynamic_template_re, ImportKind::Dynamic),
    ] {
        for captures in regex.captures_iter(source) {
            if let Some(module) = captures.get(1) {
                let value = module.as_str().trim();
                if !value.is_empty() {
                    modules.entry(value.to_string()).or_insert(kind);
                }
            }
        }
    }
    modules
}

fn classify_python(
    root: &Path,
    imports: BTreeMap<String, BTreeSet<String>>,
    kinds: &BTreeMap<String, ImportKind>,
    declared: &BTreeSet<String>,
) -> EcosystemSourceAnalysis {
    let mut result = EcosystemSourceAnalysis::default();
    let mut imported_declared = BTreeSet::new();
    for (module, files) in imports {
        let kind = kinds.get(&module).copied().unwrap_or_default();
        if module.starts_with('.') {
            result.local_modules.push(module.clone());
            result.imports.push(ImportFinding {
                module,
                files: files.into_iter().collect(),
                classification: ImportClassification::LocalModule,
                declared_package: None,
                kind,
            });
            continue;
        }
        let normalized_module = normalize_python_name(&module);
        let mapped = python_import_alias(&normalized_module)
            .map(|name| normalize_python_name(&name))
            .unwrap_or_else(|| normalized_module.clone());
        let declared_match = declared
            .contains(&mapped)
            .then(|| mapped.clone())
            .or_else(|| {
                declared
                    .contains(&normalized_module)
                    .then(|| normalized_module.clone())
            });
        let classification = if let Some(package) = &declared_match {
            imported_declared.insert(package.clone());
            ImportClassification::Declared
        } else if is_python_stdlib(&module) {
            ImportClassification::StandardLibrary
        } else if local_python_module_exists(root, &module) {
            ImportClassification::LocalModule
        } else {
            ImportClassification::PotentiallyUndeclared
        };
        match classification {
            ImportClassification::PotentiallyUndeclared => {
                result.potentially_undeclared.push(module.clone());
            }
            ImportClassification::StandardLibrary => {
                result.standard_library.push(module.clone());
            }
            ImportClassification::LocalModule => {
                result.local_modules.push(module.clone());
            }
            ImportClassification::Declared | ImportClassification::BuiltinNode => {}
        }
        result.imports.push(ImportFinding {
            module,
            files: files.into_iter().collect(),
            classification,
            declared_package: declared_match,
            kind,
        });
    }
    result.declared_without_detected_import = declared
        .iter()
        .filter(|name| !imported_declared.contains(*name))
        .cloned()
        .collect();
    result
}

fn classify_npm(
    _root: &Path,
    imports: BTreeMap<String, BTreeSet<String>>,
    kinds: &BTreeMap<String, ImportKind>,
    declared: &BTreeSet<String>,
) -> EcosystemSourceAnalysis {
    let mut result = EcosystemSourceAnalysis::default();
    let mut imported_declared = BTreeSet::new();
    for (specifier, files) in imports {
        let kind = kinds.get(&specifier).copied().unwrap_or_default();
        // Relative paths, absolute paths and common TS path-alias prefixes
        // cannot name a registry package. Node.js `#imports` are local package
        // imports too. Avoid guessing a package name for arbitrary aliases.
        if specifier.starts_with('.')
            || specifier.starts_with('/')
            || specifier.starts_with("@/")
            || specifier.starts_with("~/")
            || specifier.starts_with('#')
        {
            result.local_modules.push(specifier.clone());
            result.imports.push(ImportFinding {
                module: specifier,
                files: files.into_iter().collect(),
                classification: ImportClassification::LocalModule,
                declared_package: None,
                kind,
            });
            continue;
        }
        let package = npm_package_from_specifier(&specifier);
        let normalized = normalize_name(Ecosystem::Npm, &package);
        let declared_match = declared.contains(&normalized).then(|| normalized.clone());
        let classification = if let Some(package) = &declared_match {
            imported_declared.insert(package.clone());
            ImportClassification::Declared
        } else if is_node_builtin(&package) {
            ImportClassification::BuiltinNode
        } else {
            ImportClassification::PotentiallyUndeclared
        };
        match classification {
            ImportClassification::PotentiallyUndeclared => {
                result.potentially_undeclared.push(package.clone());
            }
            ImportClassification::BuiltinNode => {
                result.standard_library.push(package.clone());
            }
            ImportClassification::LocalModule => {}
            ImportClassification::Declared | ImportClassification::StandardLibrary => {}
        }
        result.imports.push(ImportFinding {
            module: specifier,
            files: files.into_iter().collect(),
            classification,
            declared_package: declared_match,
            kind,
        });
    }
    result.declared_without_detected_import = declared
        .iter()
        .filter(|name| !imported_declared.contains(*name))
        .cloned()
        .collect();
    result
}

fn npm_package_from_specifier(specifier: &str) -> String {
    let without_node = specifier.strip_prefix("node:").unwrap_or(specifier);
    if without_node.starts_with('@') {
        let mut parts = without_node.split('/');
        match (parts.next(), parts.next()) {
            (Some(scope), Some(name)) => format!("{scope}/{name}"),
            _ => without_node.to_string(),
        }
    } else {
        without_node
            .split('/')
            .next()
            .unwrap_or(without_node)
            .to_string()
    }
}

fn python_import_alias(module: &str) -> Option<String> {
    // Callers pass module paths that may already be PEP 503-normalized, while
    // the table below uses readable import spelling. Normalize both sides so
    // the mapping works through `classify_python`, not only when this helper is
    // called directly in a test.
    let module = normalize_python_name(module);
    if let Some(exact) = [
        ("pil", "pillow"),
        ("cv2", "opencv-python"),
        ("skimage", "scikit-image"),
        ("sklearn", "scikit-learn"),
        ("yaml", "pyyaml"),
        ("bs4", "beautifulsoup4"),
        ("jwt", "pyjwt"),
        ("jose", "python-jose"),
        ("dotenv", "python-dotenv"),
        ("dateutil", "python-dateutil"),
        ("openssl", "pyopenssl"),
        ("crypto", "pycryptodome"),
        ("serial", "pyserial"),
        ("usb", "pyusb"),
        ("magic", "python-magic"),
        ("docx", "python-docx"),
        ("pptx", "python-pptx"),
        ("fitz", "pymupdf"),
        ("attr", "attrs"),
        ("git", "gitpython"),
        ("psycopg2", "psycopg2-binary"),
        ("psycopg", "psycopg"),
        ("mysql", "mysqlclient"),
        ("pymysql", "pymysql"),
        ("zmq", "pyzmq"),
        ("rest_framework", "djangorestframework"),
        ("grpc", "grpcio"),
        ("grpc_status", "grpcio-status"),
        ("pydantic_core", "pydantic"),
        ("sentence_transformers", "sentence-transformers"),
        ("huggingface_hub", "huggingface-hub"),
        ("google", "protobuf"),
    ]
    .into_iter()
    .find_map(|(candidate, package)| {
        (normalize_python_name(candidate) == module).then_some(package)
    }) {
        return Some(exact.to_string());
    }

    // Google's namespace packages are especially prone to false
    // undeclared-dependency reports. Map known subpackages explicitly and
    // leave unknown subpackages alone rather than guessing.
    for (prefix, package) in [
        ("google.protobuf", "protobuf"),
        ("google.auth", "google-auth"),
        ("google.oauth2", "google-auth"),
        ("google.api", "google-api-core"),
        ("google.cloud.storage", "google-cloud-storage"),
        ("google.cloud.bigquery", "google-cloud-bigquery"),
        ("google.cloud.pubsub", "google-cloud-pubsub"),
        ("google.cloud.secretmanager", "google-cloud-secret-manager"),
    ] {
        let prefix = normalize_python_name(prefix);
        if module == prefix || module.starts_with(&format!("{prefix}-")) {
            return Some(package.to_string());
        }
    }
    None
}

fn local_python_module_exists(root: &Path, module: &str) -> bool {
    ["", "src", "app", "lib"].iter().any(|prefix| {
        let base = if prefix.is_empty() {
            root.to_path_buf()
        } else {
            root.join(prefix)
        };
        base.join(format!("{module}.py")).is_file()
            || base.join(module).join("__init__.py").is_file()
    })
}

fn is_python_stdlib(module: &str) -> bool {
    PYTHON_STDLIB.contains(&module)
}

fn is_node_builtin(package: &str) -> bool {
    NODE_BUILTINS.contains(&package)
}

const PYTHON_STDLIB: &[&str] = &[
    "__future__",
    "_thread",
    "abc",
    "aifc",
    "argparse",
    "array",
    "ast",
    "asynchat",
    "asyncio",
    "asyncore",
    "atexit",
    "audioop",
    "base64",
    "bdb",
    "binascii",
    "bisect",
    "builtins",
    "bz2",
    "cProfile",
    "calendar",
    "cgi",
    "cgitb",
    "chunk",
    "cmath",
    "cmd",
    "code",
    "codecs",
    "codeop",
    "collections",
    "colorsys",
    "compileall",
    "concurrent",
    "configparser",
    "contextlib",
    "contextvars",
    "copy",
    "copyreg",
    "crypt",
    "csv",
    "ctypes",
    "curses",
    "dataclasses",
    "datetime",
    "dbm",
    "decimal",
    "difflib",
    "dis",
    "distutils",
    "doctest",
    "email",
    "encodings",
    "ensurepip",
    "enum",
    "errno",
    "faulthandler",
    "fcntl",
    "filecmp",
    "fileinput",
    "fnmatch",
    "fractions",
    "ftplib",
    "functools",
    "gc",
    "getopt",
    "getpass",
    "gettext",
    "glob",
    "graphlib",
    "grp",
    "gzip",
    "hashlib",
    "heapq",
    "hmac",
    "html",
    "http",
    "idlelib",
    "imaplib",
    "imghdr",
    "imp",
    "importlib",
    "inspect",
    "io",
    "ipaddress",
    "itertools",
    "json",
    "keyword",
    "lib2to3",
    "linecache",
    "locale",
    "logging",
    "lzma",
    "mailbox",
    "mailcap",
    "marshal",
    "math",
    "mimetypes",
    "mmap",
    "modulefinder",
    "multiprocessing",
    "netrc",
    "nis",
    "nntplib",
    "numbers",
    "operator",
    "optparse",
    "os",
    "ossaudiodev",
    "pathlib",
    "pdb",
    "pickle",
    "pickletools",
    "pipes",
    "pkgutil",
    "platform",
    "plistlib",
    "poplib",
    "posix",
    "posixpath",
    "pprint",
    "profile",
    "pstats",
    "pty",
    "pwd",
    "py_compile",
    "pyclbr",
    "pydoc",
    "queue",
    "quopri",
    "random",
    "re",
    "readline",
    "reprlib",
    "resource",
    "rlcompleter",
    "runpy",
    "sched",
    "secrets",
    "select",
    "selectors",
    "shelve",
    "shlex",
    "shutil",
    "signal",
    "site",
    "smtpd",
    "smtplib",
    "sndhdr",
    "socket",
    "socketserver",
    "spwd",
    "sqlite3",
    "ssl",
    "stat",
    "statistics",
    "string",
    "stringprep",
    "struct",
    "subprocess",
    "sunau",
    "symtable",
    "sys",
    "sysconfig",
    "syslog",
    "tabnanny",
    "tarfile",
    "telnetlib",
    "tempfile",
    "termios",
    "textwrap",
    "threading",
    "time",
    "timeit",
    "tkinter",
    "token",
    "tokenize",
    "trace",
    "traceback",
    "tracemalloc",
    "tty",
    "turtle",
    "turtledemo",
    "types",
    "typing",
    "unicodedata",
    "unittest",
    "urllib",
    "uu",
    "uuid",
    "venv",
    "warnings",
    "wave",
    "weakref",
    "webbrowser",
    "winreg",
    "winsound",
    "wsgiref",
    "xdrlib",
    "xml",
    "xmlrpc",
    "zipapp",
    "zipfile",
    "zipimport",
    "zlib",
    "zoneinfo",
];

const NODE_BUILTINS: &[&str] = &[
    "assert",
    "async_hooks",
    "buffer",
    "child_process",
    "cluster",
    "console",
    "constants",
    "crypto",
    "dgram",
    "diagnostics_channel",
    "dns",
    "domain",
    "events",
    "fs",
    "http",
    "http2",
    "https",
    "inspector",
    "module",
    "net",
    "os",
    "path",
    "perf_hooks",
    "process",
    "punycode",
    "querystring",
    "readline",
    "repl",
    "stream",
    "string_decoder",
    "sys",
    "timers",
    "tls",
    "trace_events",
    "tty",
    "url",
    "util",
    "v8",
    "vm",
    "wasi",
    "worker_threads",
    "zlib",
    "node:test",
    "test",
];

/// Return a display path for a file, for diagnostics.
pub fn display_relative(root: &Path, path: &Path) -> String {
    let path: PathBuf = path.strip_prefix(root).unwrap_or(path).to_path_buf();
    path.to_string_lossy().replace('\\', "/")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_python_imports() {
        let source = "import os, requests\nfrom bs4 import BeautifulSoup\nimport .local\n";
        let imports = python_imports_in(source);
        assert!(imports.contains("os"));
        assert!(imports.contains("requests"));
        assert!(imports.contains("bs4"));
    }

    #[test]
    fn detects_relative_and_literal_dynamic_python_imports() {
        let source = r#"
            from . import sibling
            from ..pkg import helper
            import importlib
            importlib.import_module("requests")
            __import__('flask.app')
            importlib.import_module(f"dynamic_{name}")
        "#;
        let imports = python_import_details_in(source);
        assert_eq!(imports.get("."), Some(&ImportKind::Relative));
        assert_eq!(imports.get("..pkg"), Some(&ImportKind::Relative));
        assert_eq!(imports.get("requests"), Some(&ImportKind::Dynamic));
        assert_eq!(imports.get("flask"), Some(&ImportKind::Dynamic));
        assert!(!imports.keys().any(|key| key.contains("dynamic_")));
    }

    #[test]
    fn resolves_common_python_module_to_distribution_mappings() {
        assert_eq!(python_import_alias("pil").as_deref(), Some("pillow"));
        assert_eq!(
            python_import_alias("google.cloud.storage").as_deref(),
            Some("google-cloud-storage")
        );
        assert_eq!(
            python_import_alias("google.protobuf.message").as_deref(),
            Some("protobuf")
        );
        assert_eq!(python_import_alias("unmapped_module"), None);
    }

    #[test]
    fn normalized_python_modules_are_classified_through_distribution_aliases() {
        let dir = tempfile::tempdir().expect("temporary project");
        let declared = [
            "djangorestframework",
            "pydantic",
            "google-cloud-secret-manager",
        ]
        .into_iter()
        .map(normalize_python_name)
        .collect::<BTreeSet<_>>();
        let imports = [
            ("rest_framework", "rest_framework/api.py"),
            ("pydantic_core", "core.py"),
            ("google.cloud.secretmanager", "secrets.py"),
        ]
        .into_iter()
        .map(|(module, file)| {
            (
                module.to_string(),
                [file.to_string()].into_iter().collect::<BTreeSet<_>>(),
            )
        })
        .collect::<BTreeMap<_, _>>();
        let analysis = classify_python(dir.path(), imports, &BTreeMap::new(), &declared);
        let by_module = analysis
            .imports
            .iter()
            .map(|finding| (finding.module.as_str(), finding))
            .collect::<BTreeMap<_, _>>();

        for (module, package) in [
            ("rest_framework", "djangorestframework"),
            ("pydantic_core", "pydantic"),
            ("google.cloud.secretmanager", "google-cloud-secret-manager"),
        ] {
            let finding = by_module
                .get(module)
                .unwrap_or_else(|| panic!("missing classification for {module}"));
            assert_eq!(finding.classification, ImportClassification::Declared);
            assert_eq!(finding.declared_package.as_deref(), Some(package));
        }
        assert!(analysis.potentially_undeclared.is_empty());
    }

    #[test]
    fn detects_static_js_template_literals_but_not_interpolation() {
        let source = r#"
            const a = require(`lodash/fp`);
            const b = import(`./local.js`);
            const c = import(`./dynamic-${name}.js`);
            const d = require(`pkg-${name}`);
        "#;
        let imports = js_imports_in(source);
        assert!(imports.contains("lodash/fp"));
        assert!(imports.contains("./local.js"));
        assert!(!imports.iter().any(|specifier| specifier.contains("${")));
    }

    #[test]
    fn detects_js_imports() {
        let source = r#"
            import express from 'express';
            import { readFile } from 'node:fs';
            export * from './local.js';
            const _ = require('lodash/fp');
            import('@scope/pkg/sub');
        "#;
        let imports = js_imports_in(source);
        assert!(imports.contains("express"));
        assert!(imports.contains("node:fs"));
        assert!(imports.contains("./local.js"));
        assert!(imports.contains("lodash/fp"));
        assert!(imports.contains("@scope/pkg/sub"));
        assert_eq!(npm_package_from_specifier("@scope/pkg/sub"), "@scope/pkg");
        assert_eq!(npm_package_from_specifier("lodash/fp"), "lodash");
    }
}
