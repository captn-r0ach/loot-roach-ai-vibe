use lazy_static::lazy_static;
use regex::Regex;

/// Categories of loot we're hunting for
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum LootCategory {
    Credential,
    SshKey,
    PrivateKey,
    PasswordStore,
    ConfigSecret,
    DataFile,
    Document,
    Email,
    Code,
}

impl LootCategory {
    pub fn as_str(&self) -> &'static str {
        match self {
            LootCategory::Credential => "credential",
            LootCategory::SshKey => "ssh-key",
            LootCategory::PrivateKey => "private-key",
            LootCategory::PasswordStore => "password-store",
            LootCategory::ConfigSecret => "config-secret",
            LootCategory::DataFile => "data-file",
            LootCategory::Document => "document",
            LootCategory::Email => "email",
            LootCategory::Code => "code",
        }
    }

    pub fn base_score(&self) -> u32 {
        match self {
            LootCategory::Credential => 100,
            LootCategory::SshKey => 95,
            LootCategory::PrivateKey => 95,
            LootCategory::PasswordStore => 90,
            LootCategory::ConfigSecret => 80,
            LootCategory::DataFile => 50,
            LootCategory::Document => 40,
            LootCategory::Email => 45,
            LootCategory::Code => 30,
        }
    }
}

/// File extension patterns for different loot categories
pub struct FilePattern {
    pub extensions: &'static [&'static str],
    pub category: LootCategory,
    pub description: &'static str,
}

pub static FILE_PATTERNS: &[FilePattern] = &[
    // SSH Keys
    FilePattern {
        extensions: &["id_rsa", "id_dsa", "id_ecdsa", "id_ed25519"],
        category: LootCategory::SshKey,
        description: "SSH private key",
    },
    // Password stores
    FilePattern {
        extensions: &["kdbx", "kdb", "psafe3", "pwm", "agilekeychain", "keychain"],
        category: LootCategory::PasswordStore,
        description: "Password database",
    },
    // Private keys and certs
    FilePattern {
        extensions: &["pem", "key", "p12", "pfx", "pkcs12", "jks"],
        category: LootCategory::PrivateKey,
        description: "Private key or certificate",
    },
    // Data files
    FilePattern {
        extensions: &["csv", "xlsx", "xls", "sqlite", "sqlite3", "db", "sql", "mdb", "accdb"],
        category: LootCategory::DataFile,
        description: "Data file",
    },
    // Documents
    FilePattern {
        extensions: &["doc", "docx", "pdf", "odt", "rtf"],
        category: LootCategory::Document,
        description: "Document",
    },
    // Emails
    FilePattern {
        extensions: &["eml", "msg", "pst", "ost", "mbox"],
        category: LootCategory::Email,
        description: "Email file",
    },
    // Code/config
    FilePattern {
        extensions: &["py", "js", "ts", "rb", "php", "go", "rs", "java", "sh", "ps1"],
        category: LootCategory::Code,
        description: "Source code",
    },
];

/// Filename patterns that indicate sensitive files
pub static SENSITIVE_FILENAMES: &[(&str, LootCategory, &str)] = &[
    // Credentials
    ("credentials", LootCategory::Credential, "Credentials file"),
    ("passwords", LootCategory::Credential, "Passwords file"),
    ("secrets", LootCategory::Credential, "Secrets file"),
    ("passwd", LootCategory::Credential, "Password file"),
    ("shadow", LootCategory::Credential, "Shadow password file"),
    ("htpasswd", LootCategory::Credential, "HTTP password file"),
    (".netrc", LootCategory::Credential, "Network credentials"),
    (".pgpass", LootCategory::Credential, "PostgreSQL password file"),
    (".my.cnf", LootCategory::Credential, "MySQL config with creds"),
    // SSH
    ("authorized_keys", LootCategory::SshKey, "SSH authorized keys"),
    ("known_hosts", LootCategory::SshKey, "SSH known hosts"),
    (".ssh", LootCategory::SshKey, "SSH directory"),
    // Config files
    (".env", LootCategory::ConfigSecret, "Environment config"),
    (".env.local", LootCategory::ConfigSecret, "Local environment config"),
    (".env.production", LootCategory::ConfigSecret, "Production environment config"),
    ("config.json", LootCategory::ConfigSecret, "JSON config"),
    ("settings.json", LootCategory::ConfigSecret, "Settings file"),
    ("appsettings.json", LootCategory::ConfigSecret, ".NET app settings"),
    ("web.config", LootCategory::ConfigSecret, "IIS web config"),
    ("application.properties", LootCategory::ConfigSecret, "Java app properties"),
    ("application.yml", LootCategory::ConfigSecret, "Java app YAML config"),
    (".npmrc", LootCategory::ConfigSecret, "NPM config"),
    (".pypirc", LootCategory::ConfigSecret, "PyPI config"),
    ("docker-compose.yml", LootCategory::ConfigSecret, "Docker compose"),
    (".docker/config.json", LootCategory::ConfigSecret, "Docker config"),
    (".kube/config", LootCategory::ConfigSecret, "Kubernetes config"),
    ("kubeconfig", LootCategory::ConfigSecret, "Kubernetes config"),
    // AWS
    (".aws/credentials", LootCategory::Credential, "AWS credentials"),
    (".aws/config", LootCategory::ConfigSecret, "AWS config"),
    // GCP
    ("service-account.json", LootCategory::Credential, "GCP service account"),
    ("gcloud/credentials", LootCategory::Credential, "GCloud credentials"),
    // Azure
    (".azure/credentials", LootCategory::Credential, "Azure credentials"),
    // Git
    (".git-credentials", LootCategory::Credential, "Git credentials"),
    (".gitconfig", LootCategory::ConfigSecret, "Git config"),
    // History files
    (".bash_history", LootCategory::ConfigSecret, "Bash history"),
    (".zsh_history", LootCategory::ConfigSecret, "Zsh history"),
    (".python_history", LootCategory::ConfigSecret, "Python history"),
    (".mysql_history", LootCategory::ConfigSecret, "MySQL history"),
    (".psql_history", LootCategory::ConfigSecret, "PostgreSQL history"),
    // Tokens
    (".hub", LootCategory::Credential, "Hub CLI config"),
    (".gh/hosts.yml", LootCategory::Credential, "GitHub CLI hosts"),
];

/// Content patterns for detecting secrets in file contents
pub struct ContentPattern {
    pub name: &'static str,
    pub pattern: &'static str,
    pub category: LootCategory,
    pub score_boost: u32,
}

pub static CONTENT_PATTERNS: &[ContentPattern] = &[
    // AWS
    ContentPattern {
        name: "AWS Access Key",
        pattern: r"(?i)AKIA[0-9A-Z]{16}",
        category: LootCategory::Credential,
        score_boost: 50,
    },
    ContentPattern {
        name: "AWS Secret Key",
        pattern: r#"(?i)(?:aws)?_?(?:secret)?_?(?:access)?_?key["\s:=]+[A-Za-z0-9/+=]{40}"#,
        category: LootCategory::Credential,
        score_boost: 50,
    },
    // API Keys
    ContentPattern {
        name: "Generic API Key",
        pattern: r#"(?i)(?:api[_-]?key|apikey)["\s:=]+[A-Za-z0-9_\-]{20,}"#,
        category: LootCategory::Credential,
        score_boost: 40,
    },
    ContentPattern {
        name: "Generic Secret",
        pattern: r#"(?i)(?:secret|token|password|passwd|pwd)["\s:=]+[A-Za-z0-9_\-]{8,}"#,
        category: LootCategory::Credential,
        score_boost: 35,
    },
    // Private Keys
    ContentPattern {
        name: "RSA Private Key",
        pattern: r"-----BEGIN RSA PRIVATE KEY-----",
        category: LootCategory::PrivateKey,
        score_boost: 60,
    },
    ContentPattern {
        name: "OpenSSH Private Key",
        pattern: r"-----BEGIN OPENSSH PRIVATE KEY-----",
        category: LootCategory::SshKey,
        score_boost: 60,
    },
    ContentPattern {
        name: "EC Private Key",
        pattern: r"-----BEGIN EC PRIVATE KEY-----",
        category: LootCategory::PrivateKey,
        score_boost: 60,
    },
    ContentPattern {
        name: "PGP Private Key",
        pattern: r"-----BEGIN PGP PRIVATE KEY BLOCK-----",
        category: LootCategory::PrivateKey,
        score_boost: 60,
    },
    // GitHub
    ContentPattern {
        name: "GitHub Token",
        pattern: r"(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9_]{36,}",
        category: LootCategory::Credential,
        score_boost: 50,
    },
    // Slack
    ContentPattern {
        name: "Slack Token",
        pattern: r"xox[baprs]-[0-9]{10,13}-[0-9]{10,13}[a-zA-Z0-9-]*",
        category: LootCategory::Credential,
        score_boost: 45,
    },
    // JWT
    ContentPattern {
        name: "JWT Token",
        pattern: r"eyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+",
        category: LootCategory::Credential,
        score_boost: 30,
    },
    // Database connection strings
    ContentPattern {
        name: "Database URL",
        pattern: r"(?:postgres|mysql|mongodb|redis)://[^\s]+:[^\s]+@[^\s]+",
        category: LootCategory::Credential,
        score_boost: 55,
    },
    // Basic auth
    ContentPattern {
        name: "Basic Auth Header",
        pattern: r"(?i)authorization:\s*basic\s+[A-Za-z0-9+/=]+",
        category: LootCategory::Credential,
        score_boost: 40,
    },
    // Bearer tokens
    ContentPattern {
        name: "Bearer Token",
        pattern: r"(?i)authorization:\s*bearer\s+[A-Za-z0-9._\-]+",
        category: LootCategory::Credential,
        score_boost: 40,
    },
];

lazy_static! {
    pub static ref COMPILED_CONTENT_PATTERNS: Vec<(Regex, &'static ContentPattern)> = {
        CONTENT_PATTERNS
            .iter()
            .filter_map(|p| Regex::new(p.pattern).ok().map(|r| (r, p)))
            .collect()
    };
}

/// Check if a filename matches any sensitive patterns
pub fn match_filename(filename: &str) -> Option<(LootCategory, &'static str)> {
    let lower = filename.to_lowercase();

    // Check exact filename matches
    for (pattern, category, desc) in SENSITIVE_FILENAMES {
        if lower == *pattern || lower.ends_with(pattern) || lower.contains(pattern) {
            return Some((*category, desc));
        }
    }

    None
}

/// Check if a file extension matches any patterns
pub fn match_extension(ext: &str) -> Option<(LootCategory, &'static str)> {
    let lower = ext.to_lowercase();

    for pattern in FILE_PATTERNS {
        if pattern.extensions.contains(&lower.as_str()) {
            return Some((pattern.category, pattern.description));
        }
    }

    None
}

/// Scan content for secrets, returning matches
pub fn scan_content(content: &str) -> Vec<(&'static ContentPattern, String)> {
    let mut matches = Vec::new();

    for (regex, pattern) in COMPILED_CONTENT_PATTERNS.iter() {
        if let Some(m) = regex.find(content) {
            // Redact the actual match for safety
            let matched = m.as_str();
            let redacted = if matched.len() > 20 {
                format!("{}...{}", &matched[..10], &matched[matched.len()-5..])
            } else {
                matched.to_string()
            };
            matches.push((*pattern, redacted));
        }
    }

    matches
}
