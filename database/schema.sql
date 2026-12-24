-- Optimus Watcher Local-First SQLite Schema
-- Version: 0.1.0

PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS browser_profiles (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    is_private INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS browsing_history (
    id TEXT PRIMARY KEY,
    profile_id TEXT NOT NULL,
    url TEXT NOT NULL,
    title TEXT,
    visited_at TEXT NOT NULL,
    FOREIGN KEY (profile_id) REFERENCES browser_profiles(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS bookmarks (
    id TEXT PRIMARY KEY,
    profile_id TEXT NOT NULL,
    url TEXT NOT NULL,
    title TEXT NOT NULL,
    created_at TEXT NOT NULL,
    FOREIGN KEY (profile_id) REFERENCES browser_profiles(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS research_projects (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS authorized_scopes (
    id TEXT PRIMARY KEY,
    project_id TEXT NOT NULL,
    target_pattern TEXT NOT NULL,
    authorization_note TEXT NOT NULL,
    confirmed_by_user INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    FOREIGN KEY (project_id) REFERENCES research_projects(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS security_scans (
    id TEXT PRIMARY KEY,
    project_id TEXT,
    url TEXT NOT NULL,
    overall_score INTEGER NOT NULL,
    risk_band TEXT NOT NULL,
    rule_set_version TEXT NOT NULL,
    observed_at TEXT NOT NULL,
    FOREIGN KEY (project_id) REFERENCES research_projects(id) ON DELETE SET NULL
);

CREATE TABLE IF NOT EXISTS security_findings (
    id TEXT PRIMARY KEY,
    scan_id TEXT,
    project_id TEXT,
    url TEXT NOT NULL,
    category TEXT NOT NULL,
    title TEXT NOT NULL,
    description TEXT NOT NULL,
    severity TEXT NOT NULL,
    risk_score INTEGER NOT NULL,
    confidence TEXT NOT NULL,
    limitations TEXT NOT NULL,
    evidence_json TEXT NOT NULL,
    recommendation TEXT NOT NULL,
    rule_id TEXT NOT NULL,
    rule_version TEXT NOT NULL,
    false_positive INTEGER NOT NULL DEFAULT 0,
    observed_at TEXT NOT NULL,
    FOREIGN KEY (scan_id) REFERENCES security_scans(id) ON DELETE CASCADE,
    FOREIGN KEY (project_id) REFERENCES research_projects(id) ON DELETE SET NULL
);

CREATE TABLE IF NOT EXISTS threat_cache (
    normalized_url TEXT PRIMARY KEY,
    provider TEXT NOT NULL,
    reputation TEXT NOT NULL,
    details TEXT,
    checked_at TEXT NOT NULL,
    expires_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS research_notes (
    id TEXT PRIMARY KEY,
    project_id TEXT NOT NULL,
    finding_id TEXT,
    content TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    FOREIGN KEY (project_id) REFERENCES research_projects(id) ON DELETE CASCADE,
    FOREIGN KEY (finding_id) REFERENCES security_findings(id) ON DELETE SET NULL
);

CREATE TABLE IF NOT EXISTS ai_conversations (
    id TEXT PRIMARY KEY,
    finding_id TEXT,
    provider TEXT NOT NULL,
    sanitized_prompt_preview TEXT NOT NULL,
    response_text TEXT NOT NULL,
    user_approved INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    FOREIGN KEY (finding_id) REFERENCES security_findings(id) ON DELETE SET NULL
);

CREATE TABLE IF NOT EXISTS app_settings (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_findings_project ON security_findings(project_id);
CREATE INDEX IF NOT EXISTS idx_findings_url ON security_findings(url);
CREATE INDEX IF NOT EXISTS idx_history_profile ON browsing_history(profile_id);
CREATE INDEX IF NOT EXISTS idx_threat_expires ON threat_cache(expires_at);

