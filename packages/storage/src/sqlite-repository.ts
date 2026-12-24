import { DatabaseSync } from "node:sqlite";
import type { PinnedEvidence, ResearchProject, SecurityFinding } from "@optimus-watcher/shared-types";
import { redactSensitiveText } from "@optimus-watcher/ai-assistant";
import type { PinEvidenceInput, ResearchNote } from "./index.js";

const FORBIDDEN_SECRET_FIELDS = /(?:set-cookie:|cookie:|authorization:\s*bearer|eyJ[A-Za-z0-9_-]{5,}\.)/i;

export class SqliteResearchRepository {
  private db: DatabaseSync;

  constructor(dbPath: string) {
    this.db = new DatabaseSync(dbPath);
    this.initSchema();
  }

  private initSchema(): void {
    this.db.exec(`
      PRAGMA foreign_keys = ON;
      CREATE TABLE IF NOT EXISTS research_projects (
        id TEXT PRIMARY KEY,
        name TEXT NOT NULL,
        description TEXT NOT NULL DEFAULT '',
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL
      );
      CREATE TABLE IF NOT EXISTS security_findings (
        id TEXT PRIMARY KEY,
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
        FOREIGN KEY (project_id) REFERENCES research_projects(id) ON DELETE SET NULL
      );
      CREATE TABLE IF NOT EXISTS research_notes (
        id TEXT PRIMARY KEY,
        project_id TEXT NOT NULL,
        finding_id TEXT,
        content TEXT NOT NULL,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL,
        FOREIGN KEY (project_id) REFERENCES research_projects(id) ON DELETE CASCADE
      );
      CREATE TABLE IF NOT EXISTS pinned_evidence (
        id TEXT PRIMARY KEY,
        project_id TEXT NOT NULL,
        kind TEXT NOT NULL,
        label TEXT NOT NULL,
        url TEXT NOT NULL,
        timestamp TEXT NOT NULL,
        redacted_snippet TEXT NOT NULL,
        FOREIGN KEY (project_id) REFERENCES research_projects(id) ON DELETE CASCADE
      );
    `);
  }

  createProject(project: ResearchProject): void {
    this.db
      .prepare(
        `INSERT OR REPLACE INTO research_projects (id, name, description, created_at, updated_at)
         VALUES (?, ?, ?, ?, ?)`
      )
      .run(project.id, project.name, project.description, project.createdAt, project.updatedAt);
  }

  listProjects(): ResearchProject[] {
    const rows = this.db.prepare(`SELECT * FROM research_projects ORDER BY created_at DESC`).all();
    return rows.map((r) => ({
      id: String(r.id),
      name: String(r.name),
      description: String(r.description),
      createdAt: String(r.created_at),
      updatedAt: String(r.updated_at)
    }));
  }

  saveFinding(finding: SecurityFinding, options?: { isPrivateBrowsing?: boolean }): boolean {
    if (options?.isPrivateBrowsing) return false;
    const evidenceJson = JSON.stringify(finding.evidence);
    if (FORBIDDEN_SECRET_FIELDS.test(evidenceJson)) {
      throw new Error("Data minimization violation: raw cookies, Bearer tokens, or JWTs cannot be persisted.");
    }
    this.db
      .prepare(
        `INSERT OR REPLACE INTO security_findings
         (id, project_id, url, category, title, description, severity, risk_score, confidence, limitations, evidence_json, recommendation, rule_id, rule_version, false_positive, observed_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
      )
      .run(
        finding.id,
        finding.projectId ?? null,
        finding.url,
        finding.category,
        finding.title,
        finding.description,
        finding.severity,
        finding.riskScore,
        finding.confidence,
        finding.limitations,
        evidenceJson,
        finding.recommendation,
        finding.ruleId,
        finding.ruleVersion,
        finding.falsePositive ? 1 : 0,
        finding.observedAt
      );
    return true;
  }

  listFindings(projectId?: string): SecurityFinding[] {
    const rows = projectId
      ? this.db.prepare(`SELECT * FROM security_findings WHERE project_id = ?`).all(projectId)
      : this.db.prepare(`SELECT * FROM security_findings`).all();
    return rows.map((r) => ({
      id: String(r.id),
      projectId: r.project_id ? String(r.project_id) : undefined,
      url: String(r.url),
      category: String(r.category) as SecurityFinding["category"],
      title: String(r.title),
      description: String(r.description),
      severity: String(r.severity) as SecurityFinding["severity"],
      riskScore: Number(r.risk_score),
      confidence: String(r.confidence) as SecurityFinding["confidence"],
      limitations: String(r.limitations),
      evidence: JSON.parse(String(r.evidence_json)),
      recommendation: String(r.recommendation),
      ruleId: String(r.rule_id),
      ruleVersion: String(r.rule_version),
      falsePositive: Number(r.false_positive) === 1,
      observedAt: String(r.observed_at)
    }));
  }

  addNote(note: ResearchNote): void {
    this.db
      .prepare(
        `INSERT OR REPLACE INTO research_notes (id, project_id, finding_id, content, created_at, updated_at)
         VALUES (?, ?, ?, ?, ?, ?)`
      )
      .run(note.id, note.projectId, note.findingId ?? null, note.content, note.createdAt, note.updatedAt);
  }

  pinEvidence(input: PinEvidenceInput, options?: { isPrivateBrowsing?: boolean }): PinnedEvidence | null {
    if (options?.isPrivateBrowsing) return null;
    const item: PinnedEvidence = {
      id: input.id,
      projectId: input.projectId,
      kind: input.kind,
      label: redactSensitiveText(input.label),
      url: redactSensitiveText(input.url),
      timestamp: input.timestamp || new Date().toISOString(),
      redactedSnippet: redactSensitiveText(input.snippet)
    };
    this.db
      .prepare(
        `INSERT OR REPLACE INTO pinned_evidence
         (id, project_id, kind, label, url, timestamp, redacted_snippet)
         VALUES (?, ?, ?, ?, ?, ?, ?)`
      )
      .run(
        item.id,
        item.projectId,
        item.kind,
        item.label,
        item.url,
        item.timestamp,
        item.redactedSnippet
      );
    return item;
  }

  listPinnedEvidence(projectId?: string): PinnedEvidence[] {
    const rows = projectId
      ? this.db.prepare(`SELECT * FROM pinned_evidence WHERE project_id = ? ORDER BY timestamp DESC`).all(projectId)
      : this.db.prepare(`SELECT * FROM pinned_evidence ORDER BY timestamp DESC`).all();
    return rows.map((r) => ({
      id: String(r.id),
      projectId: String(r.project_id),
      kind: String(r.kind) as PinnedEvidence["kind"],
      label: String(r.label),
      url: String(r.url),
      timestamp: String(r.timestamp),
      redactedSnippet: String(r.redacted_snippet)
    }));
  }

  removePinnedEvidence(id: string): boolean {
    const result = this.db.prepare(`DELETE FROM pinned_evidence WHERE id = ?`).run(id);
    return Number(result.changes) > 0;
  }

  clearAll(): void {
    this.db.exec(
      `DELETE FROM pinned_evidence; DELETE FROM research_notes; DELETE FROM security_findings; DELETE FROM research_projects;`
    );
  }

  close(): void {
    this.db.close();
  }
}

