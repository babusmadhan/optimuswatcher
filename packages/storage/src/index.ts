import type { PinnedEvidence, ResearchProject, SecurityFinding } from "@optimus-watcher/shared-types";
import { redactSensitiveText } from "@optimus-watcher/ai-assistant";

export interface ResearchNote {
  id: string;
  projectId: string;
  findingId?: string;
  content: string;
  createdAt: string;
  updatedAt: string;
}

export interface StorageSnapshot {
  projects: ResearchProject[];
  findings: SecurityFinding[];
  notes: ResearchNote[];
  pinnedEvidence: PinnedEvidence[];
}

export interface PinEvidenceInput {
  id: string;
  projectId: string;
  kind: "header" | "cookie" | "finding";
  label: string;
  url: string;
  snippet: string;
  timestamp?: string;
}

const FORBIDDEN_SECRET_FIELDS = /(?:set-cookie:|cookie:|authorization:\s*bearer|eyJ[A-Za-z0-9_-]{5,}\.)/i;

export class ResearchRepository {
  private projects = new Map<string, ResearchProject>();
  private findings = new Map<string, SecurityFinding>();
  private notes = new Map<string, ResearchNote>();
  private pinned = new Map<string, PinnedEvidence>();

  createProject(project: ResearchProject): ResearchProject {
    this.projects.set(project.id, { ...project });
    return project;
  }

  listProjects(): ResearchProject[] {
    return Array.from(this.projects.values());
  }

  saveFinding(finding: SecurityFinding, options?: { isPrivateBrowsing?: boolean }): SecurityFinding | null {
    // Data minimization: never retain findings from private browsing sessions automatically
    if (options?.isPrivateBrowsing) {
      return null;
    }

    const serializedEvidence = JSON.stringify(finding.evidence);
    if (FORBIDDEN_SECRET_FIELDS.test(serializedEvidence)) {
      throw new Error("Data minimization violation: finding evidence must not contain raw cookies, Bearer tokens, or JWTs.");
    }

    this.findings.set(finding.id, { ...finding });
    return finding;
  }

  listFindings(projectId?: string): SecurityFinding[] {
    const all = Array.from(this.findings.values());
    return projectId ? all.filter((f) => f.projectId === projectId) : all;
  }

  setFalsePositive(findingId: string, falsePositive: boolean): SecurityFinding | undefined {
    const existing = this.findings.get(findingId);
    if (!existing) return undefined;
    const updated = { ...existing, falsePositive };
    this.findings.set(findingId, updated);
    return updated;
  }

  pinEvidence(input: PinEvidenceInput, options?: { isPrivateBrowsing?: boolean }): PinnedEvidence | null {
    if (options?.isPrivateBrowsing) {
      return null;
    }
    const item: PinnedEvidence = {
      id: input.id,
      projectId: input.projectId,
      kind: input.kind,
      label: redactSensitiveText(input.label),
      url: redactSensitiveText(input.url),
      timestamp: input.timestamp || new Date().toISOString(),
      redactedSnippet: redactSensitiveText(input.snippet)
    };
    this.pinned.set(item.id, item);
    return item;
  }

  listPinnedEvidence(projectId?: string): PinnedEvidence[] {
    const all = Array.from(this.pinned.values());
    return projectId ? all.filter((p) => p.projectId === projectId) : all;
  }

  removePinnedEvidence(id: string): boolean {
    return this.pinned.delete(id);
  }

  addNote(note: ResearchNote): ResearchNote {
    this.notes.set(note.id, { ...note });
    return note;
  }

  listNotes(projectId: string): ResearchNote[] {
    return Array.from(this.notes.values()).filter((n) => n.projectId === projectId);
  }

  exportAll(): StorageSnapshot {
    return {
      projects: this.listProjects(),
      findings: this.listFindings(),
      notes: Array.from(this.notes.values()),
      pinnedEvidence: this.listPinnedEvidence()
    };
  }

  clearAllResearchData(): void {
    this.projects.clear();
    this.findings.clear();
    this.notes.clear();
    this.pinned.clear();
  }
}
