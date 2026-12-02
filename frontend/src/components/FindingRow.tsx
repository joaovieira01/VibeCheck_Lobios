import {
  AlertTriangle,
  ArrowUpRight,
  Bug,
  CheckCircle2,
  ChevronDown,
  FileCode2,
  ShieldCheck,
  Sparkles,
} from "lucide-react";
import { useState } from "react";
import type { AIVerdict, Finding, SuggestedFix } from "../types";
import { severityStyle } from "../utils/analysisMetrics";
import { FindingFix } from "./FindingFix";

const AI_VERDICT_LABELS: Record<AIVerdict, { label: string; tone: string }> = {
  confirmado: { label: "Confirmado pela IA", tone: "confirmed" },
  falso_positivo: { label: "Possível falso positivo", tone: "false-positive" },
  incerto: { label: "Triagem incerta", tone: "uncertain" },
};

/**
 * Linha expansível de achado estático com evidências por linha, contexto OWASP/CWE,
 * triagem opcional da IA e correção sugerida em 1 clique.
 */
export function FindingRow({
  finding,
  filename,
  onApplyFix,
}: {
  finding: Finding;
  filename: string;
  onApplyFix?: (lineNumber: number, fix: SuggestedFix) => boolean;
}) {
  const [open, setOpen] = useState(false);
  const verdictMeta = finding.aiVerdict ? AI_VERDICT_LABELS[finding.aiVerdict] : null;

  return (
    <article className={`finding-row ${open ? "is-open" : ""}`}>
      <button
        className="finding-summary"
        type="button"
        aria-expanded={open}
        onClick={() => setOpen((value) => !value)}
      >
        <span className={`finding-severity ${severityStyle(finding.severity)}`}>
          {finding.severity === "Crítica" ? <AlertTriangle size={14} /> : <Bug size={14} />}
        </span>
        <span className="finding-summary-copy">
          <strong>
            {finding.title}
            {verdictMeta && (
              <span className={`ai-verdict-pill ${verdictMeta.tone}`}>
                <Sparkles size={11} /> {verdictMeta.label}
              </span>
            )}
          </strong>
          <span>
            {finding.owaspId}:2025 <span className="bullet-divider">·</span>{" "}
            {finding.cwe}
          </span>
        </span>
        <span className="finding-location">
          <FileCode2 size={13} />
          {finding.locations.length === 1
            ? `linha ${finding.locations[0]}`
            : `${finding.locations.length} linhas`}
          <ChevronDown className="finding-chevron" size={15} />
        </span>
      </button>
      {open && (
        <div className="finding-expanded">
          <div className="finding-description">
            <span className="detail-label">O QUE ENCONTRAMOS</span>
            <p>{finding.description}</p>
          </div>
          {verdictMeta && (
            <div className={`finding-ai-triage tone-${verdictMeta.tone}`}>
              <span className="detail-label">
                <Sparkles size={12} /> TRIAGEM DA IA · {verdictMeta.label.toUpperCase()}
                {typeof finding.aiConfidence === "number" && (
                  <> ({Math.round(finding.aiConfidence * 100)}% de confiança)</>
                )}
              </span>
              <p>{finding.aiReason || "Avaliação contextual complementar ao scanner estático."}</p>
            </div>
          )}
          <div className="evidence-list">
            <span className="detail-label">EVIDÊNCIA NO ARQUIVO</span>
            {finding.evidence.map((evidence, index) => (
              <div className="evidence-code" key={`${finding.id}-${finding.locations[index]}`}>
                <span>{String(finding.locations[index]).padStart(3, "0")}</span>
                <code>{evidence || "(linha vazia)"}</code>
              </div>
            ))}
            <p className="evidence-file">{filename}</p>
          </div>
          <div className="finding-action-grid">
            <div className="action-card action-fix">
              <span className="detail-label"><CheckCircle2 size={13} /> COMO CORRIGIR</span>
              <p>{finding.recommendation}</p>
            </div>
            <div className="action-card action-impact">
              <span className="detail-label"><AlertTriangle size={13} /> SE FICAR ASSIM</span>
              <p>{finding.impact}</p>
            </div>
            <div className="action-card action-prevent">
              <span className="detail-label"><ShieldCheck size={13} /> COMO EVITAR DEPOIS</span>
              <p>{finding.prevention}</p>
            </div>
          </div>
          {finding.suggestedFix && (
            <FindingFix
              fixes={finding.suggestedFix}
              locations={finding.locations}
              onApplyFix={onApplyFix}
            />
          )}
          <a
            className="owasp-learn-link"
            href={`https://cwe.mitre.org/data/definitions/${finding.cwe.replace("CWE-", "")}.html`}
            target="_blank"
            rel="noreferrer"
          >
            Saiba mais sobre {finding.cwe} <ArrowUpRight size={13} />
          </a>
        </div>
      )}
    </article>
  );
}
