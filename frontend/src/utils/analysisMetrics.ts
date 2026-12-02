import type { Analysis, Finding, SuggestedFix } from "../types";

export interface SeverityCounts {
  critical: number;
  high: number;
  medium: number;
  low: number;
  occurrences: number;
}

/** Mapeia a severidade em português para a classe CSS correspondente. */
export function severityStyle(severity: Finding["severity"]): string {
  if (severity === "Crítica") return "critical";
  if (severity === "Alta") return "high";
  if (severity === "Média") return "medium";
  return "low";
}

/** Soma o total de ocorrências (linhas apontadas) em uma análise. */
export function findingOccurrences(analysis: Analysis): number {
  return analysis.findings.reduce(
    (total, finding) => total + finding.locations.length,
    0,
  );
}

/** Agrega ocorrências por severidade sem misturar Baixa com Média. */
export function countSeverities(findings: Finding[]): SeverityCounts {
  return findings.reduce<SeverityCounts>(
    (total, finding) => {
      const occurrences = finding.locations.length;
      if (finding.severity === "Crítica") total.critical += occurrences;
      else if (finding.severity === "Alta") total.high += occurrences;
      else if (finding.severity === "Média") total.medium += occurrences;
      else total.low += occurrences;
      total.occurrences += occurrences;
      return total;
    },
    { critical: 0, high: 0, medium: 0, low: 0, occurrences: 0 },
  );
}

/** Calcula o índice estático de segurança (5 a 100) ponderado por severidade. */
export function scoreFor(analysis: Analysis): number {
  const weights: Record<Finding["severity"], number> = {
    Crítica: 5,
    Alta: 3,
    Média: 1.5,
    Baixa: 0.5,
  };
  const weighted = analysis.findings.reduce(
    (total, finding) =>
      total + weights[finding.severity] * finding.locations.length,
    0,
  );
  return Math.max(5, Math.round(100 * 0.86 ** weighted));
}

/** Retorna o rótulo textual de postura para um índice calculado. */
export function riskLabelFor(score: number | null): string {
  if (score === null) return "Aguardando análise";
  if (score >= 80) return "Boa postura";
  if (score >= 55) return "Atenção necessária";
  return "Risco elevado";
}

/**
 * Aplica uma correção sugerida na linha exata (1-based) do código-fonte.
 * Retorna o novo código se a linha ainda corresponder ao trecho esperado,
 * ou `null` se a linha já tiver sido alterada ou estiver fora do intervalo.
 */
export function applySuggestedFixToSource(
  source: string,
  lineNumber: number,
  fix: SuggestedFix,
): string | null {
  if (!Number.isInteger(lineNumber) || lineNumber < 1) return null;
  const lineEnding = source.includes("\r\n") ? "\r\n" : "\n";
  const lines = source.split(/\r?\n/);
  const targetIndex = lineNumber - 1;
  if (targetIndex >= lines.length) return null;

  const currentLine = lines[targetIndex];
  if (currentLine === fix.before) {
    lines[targetIndex] = fix.after;
    return lines.join(lineEnding);
  }

  if (currentLine.trim() === fix.before.trim()) {
    const indent = currentLine.match(/^\s*/)?.[0] ?? "";
    lines[targetIndex] = `${indent}${fix.after.trimStart()}`;
    return lines.join(lineEnding);
  }

  return null;
}
