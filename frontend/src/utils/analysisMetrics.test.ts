import { describe, expect, it } from "vitest";
import type { Finding } from "../types";
import {
  applySuggestedFixToSource,
  countSeverities,
  riskLabelFor,
} from "./analysisMetrics";

function makeFinding(severity: Finding["severity"], lines: number[]): Finding {
  return {
    id: `rule-${severity}`,
    title: `Achado ${severity}`,
    severity,
    cwe: "CWE-79",
    owaspId: "A05",
    owaspName: "Injeção",
    description: "Descrição",
    recommendation: "Recomendação",
    impact: "Impacto",
    prevention: "Prevenção",
    locations: lines,
    evidence: lines.map((line) => `line ${line}`),
  };
}

describe("analysisMetrics", () => {
  it("separa contagens de Média e Baixa corretamente", () => {
    const counts = countSeverities([
      makeFinding("Crítica", [1]),
      makeFinding("Alta", [2, 3]),
      makeFinding("Média", [4]),
      makeFinding("Baixa", [5, 6, 7]),
    ]);

    expect(counts).toEqual({
      critical: 1,
      high: 2,
      medium: 1,
      low: 3,
      occurrences: 7,
    });
  });

  it("aplica correção sugerida na linha exata preservando CRLF", () => {
    const source = "DEBUG = True\r\nPORT = 8000\r\n";
    const updated = applySuggestedFixToSource(source, 1, {
      before: "DEBUG = True",
      after: "DEBUG = False",
      explanation: "Desative o modo debug.",
    });

    expect(updated).toBe("DEBUG = False\r\nPORT = 8000\r\n");
  });

  it("retorna null quando a linha já foi alterada", () => {
    const source = "DEBUG = False\n";
    const updated = applySuggestedFixToSource(source, 1, {
      before: "DEBUG = True",
      after: "DEBUG = False",
      explanation: "Desative o modo debug.",
    });

    expect(updated).toBeNull();
  });

  it("classifica rótulos de postura de risco", () => {
    expect(riskLabelFor(null)).toBe("Aguardando análise");
    expect(riskLabelFor(85)).toBe("Boa postura");
    expect(riskLabelFor(60)).toBe("Atenção necessária");
    expect(riskLabelFor(40)).toBe("Risco elevado");
  });
});
