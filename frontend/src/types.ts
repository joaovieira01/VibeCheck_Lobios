/**
 * Contratos compartilhados entre a interface web e a API do VibeCheck.
 * Os campos espelham exatamente o JSON camelCase definido em `backend/app/schemas.py`.
 */

/** Patch determinístico sugerido para uma ocorrência específica de um achado. */
export interface SuggestedFix {
  before: string;
  after: string;
  explanation: string;
}

/** Veredito opcional atribuído pela camada de triagem com IA no backend. */
export type AIVerdict = "confirmado" | "falso_positivo" | "incerto";

/** Achado estático detectado pelas regras do scanner e enriquecido opcionalmente por IA. */
export interface Finding {
  id: string;
  title: string;
  severity: "Crítica" | "Alta" | "Média" | "Baixa";
  cwe: string;
  owaspId: string;
  owaspName: string;
  description: string;
  recommendation: string;
  impact: string;
  prevention: string;
  locations: number[];
  evidence: string[];
  suggestedFix?: SuggestedFix[];
  aiVerdict?: AIVerdict;
  aiConfidence?: number;
  aiReason?: string;
}

/** Sugestão adicional de função de risco identificada pela camada de IA (separada das regras). */
export interface AIFinding {
  id: string;
  title: string;
  category: string;
  line: number;
  severity: "Alta";
  origin: "ia";
  confidence: number;
  reason: string;
  notice: string;
}

/** Metadados de execução da camada opcional de IA no backend. */
export interface AISummary {
  status: "ativa" | "desativada" | "indisponivel";
  calls: number;
  model?: string;
  errorCode?: string;
}

/** Status da consulta opcional de dependências (SCA) em OSV, PyPI e npm. */
export interface OnlineDependencyCheck {
  status: "concluida" | "indisponivel" | "limitada";
  packagesChecked: number;
  message?: string;
}

/** Resultado completo da análise de um arquivo ou trecho de código. */
export interface Analysis {
  id: string;
  filename: string;
  language: string;
  linesAnalyzed: number;
  createdAt: string;
  durationMs: number;
  findings: Finding[];
  rulesRun: number;
  aiFindings?: AIFinding[];
  aiSummary?: AISummary;
  onlineDependencyCheck?: OnlineDependencyCheck;
}

/** Entrada bruta de código enviada ao scanner individual ou em lote. */
export interface AnalysisInput {
  filename: string;
  source: string;
}

/** Dados mínimos da conta autenticada no workspace. */
export interface UserSession {
  id: string;
  email: string;
}

/** Contrato de execução e histórico de análises por arquivo. */
export interface AnalysisService {
  analyze(input: AnalysisInput): Promise<Analysis>;
  getHistory(): Promise<Analysis[]>;
  clearHistory(): Promise<void>;
}

/** Resultado detalhado da varredura de um repositório (ZIP ou URL Git). */
export interface RepositoryAnalysis {
  id: string;
  analysisType: "repository";
  filename: string;
  createdAt: string;
  findingsByFile: Record<string, Finding[]>;
  countsBySeverity: Partial<Record<Finding["severity"], number>>;
  countsByOwasp: Record<string, number>;
  filesAnalyzed: string[];
  ignoredFiles: Array<{ path: string; reason: string }>;
  filesNotAnalyzed: string[];
  partial: boolean;
  durationSeconds: number;
  findingsTruncated: boolean;
  truncatedFindingsCount: number;
  truncatedOccurrencesCount: number;
  pathsTruncated: boolean;
  onlineDependencyCheck?: OnlineDependencyCheck;
}

/** Item resumido retornado pela listagem de histórico de repositórios. */
export interface RepositoryAnalysisHistoryItem {
  id: string;
  filename: string;
  createdAt: string;
  countsBySeverity: Partial<Record<Finding["severity"], number>>;
  countsByOwasp: Record<string, number>;
  filesAnalyzedCount: number;
  partial: boolean;
  durationSeconds: number;
  findingsTruncated: boolean;
  truncatedFindingsCount: number;
  truncatedOccurrencesCount: number;
}

/** Parâmetros para análise direta de repositório remoto GitHub ou GitLab. */
export interface GitRepositoryInput {
  repoUrl: string;
  ref?: string;
  accessToken?: string;
}

/** Contrato de análise e histórico para varreduras completas de repositórios. */
export interface RepositoryAnalysisService {
  analyzeRepository(file: File): Promise<RepositoryAnalysis>;
  analyzeGitRepository(input: GitRepositoryInput): Promise<RepositoryAnalysis>;
  getRepositoryHistory(): Promise<RepositoryAnalysisHistoryItem[]>;
  getRepositoryAnalysis(id: string): Promise<RepositoryAnalysis>;
}
