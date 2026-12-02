import type {
  AIFinding,
  AISummary,
  Analysis,
  AnalysisService,
  Finding,
  GitRepositoryInput,
  OnlineDependencyCheck,
  RepositoryAnalysis,
  RepositoryAnalysisHistoryItem,
  RepositoryAnalysisService,
  SuggestedFix,
  UserSession,
} from "../types";
import { scanSource } from "./scanner";

const HISTORY_KEY = "vibecheck.frontend.history.v1";
const MAX_HISTORY = 20;
const MAX_SOURCE_BYTES = 1_000_000;
const MAX_REPOSITORY_ZIP_BYTES = 25_000_000;

const API_URL = (import.meta.env.VITE_API_URL as string | undefined)?.replace(/\/$/, "");
const TOKEN_KEY = "vibecheck.api.token.v1";
const LOCAL_USERS_KEY = "vibecheck.local.users.v1";

/** Indica se o frontend está conectado ao backend FastAPI via `VITE_API_URL`. */
export const isApiMode = Boolean(API_URL);

function isSuggestedFix(value: unknown): value is SuggestedFix {
  if (typeof value !== "object" || value === null) return false;
  const fix = value as Record<string, unknown>;
  return (
    typeof fix.before === "string" &&
    typeof fix.after === "string" &&
    typeof fix.explanation === "string"
  );
}

function isAIFinding(value: unknown): value is AIFinding {
  if (typeof value !== "object" || value === null) return false;
  const item = value as Record<string, unknown>;
  return (
    typeof item.id === "string" &&
    typeof item.title === "string" &&
    typeof item.category === "string" &&
    Number.isInteger(item.line) &&
    item.severity === "Alta" &&
    item.origin === "ia" &&
    typeof item.confidence === "number" &&
    typeof item.reason === "string" &&
    typeof item.notice === "string"
  );
}

function isAISummary(value: unknown): value is AISummary {
  if (typeof value !== "object" || value === null) return false;
  const summary = value as Record<string, unknown>;
  return (
    ["ativa", "desativada", "indisponivel"].includes(String(summary.status)) &&
    Number.isInteger(summary.calls)
  );
}

function isOnlineDependencyCheck(value: unknown): value is OnlineDependencyCheck {
  if (typeof value !== "object" || value === null) return false;
  const check = value as Record<string, unknown>;
  return (
    ["concluida", "indisponivel", "limitada"].includes(String(check.status)) &&
    Number.isInteger(check.packagesChecked)
  );
}

function isFinding(value: unknown): value is Finding {
  if (typeof value !== "object" || value === null) return false;
  const finding = value as Record<string, unknown>;
  const suggestedFixIsValid =
    finding.suggestedFix === undefined ||
    (Array.isArray(finding.suggestedFix) &&
      Array.isArray(finding.locations) &&
      finding.suggestedFix.length === finding.locations.length &&
      finding.suggestedFix.every(isSuggestedFix));
  const aiVerdictIsValid =
    finding.aiVerdict === undefined ||
    ["confirmado", "falso_positivo", "incerto"].includes(String(finding.aiVerdict));
  const aiConfidenceIsValid =
    finding.aiConfidence === undefined || typeof finding.aiConfidence === "number";
  const aiReasonIsValid =
    finding.aiReason === undefined || typeof finding.aiReason === "string";

  return (
    typeof finding.id === "string" &&
    typeof finding.title === "string" &&
    ["Crítica", "Alta", "Média", "Baixa"].includes(String(finding.severity)) &&
    typeof finding.cwe === "string" &&
    typeof finding.owaspId === "string" &&
    typeof finding.owaspName === "string" &&
    typeof finding.description === "string" &&
    typeof finding.recommendation === "string" &&
    typeof finding.impact === "string" &&
    typeof finding.prevention === "string" &&
    Array.isArray(finding.locations) &&
    finding.locations.every((location) => Number.isInteger(location) && location > 0) &&
    Array.isArray(finding.evidence) &&
    finding.evidence.every((entry) => typeof entry === "string") &&
    suggestedFixIsValid &&
    aiVerdictIsValid &&
    aiConfidenceIsValid &&
    aiReasonIsValid
  );
}

function isAnalysis(value: unknown): value is Analysis {
  if (typeof value !== "object" || value === null) return false;
  const analysis = value as Record<string, unknown>;
  const aiFindingsIsValid =
    analysis.aiFindings === undefined ||
    (Array.isArray(analysis.aiFindings) && analysis.aiFindings.every(isAIFinding));
  const aiSummaryIsValid =
    analysis.aiSummary === undefined || isAISummary(analysis.aiSummary);
  const depCheckIsValid =
    analysis.onlineDependencyCheck === undefined ||
    isOnlineDependencyCheck(analysis.onlineDependencyCheck);

  return (
    typeof analysis.id === "string" &&
    typeof analysis.filename === "string" &&
    typeof analysis.language === "string" &&
    Number.isInteger(analysis.linesAnalyzed) &&
    typeof analysis.createdAt === "string" &&
    Number.isFinite(analysis.durationMs) &&
    Number.isInteger(analysis.rulesRun) &&
    Array.isArray(analysis.findings) &&
    analysis.findings.every(isFinding) &&
    aiFindingsIsValid &&
    aiSummaryIsValid &&
    depCheckIsValid
  );
}

function readHistory(): Analysis[] {
  try {
    const stored = localStorage.getItem(HISTORY_KEY);
    if (!stored) return [];
    const history: unknown = JSON.parse(stored);
    if (!Array.isArray(history) || !history.every(isAnalysis)) {
      throw new Error(
        "O histórico local está em formato inválido. Limpe os dados do navegador para continuar.",
      );
    }
    return history;
  } catch (error) {
    if (error instanceof SyntaxError) {
      throw new Error("O histórico local está corrompido. Limpe os dados do navegador para continuar.");
    }
    throw error;
  }
}

function detectLanguage(filename: string): string {
  const extension = filename.split(".").pop()?.toLowerCase();
  const languages: Record<string, string> = {
    py: "Python",
    js: "JavaScript",
    jsx: "JavaScript / React",
    ts: "TypeScript",
    tsx: "TypeScript / React",
    json: "JSON",
    txt: "Texto / dependências",
    php: "PHP",
    java: "Java",
    go: "Go",
    rb: "Ruby",
    cs: "C#",
    c: "C",
    cpp: "C++",
  };
  return extension ? languages[extension] ?? extension.toUpperCase() : "Texto";
}

/** Implementação 100% local do scanner para uso offline quando `VITE_API_URL` não está definido. */
export class LocalAnalysisService implements AnalysisService {
  async analyze(input: { filename: string; source: string }): Promise<Analysis> {
    const size = new Blob([input.source]).size;
    if (size > MAX_SOURCE_BYTES) {
      throw new Error("O código excede o limite de 1 MB.");
    }
    if (!input.source.trim()) {
      throw new Error("Envie um arquivo ou cole um trecho de código para analisar.");
    }

    const start = performance.now();
    const result = scanSource(input.source, input.filename);
    const analysis: Analysis = {
      id: crypto.randomUUID(),
      filename: input.filename,
      language: detectLanguage(input.filename),
      linesAnalyzed: input.source.split(/\r?\n/).length,
      createdAt: new Date().toISOString(),
      durationMs: Math.round(performance.now() - start),
      findings: result.findings,
      rulesRun: result.rulesRun,
    };

    const history = readHistory();
    try {
      localStorage.setItem(
        HISTORY_KEY,
        JSON.stringify([analysis, ...history].slice(0, MAX_HISTORY)),
      );
    } catch (error) {
      throw new Error(
        error instanceof Error
          ? `A análise foi executada, mas não foi possível salvar o histórico local: ${error.message}`
          : "A análise foi executada, mas não foi possível salvar o histórico local.",
      );
    }

    return analysis;
  }

  async getHistory(): Promise<Analysis[]> {
    return readHistory();
  }

  async clearHistory(): Promise<void> {
    localStorage.removeItem(HISTORY_KEY);
  }
}

function readLocalUsers(): Record<string, string> {
  try {
    const stored = localStorage.getItem(LOCAL_USERS_KEY);
    if (!stored) return {};
    const parsed = JSON.parse(stored) as unknown;
    if (typeof parsed !== "object" || parsed === null) return {};
    return Object.fromEntries(
      Object.entries(parsed as Record<string, unknown>).filter(
        ([, value]) => typeof value === "string",
      ) as [string, string][],
    );
  } catch {
    return {};
  }
}

function writeLocalUsers(users: Record<string, string>): void {
  localStorage.setItem(LOCAL_USERS_KEY, JSON.stringify(users));
}

export function getApiToken(): string | null {
  return localStorage.getItem(TOKEN_KEY);
}

async function authenticateLocally(
  mode: "login" | "signup",
  email: string,
  password: string,
): Promise<UserSession> {
  const normalized = email.trim();
  if (!normalized || !password.trim()) {
    throw new Error("Informe um e-mail e uma senha válidos.");
  }
  const key = normalized.toLowerCase();
  const users = readLocalUsers();
  if (mode === "signup") {
    users[key] = password;
    writeLocalUsers(users);
  } else if (!users[key]) {
    throw new Error("Conta não encontrada neste navegador. Crie uma conta primeiro.");
  } else if (users[key] !== password) {
    throw new Error("Senha incorreta para este usuário local.");
  }
  localStorage.setItem(TOKEN_KEY, `local-session:${key}`);
  return { id: key, email: normalized };
}

/** Autentica ou cria conta na API (ou localmente no navegador quando sem `VITE_API_URL`). */
export async function authenticateWithApi(
  mode: "login" | "signup",
  email: string,
  password: string,
): Promise<UserSession> {
  if (!API_URL) {
    return authenticateLocally(mode, email, password);
  }
  const response = await fetch(`${API_URL}/api/auth/${mode === "signup" ? "register" : "login"}`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ email, password }),
  });
  const payload = await response.json().catch(() => ({}));
  if (!response.ok) {
    throw new Error(typeof payload.detail === "string" ? payload.detail : "Não foi possível autenticar.");
  }
  if (typeof payload.token !== "string") {
    throw new Error("A API respondeu sem token de sessão.");
  }
  localStorage.setItem(TOKEN_KEY, payload.token);
  const user = payload.user as Partial<UserSession> | undefined;
  return {
    id: typeof user?.id === "string" ? user.id : email.trim().toLowerCase(),
    email: typeof user?.email === "string" ? user.email : email.trim(),
  };
}

/** Restaura a sessão salva no navegador validando o token na API quando conectada. */
export async function restoreSession(): Promise<UserSession | null> {
  const token = getApiToken();
  if (!token) return null;
  if (!API_URL) {
    if (token.startsWith("local-session:")) {
      const email = token.slice("local-session:".length);
      return email ? { id: email, email } : null;
    }
    if (token.startsWith("local-demo-token:")) {
      const email = token.slice("local-demo-token:".length);
      return email ? { id: email, email } : null;
    }
    return null;
  }

  try {
    const response = await fetch(`${API_URL}/api/auth/me`, {
      headers: { Authorization: `Bearer ${token}` },
    });
    if (!response.ok) {
      localStorage.removeItem(TOKEN_KEY);
      return null;
    }
    const user = (await response.json()) as Partial<UserSession>;
    if (typeof user.id !== "string" || typeof user.email !== "string") {
      localStorage.removeItem(TOKEN_KEY);
      return null;
    }
    return { id: user.id, email: user.email };
  } catch {
    return null;
  }
}

/** Solicita envio do link de recuperação de senha pela API. */
export async function requestPasswordReset(email: string): Promise<string> {
  if (!API_URL) {
    throw new Error("A recuperação de senha por e-mail exige a API do VibeCheck configurada.");
  }
  const response = await fetch(`${API_URL}/api/auth/password-reset`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ email: email.trim() }),
  });
  const payload = await response.json().catch(() => ({}));
  if (!response.ok) {
    throw new Error(
      typeof payload.detail === "string"
        ? payload.detail
        : "Não foi possível solicitar a recuperação de senha.",
    );
  }
  return typeof payload.message === "string"
    ? payload.message
    : "Se o e-mail estiver cadastrado, enviaremos as instruções de recuperação.";
}

/** Conclui a redefinição de senha usando o token recebido por e-mail. */
export async function confirmPasswordReset(token: string, newPassword: string): Promise<void> {
  if (!API_URL) {
    throw new Error("A redefinição de senha exige a API do VibeCheck configurada.");
  }
  const response = await fetch(`${API_URL}/api/auth/password-reset/confirm`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ token, newPassword }),
  });
  if (response.status === 204) return;
  const payload = await response.json().catch(() => ({}));
  throw new Error(
    typeof payload.detail === "string"
      ? payload.detail
      : "Não foi possível redefinir a senha. Solicite um novo link.",
  );
}

/** Encerra a sessão atual no backend (se conectado) e remove o token local. */
export function logoutFromApi(): void {
  const token = getApiToken();
  if (API_URL && token) {
    void fetch(`${API_URL}/api/auth/logout`, {
      method: "POST",
      headers: { Authorization: `Bearer ${token}` },
    }).catch(() => undefined);
  }
  localStorage.removeItem(TOKEN_KEY);
}

class ApiAnalysisService implements AnalysisService, RepositoryAnalysisService {
  private async request<T>(path: string, init: RequestInit = {}): Promise<T> {
    const token = getApiToken();
    if (!token) throw new Error("Sua sessão não está conectada à API. Entre novamente.");
    const response = await fetch(`${API_URL}${path}`, {
      ...init,
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${token}`,
        ...(init.headers ?? {}),
      },
    });
    if (response.status === 204) return undefined as T;
    const payload = await response.json().catch(() => ({}));
    if (!response.ok) {
      if (response.status === 401) {
        localStorage.removeItem(TOKEN_KEY);
        throw new Error("Sessão expirada. Entre novamente.");
      }
      throw new Error(typeof payload.detail === "string" ? payload.detail : "Falha ao comunicar com a API.");
    }
    return payload as T;
  }

  analyze(input: { filename: string; source: string }): Promise<Analysis> {
    return this.request<Analysis>("/api/analyses", {
      method: "POST",
      body: JSON.stringify(input),
    });
  }

  getHistory(): Promise<Analysis[]> {
    return this.request<Analysis[]>("/api/analyses");
  }

  clearHistory(): Promise<void> {
    return this.request<void>("/api/analyses", { method: "DELETE" });
  }

  async analyzeRepository(file: File): Promise<RepositoryAnalysis> {
    if (!file.name.toLowerCase().endsWith(".zip")) {
      throw new Error("Selecione um arquivo .zip.");
    }
    if (file.size > MAX_REPOSITORY_ZIP_BYTES) {
      throw new Error("O arquivo ZIP deve ter no máximo 25 MB.");
    }
    const archiveBase64 = await encodeFileBase64(file);
    return this.request<RepositoryAnalysis>("/api/repositories/analyses", {
      method: "POST",
      body: JSON.stringify({ filename: file.name, archiveBase64 }),
    });
  }

  analyzeGitRepository(input: GitRepositoryInput): Promise<RepositoryAnalysis> {
    const repoUrl = input.repoUrl.trim();
    if (!repoUrl) {
      throw new Error("Informe a URL do repositório GitHub ou GitLab.");
    }
    return this.request<RepositoryAnalysis>("/api/repositories/git-analyses", {
      method: "POST",
      body: JSON.stringify({
        repoUrl,
        ...(input.ref?.trim() ? { ref: input.ref.trim() } : {}),
        ...(input.accessToken?.trim() ? { accessToken: input.accessToken.trim() } : {}),
      }),
    });
  }

  getRepositoryHistory(): Promise<RepositoryAnalysisHistoryItem[]> {
    return this.request<RepositoryAnalysisHistoryItem[]>("/api/repositories/analyses");
  }

  getRepositoryAnalysis(id: string): Promise<RepositoryAnalysis> {
    return this.request<RepositoryAnalysis>(
      `/api/repositories/analyses/${encodeURIComponent(id)}`,
    );
  }
}

export const analysisService: AnalysisService =
  API_URL ? new ApiAnalysisService() : new LocalAnalysisService();

async function encodeFileBase64(file: File): Promise<string> {
  const bytes = new Uint8Array(await file.arrayBuffer());
  const chunkSize = 32_768;
  let binary = "";
  for (let offset = 0; offset < bytes.length; offset += chunkSize) {
    binary += String.fromCharCode(...bytes.subarray(offset, offset + chunkSize));
  }
  return btoa(binary);
}

class LocalRepositoryAnalysisService implements RepositoryAnalysisService {
  async analyzeRepository(_file: File): Promise<RepositoryAnalysis> {
    throw new Error("A análise de repositório exige a API do VibeCheck configurada.");
  }

  async analyzeGitRepository(_input: GitRepositoryInput): Promise<RepositoryAnalysis> {
    throw new Error("A análise por URL Git exige a API do VibeCheck configurada.");
  }

  async getRepositoryHistory(): Promise<RepositoryAnalysisHistoryItem[]> {
    throw new Error("O histórico de repositórios exige a API do VibeCheck configurada.");
  }

  async getRepositoryAnalysis(_id: string): Promise<RepositoryAnalysis> {
    throw new Error("O histórico de repositórios exige a API do VibeCheck configurada.");
  }
}

export const repositoryAnalysisService: RepositoryAnalysisService =
  API_URL ? new ApiAnalysisService() : new LocalRepositoryAnalysisService();
