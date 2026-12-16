import {
  AlertTriangle,
  Archive,
  Clock3,
  FileCode2,
  FileDown,
  GitBranch,
  Link2,
  LoaderCircle,
  PackageCheck,
  Upload,
} from "lucide-react";
import { useCallback, useEffect, useMemo, useState, type ChangeEvent, type FormEvent } from "react";
import type {
  Finding,
  RepositoryAnalysis,
  RepositoryAnalysisHistoryItem,
  RepositoryAnalysisService,
} from "../types";
import { aggregateRepositoryFindings } from "../services/repositoryAnalysis";
import { FindingFix } from "./FindingFix";

const severityOrder: Finding["severity"][] = ["Crítica", "Alta", "Média", "Baixa"];

type RepositorySourceTab = "zip" | "git";

function severityClass(severity: Finding["severity"]): string {
  if (severity === "Crítica") return "critical";
  if (severity === "Alta") return "high";
  if (severity === "Média") return "medium";
  return "low";
}

/**
 * Aba de análise completa de projetos: aceita upload de arquivo ZIP ou URL HTTPS
 * de repositório GitHub/GitLab e exibe o histórico persistido na conta.
 */
export function RepositoryTab({
  apiEnabled,
  service,
}: {
  apiEnabled: boolean;
  service: RepositoryAnalysisService;
}) {
  const [sourceTab, setSourceTab] = useState<RepositorySourceTab>("zip");
  const [file, setFile] = useState<File | null>(null);
  const [repoUrl, setRepoUrl] = useState("");
  const [repoRef, setRepoRef] = useState("");
  const [accessToken, setAccessToken] = useState("");
  const [analysis, setAnalysis] = useState<RepositoryAnalysis | null>(null);
  const [history, setHistory] = useState<RepositoryAnalysisHistoryItem[]>([]);
  const [loadingHistory, setLoadingHistory] = useState(false);
  const [loading, setLoading] = useState(false);
  const [loadingKind, setLoadingKind] = useState<"scan" | "history" | null>(null);
  const [progressPercent, setProgressPercent] = useState(0);
  const [progressStage, setProgressStage] = useState("");
  const [isDownloadingReport, setIsDownloadingReport] = useState(false);
  const [reportError, setReportError] = useState("");
  const [error, setError] = useState("");

  const loadHistory = useCallback(async () => {
    if (!apiEnabled) return;
    setLoadingHistory(true);
    try {
      setHistory(await service.getRepositoryHistory());
    } catch {
      // Falha silenciosa na listagem secundária para não bloquear novos envios.
    } finally {
      setLoadingHistory(false);
    }
  }, [apiEnabled, service]);

  useEffect(() => {
    void loadHistory();
  }, [loadHistory]);

  useEffect(() => {
    if (!loading || loadingKind !== "scan") return;

    const stages =
      sourceTab === "git"
        ? [
            { at: 0, pct: 12, label: "Conectando ao repositório remoto..." },
            { at: 900, pct: 28, label: "Baixando pacote ZIP do repositório..." },
            { at: 2200, pct: 46, label: "Validando limites de segurança do ZIP..." },
            { at: 3800, pct: 64, label: "Analisando arquivos com regras OWASP..." },
            { at: 5800, pct: 80, label: "Verificando dependências e consolidando achados..." },
            { at: 8500, pct: 92, label: "Finalizando análise e salvando histórico..." },
          ]
        : [
            { at: 0, pct: 15, label: "Enviando arquivo ZIP para análise..." },
            { at: 800, pct: 35, label: "Extraindo e validando limites de segurança..." },
            { at: 2000, pct: 58, label: "Analisando arquivos com regras OWASP..." },
            { at: 4000, pct: 80, label: "Verificando dependências e consolidando achados..." },
            { at: 6500, pct: 92, label: "Finalizando análise e salvando histórico..." },
          ];

    const timers = stages.map((stage) =>
      window.setTimeout(() => {
        setProgressPercent(stage.pct);
        setProgressStage(stage.label);
      }, stage.at),
    );

    const trickleTimer = window.setInterval(() => {
      setProgressPercent((current) => (current >= 92 && current < 97 ? current + 1 : current));
    }, 2500);

    return () => {
      timers.forEach((timerId) => window.clearTimeout(timerId));
      window.clearInterval(trickleTimer);
    };
  }, [loading, loadingKind, sourceTab]);

  const summary = useMemo(
    () => aggregateRepositoryFindings(analysis?.findingsByFile ?? {}),
    [analysis],
  );
  const displayedSeverityCounts = analysis?.findingsTruncated
    ? { ...summary.bySeverity, ...analysis.countsBySeverity }
    : summary.bySeverity;
  const displayedOwaspCounts = analysis?.findingsTruncated
    ? analysis.countsByOwasp
    : summary.byOwasp;
  const displayedOccurrenceCount = Object.values(displayedSeverityCounts).reduce(
    (total, count) => total + count,
    0,
  );

  function chooseFile(event: ChangeEvent<HTMLInputElement>) {
    const nextFile = event.target.files?.[0] ?? null;
    event.target.value = "";
    setError("");
    setAnalysis(null);
    if (!nextFile) {
      setFile(null);
      return;
    }
    if (!nextFile.name.toLowerCase().endsWith(".zip")) {
      setFile(null);
      setError("Selecione um arquivo com extensão .zip.");
      return;
    }
    if (nextFile.size > 25_000_000) {
      setFile(null);
      setError("O arquivo ZIP deve ter no máximo 25 MB.");
      return;
    }
    setFile(nextFile);
  }

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!apiEnabled) {
      setError("A análise de repositório exige a API do VibeCheck configurada.");
      return;
    }

    if (sourceTab === "zip") {
      if (!file) {
        setError("Escolha um arquivo .zip para começar.");
        return;
      }
    } else if (!repoUrl.trim()) {
      setError("Informe a URL HTTPS do repositório GitHub ou GitLab.");
      return;
    }

    setLoading(true);
    setLoadingKind("scan");
    setProgressPercent(sourceTab === "git" ? 12 : 15);
    setProgressStage(
      sourceTab === "git"
        ? "Conectando ao repositório remoto..."
        : "Enviando arquivo ZIP para análise...",
    );
    setError("");
    setReportError("");
    try {
      const result =
        sourceTab === "zip"
          ? await service.analyzeRepository(file!)
          : await service.analyzeGitRepository({
              repoUrl: repoUrl.trim(),
              ref: repoRef.trim() || undefined,
              accessToken: accessToken.trim() || undefined,
            });
      setProgressPercent(100);
      setAnalysis(result);
      setAccessToken("");
      await loadHistory();
    } catch (cause) {
      setError(
        cause instanceof Error
          ? cause.message
          : "Não foi possível analisar o repositório.",
      );
    } finally {
      setLoading(false);
      setLoadingKind(null);
    }
  }

  async function openHistoryItem(id: string) {
    setError("");
    setReportError("");
    setLoading(true);
    setLoadingKind("history");
    try {
      setAnalysis(await service.getRepositoryAnalysis(id));
    } catch (cause) {
      setError(
        cause instanceof Error
          ? cause.message
          : "Não foi possível carregar os detalhes da análise.",
      );
    } finally {
      setLoading(false);
      setLoadingKind(null);
    }
  }

  async function exportRepositoryReport() {
    if (!analysis) return;
    setReportError("");
    setIsDownloadingReport(true);
    try {
      const { downloadRepositorySecurityReport } = await import("../services/pdfReport");
      downloadRepositorySecurityReport(analysis);
    } catch {
      setReportError("Não foi possível gerar o PDF deste repositório no momento.");
    } finally {
      setIsDownloadingReport(false);
    }
  }

  return (
    <section className="workspace-card repository-section">
      <header className="repository-heading">
        <div>
          <div className="eyebrow">ANÁLISE DE REPOSITÓRIO</div>
          <h2>Revise um projeto inteiro</h2>
          <p>Envie um arquivo ZIP ou informe a URL de um repositório GitHub/GitLab para auditoria no servidor.</p>
        </div>
        <span className="repository-heading-icon"><Archive size={20} /></span>
      </header>

      <div className="repository-mode-tabs" role="tablist" aria-label="Origem do repositório">
        <button
          type="button"
          role="tab"
          aria-selected={sourceTab === "zip"}
          className={sourceTab === "zip" ? "selected" : ""}
          onClick={() => { setSourceTab("zip"); setError(""); }}
        >
          <Upload size={15} /> Upload ZIP
        </button>
        <button
          type="button"
          role="tab"
          aria-selected={sourceTab === "git"}
          className={sourceTab === "git" ? "selected" : ""}
          onClick={() => { setSourceTab("git"); setError(""); }}
        >
          <Link2 size={15} /> URL Git (GitHub / GitLab)
        </button>
      </div>

      <form className="repository-upload" onSubmit={(event) => void submit(event)}>
        {sourceTab === "zip" ? (
          <label className="repository-file-picker">
            <Upload size={19} />
            <span>{file ? file.name : "Escolher arquivo ZIP"}</span>
            <small>{file ? `${(file.size / 1_000_000).toFixed(2)} MB` : "Limite padrão: 25 MB"}</small>
            <input
              type="file"
              accept=".zip,application/zip"
              aria-label="Escolher arquivo ZIP do repositório"
              onChange={chooseFile}
            />
          </label>
        ) : (
          <div className="repository-git-form">
            <label className="repository-git-field">
              <span>URL HTTPS do repositório</span>
              <input
                type="url"
                placeholder="https://github.com/organizacao/repositorio"
                value={repoUrl}
                onChange={(event) => setRepoUrl(event.target.value)}
                aria-label="URL do repositório Git"
              />
            </label>
            <div className="repository-git-row">
              <label className="repository-git-field">
                <span><GitBranch size={12} /> Branch ou tag (opcional)</span>
                <input
                  type="text"
                  placeholder="main"
                  value={repoRef}
                  onChange={(event) => setRepoRef(event.target.value)}
                  aria-label="Branch ou tag do repositório"
                />
              </label>
              <label className="repository-git-field">
                <span>Token de leitura (opcional, não salvo)</span>
                <input
                  type="password"
                  autoComplete="off"
                  placeholder="Para repositórios privados"
                  value={accessToken}
                  onChange={(event) => setAccessToken(event.target.value)}
                  aria-label="Token de acesso do repositório"
                />
              </label>
            </div>
          </div>
        )}
        <button
          className="btn button-primary"
          type="submit"
          disabled={loading || !apiEnabled || (sourceTab === "zip" ? !file : !repoUrl.trim())}
        >
          {loading ? <LoaderCircle className="spin" size={16} /> : <FileCode2 size={16} />}
          {loading && loadingKind === "scan"
            ? `Analisando... ${progressPercent}%`
            : loading
              ? "Carregando..."
              : "Analisar repositório"}
        </button>
      </form>

      {!apiEnabled && (
        <div className="repository-notice" role="status">
          A análise de repositório precisa de uma sessão autenticada e da API configurada.
        </div>
      )}
      {error && <div className="error-notice" role="alert"><AlertTriangle size={15} /> {error}</div>}
      {loading && (
        loadingKind === "scan" ? (
          <div className="repository-loading is-progress" role="status" aria-live="polite">
            <div className="repository-progress-header">
              <LoaderCircle className="spin" size={18} />
              <span>{progressStage || "Baixando e analisando os arquivos do repositório..."}</span>
              <strong className="repository-progress-percent">{progressPercent}%</strong>
            </div>
            <div
              className="repository-progress-track"
              role="progressbar"
              aria-valuenow={progressPercent}
              aria-valuemin={0}
              aria-valuemax={100}
              aria-label="Progresso da análise do repositório"
            >
              <span className="repository-progress-fill" style={{ width: `${progressPercent}%` }} />
            </div>
          </div>
        ) : (
          <div className="repository-loading" role="status">
            <LoaderCircle className="spin" size={18} />
            <span>Carregando relatório salvo do histórico...</span>
          </div>
        )
      )}
      {analysis && (
        <div className="repository-results">
          <div className="repository-result-heading">
            <div>
              <span className="detail-label">RESULTADO SALVO NO HISTÓRICO</span>
              <h3>{analysis.filename}</h3>
            </div>
            <div className="repository-result-actions">
              <span>{analysis.filesAnalyzed.length} arquivos analisados · {analysis.durationSeconds.toFixed(2)} s</span>
              <button
                type="button"
                className="btn button-secondary repository-export-btn"
                onClick={() => void exportRepositoryReport()}
                disabled={isDownloadingReport}
              >
                {isDownloadingReport ? <LoaderCircle className="spin" size={15} /> : <FileDown size={15} />}
                {isDownloadingReport ? "Gerando PDF..." : "Baixar relatório PDF"}
              </button>
            </div>
          </div>
          {reportError && <div className="error-notice" role="alert"><AlertTriangle size={15} /> {reportError}</div>}

          {analysis.onlineDependencyCheck && (
            <div className="sca-status-banner" role="status">
              <PackageCheck size={16} />
              <span>
                <strong>Dependências (OSV / PyPI / npm):</strong>{" "}
                {analysis.onlineDependencyCheck.packagesChecked} pacote(s) verificado(s) · status{" "}
                <code>{analysis.onlineDependencyCheck.status}</code>
              </span>
            </div>
          )}

          {(analysis.partial || analysis.findingsTruncated || analysis.pathsTruncated) && (
            <div className="repository-warning" role="status">
              <AlertTriangle size={16} />
              <span>
                {analysis.partial && `${analysis.filesNotAnalyzed.length} arquivo(s) ficaram sem análise. `}
                {analysis.findingsTruncated && `${analysis.truncatedFindingsCount} achado(s) e ${analysis.truncatedOccurrencesCount} ocorrência(s) foram omitidos para limitar o histórico. `}
                {analysis.pathsTruncated && "Alguns caminhos longos foram encurtados na exibição."}
              </span>
            </div>
          )}

          <div className="repository-summary-grid" aria-label="Achados por severidade">
            {severityOrder.map((severity) => (
              <div className="repository-summary-card" key={severity}>
                <span className={`finding-severity ${severityClass(severity)}`} />
                <strong>{displayedSeverityCounts[severity]}</strong>
                <span>{severity}</span>
              </div>
            ))}
            <div className="repository-summary-card repository-summary-total">
              <strong>{displayedOccurrenceCount}</strong>
              <span>ocorrências</span>
            </div>
          </div>

          <section className="repository-owasp-summary">
            <div className="detail-label">ACHADOS POR CATEGORIA OWASP</div>
            {Object.entries(displayedOwaspCounts).length ? (
              <ul>
                {Object.entries(displayedOwaspCounts)
                  .sort(([left], [right]) => left.localeCompare(right, "pt-BR"))
                  .map(([category, count]) => (
                    <li key={category}><span>{category}</span><strong>{count}</strong></li>
                  ))}
              </ul>
            ) : (
              <p>Nenhum achado nas categorias OWASP desta análise.</p>
            )}
          </section>

          {summary.files.length ? (
            <section className="repository-files">
              <div className="detail-label">ARQUIVOS COM ACHADOS · {summary.files.length}</div>
              {summary.files.map((repositoryFile) => (
                <details className="repository-file-result" key={repositoryFile.path}>
                  <summary>
                    <FileCode2 size={15} />
                    <code>{repositoryFile.path}</code>
                    <span>{repositoryFile.findings.length} regras · {repositoryFile.occurrences} ocorrências</span>
                  </summary>
                  <div className="repository-file-findings">
                    {repositoryFile.findings.map((finding) => (
                      <details className="repository-finding" key={finding.id}>
                        <summary>
                          <span className={`repository-severity-pill ${severityClass(finding.severity)}`}>{finding.severity}</span>
                          <strong>{finding.title}</strong>
                          <span>{finding.locations.length} linhas</span>
                        </summary>
                        <div className="repository-finding-detail">
                          <p>{finding.description}</p>
                          <div className="repository-evidence">
                            {finding.locations.map((line, index) => (
                              <div className="evidence-code" key={`${finding.id}-${line}-${index}`}>
                                <span>{String(line).padStart(3, "0")}</span>
                                <code>{finding.evidence[index] || "(linha vazia)"}</code>
                              </div>
                            ))}
                          </div>
                          <div className="repository-finding-recommendation">
                            <span className="detail-label">COMO CORRIGIR</span>
                            <p>{finding.recommendation}</p>
                          </div>
                          {finding.suggestedFix && (
                            <FindingFix fixes={finding.suggestedFix} locations={finding.locations} />
                          )}
                        </div>
                      </details>
                    ))}
                  </div>
                </details>
              ))}
            </section>
          ) : (
            <div className="repository-empty">
              Nenhum achado foi encontrado nos arquivos analisados.
            </div>
          )}

          {analysis.ignoredFiles.length > 0 && (
            <details className="repository-ignored">
              <summary>{analysis.ignoredFiles.length} arquivo(s) ou diretório(s) ignorado(s)</summary>
              <ul>
                {analysis.ignoredFiles.map((item, index) => (
                  <li key={`${item.path}-${index}`}><code>{item.path}</code><span>{item.reason}</span></li>
                ))}
              </ul>
            </details>
          )}
        </div>
      )}

      {apiEnabled && (
        <section className="repository-history" aria-label="Histórico de repositórios">
          <div className="repository-history-heading">
            <span className="detail-label">HISTÓRICO DE REPOSITÓRIOS</span>
            {loadingHistory && <LoaderCircle className="spin" size={14} />}
          </div>
          {history.length > 0 ? (
            <div className="repository-history-list">
              {history.map((item) => {
                const total = Object.values(item.countsBySeverity).reduce(
                  (acc, value) => acc + (value ?? 0),
                  0,
                );
                return (
                  <button
                    key={item.id}
                    type="button"
                    className={`repository-history-item ${analysis?.id === item.id ? "is-active" : ""}`}
                    onClick={() => void openHistoryItem(item.id)}
                  >
                    <Clock3 size={14} />
                    <span className="repository-history-name">
                      <strong>{item.filename}</strong>
                      <small>
                        {item.filesAnalyzedCount} arquivos ·{" "}
                        {new Date(item.createdAt).toLocaleString("pt-BR")}
                      </small>
                    </span>
                    <span className="repository-history-count">{total} ocorrências</span>
                  </button>
                );
              })}
            </div>
          ) : (
            <p className="repository-history-empty">
              Nenhuma análise de repositório registrada ainda.
            </p>
          )}
        </section>
      )}
    </section>
  );
}
