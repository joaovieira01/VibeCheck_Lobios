import {
  Activity,
  AlertTriangle,
  ArrowRight,
  ArrowUpRight,
  BadgeCheck,
  Bug,
  Check,
  Code2,
  FileCode2,
  FileDown,
  FileSearch,
  Gauge,
  Layers3,
  LockKeyhole,
  PackageCheck,
  Radar,
  RefreshCw,
  ScanLine,
  Shield,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
  Upload,
  X,
  Zap,
} from "lucide-react";
import type { ChangeEvent, DragEvent, FormEvent, RefObject } from "react";
import { owaspCategories } from "../data/owasp";
import { sampleSources } from "../data/sampleSources";
import { isApiMode } from "../services/analysisService";
import { TOTAL_RULES } from "../services/scanner";
import type { Analysis, AnalysisInput, Finding, SuggestedFix } from "../types";
import {
  countSeverities,
  findingOccurrences,
  scoreFor,
} from "../utils/analysisMetrics";
import { IconBadge } from "./Brand";
import { CodeEditor } from "./CodeEditor";
import { FindingRow } from "./FindingRow";

export type InputMode = "paste" | "file";

const MAX_BATCH_FILES = 20;

/**
 * Workspace principal de análise de arquivos individuais e em lote (até 20 arquivos),
 * com editor integrado, aplicação de correções em um clique e resultados de IA/SCA.
 */
export function ScannerView({
  mode,
  onModeChange,
  source,
  onSourceChange,
  filename,
  onFilenameChange,
  selectedFiles,
  onRemoveFile,
  fileInput,
  onFileChange,
  dragging,
  onDraggingChange,
  onDrop,
  onSubmit,
  onUseSample,
  isScanning,
  batchProgress,
  error,
  historyScans,
  totalFindings,
  latestScan,
  analysis,
  batchResults,
  onSelectBatchResult,
  resultsRef,
  filter,
  onFilterChange,
  filteredFindings,
  owaspCategoryFilter,
  onClearOwaspFilter,
  onOpenCoverage,
  reportError,
  isDownloadingReport,
  onExportReport,
  canApplyFixInEditor,
  pendingReanalysis,
  onApplyFix,
  onReanalyzeEditor,
}: {
  mode: InputMode;
  onModeChange: (next: InputMode) => void;
  source: string;
  onSourceChange: (next: string) => void;
  filename: string;
  onFilenameChange: (next: string) => void;
  selectedFiles: AnalysisInput[];
  onRemoveFile: (index: number) => void;
  fileInput: RefObject<HTMLInputElement | null>;
  onFileChange: (event: ChangeEvent<HTMLInputElement>) => void;
  dragging: boolean;
  onDraggingChange: (dragging: boolean) => void;
  onDrop: (event: DragEvent<HTMLDivElement>) => void;
  onSubmit: (event: FormEvent<HTMLFormElement>) => void;
  onUseSample: (which: keyof typeof sampleSources) => void;
  isScanning: boolean;
  batchProgress: { current: number; total: number; filename: string } | null;
  error: string;
  historyScans: number;
  totalFindings: number;
  latestScan: Analysis | undefined;
  analysis: Analysis | null;
  batchResults: Analysis[];
  onSelectBatchResult: (item: Analysis) => void;
  resultsRef: RefObject<HTMLElement | null>;
  filter: string;
  onFilterChange: (severity: string) => void;
  filteredFindings: Finding[];
  owaspCategoryFilter: string | null;
  onClearOwaspFilter: () => void;
  onOpenCoverage: () => void;
  reportError: string;
  isDownloadingReport: boolean;
  onExportReport: (item: Analysis) => Promise<void>;
  canApplyFixInEditor: boolean;
  pendingReanalysis: boolean;
  onApplyFix: (lineNumber: number, fix: SuggestedFix) => boolean;
  onReanalyzeEditor: () => Promise<void>;
}) {
  const counts = analysis
    ? countSeverities(analysis.findings)
    : { critical: 0, high: 0, medium: 0, low: 0, occurrences: 0 };
  const currentScore = analysis ? scoreFor(analysis) : null;
  const activeOwaspCategory = owaspCategories.find(
    (category) => category.id === owaspCategoryFilter,
  );
  const progressPercent = batchProgress
    ? Math.min(96, Math.round((batchProgress.current / batchProgress.total) * 100))
    : 55;

  return (
    <>
      <section className="welcome-row">
        <div className="welcome-copy">
          <div className="eyebrow welcome-eyebrow">
            <span className="eyebrow-spark"><Sparkles size={12} /></span>
            APPLICATION SECURITY WORKSPACE
          </div>
          <h1>
            Código melhor.<br />
            <span>Menos risco.</span>
          </h1>
          <p>
            Encontre sinais de vulnerabilidade, entenda o impacto e aplique
            correções antes de enviar para produção.
          </p>
          <div className="welcome-tags">
            <span>
              <ShieldCheck size={13} />{" "}
              {isApiMode ? "Análise via API com histórico salvo" : "Análise privada no navegador"}
            </span>
            <span><Zap size={13} /> {analysis?.rulesRun ?? TOTAL_RULES} regras ativas</span>
          </div>
        </div>
        <div className="welcome-visual" aria-hidden="true">
          <div className="visual-orbit orbit-one" />
          <div className="visual-orbit orbit-two" />
          <div className="visual-cross cross-a" />
          <div className="visual-cross cross-b" />
          <div className="visual-core">
            <div className="visual-core-inner">
              <ShieldCheck size={43} strokeWidth={1.3} />
            </div>
          </div>
          <span className="visual-chip chip-a"><LockKeyhole size={13} /> secure</span>
          <span className="visual-chip chip-b"><Activity size={13} /> scanning</span>
          <span className="visual-glow" />
        </div>
      </section>

      <section className="metric-strip" aria-label="Resumo do scanner">
        <div className="metric-tile">
          <IconBadge tone="violet"><FileSearch size={17} /></IconBadge>
          <div>
            <span>{isApiMode ? "ANÁLISES NA CONTA" : "ANÁLISES NESTE NAVEGADOR"}</span>
            <strong>{historyScans}</strong>
          </div>
          <span className="metric-caption">{isApiMode ? "histórico persistido" : "histórico local"}</span>
        </div>
        <div className="metric-tile">
          <IconBadge tone="red"><ShieldAlert size={17} /></IconBadge>
          <div><span>ACHADOS REGISTRADOS</span><strong>{totalFindings}</strong></div>
          <span className="metric-caption">todas as análises</span>
        </div>
        <div className="metric-tile">
          <IconBadge tone="lime"><Gauge size={17} /></IconBadge>
          <div>
            <span>ÚLTIMO ÍNDICE</span>
            <strong>{latestScan ? scoreFor(latestScan) : "—"}<small>{latestScan ? "/100" : ""}</small></strong>
          </div>
          <span className="metric-caption">{latestScan ? latestScan.filename : "aguardando primeira análise"}</span>
        </div>
      </section>

      <section className="workspace-grid row g-3 align-items-start">
        <div className="col-12 col-xl-8">
          <div className="workspace-card scan-card">
            <div className="card-heading">
              <div>
                <div className="eyebrow">NOVO SCAN</div>
                <h2>Vamos revisar seu código?</h2>
                <p>Escolha até {MAX_BATCH_FILES} arquivos ou cole o trecho no editor.</p>
              </div>
              <span className="privacy-chip">
                <LockKeyhole size={12} /> {isApiMode ? "API" : "LOCAL"}
              </span>
            </div>

            <div className="input-tabs" role="tablist" aria-label="Origem do código">
              <button
                type="button"
                role="tab"
                aria-selected={mode === "file"}
                className={mode === "file" ? "selected" : ""}
                onClick={() => onModeChange("file")}
              >
                <Upload size={15} /> Enviar arquivo
              </button>
              <button
                type="button"
                role="tab"
                aria-selected={mode === "paste"}
                className={mode === "paste" ? "selected" : ""}
                onClick={() => onModeChange("paste")}
              >
                <Code2 size={15} /> Colar código
              </button>
              <span className="input-limit">1 MB / ARQUIVO</span>
            </div>

            <form onSubmit={onSubmit}>
              {mode === "file" ? (
                <div
                  className={`dropzone ${dragging ? "drag-active" : ""} ${filename ? "file-loaded" : ""}`}
                  onDragEnter={(event) => { event.preventDefault(); onDraggingChange(true); }}
                  onDragOver={(event) => event.preventDefault()}
                  onDragLeave={(event) => {
                    if (event.currentTarget === event.target) onDraggingChange(false);
                  }}
                  onDrop={onDrop}
                >
                  <input
                    ref={fileInput}
                    className="file-input-hidden"
                    type="file"
                    multiple
                    accept=".py,.js,.jsx,.ts,.tsx,.json,.txt,.php,.java,.go,.rb,.cs,.c,.cpp,.html,.sql,.yml,.yaml"
                    onChange={onFileChange}
                    aria-label="Selecionar arquivos de código"
                  />
                  {selectedFiles.length ? (
                    <div className="loaded-files">
                      <div className="loaded-files-heading">
                        <strong>{selectedFiles.length} arquivo(s) selecionado(s)</strong>
                        <button className="browse-button" type="button" onClick={() => fileInput.current?.click()}>
                          Substituir seleção
                        </button>
                      </div>
                      {selectedFiles.map((file, index) => (
                        <div className="loaded-file" key={`${file.filename}-${index}`}>
                          <div className="loaded-file-icon"><FileCode2 size={18} /></div>
                          <div className="loaded-file-copy">
                            <strong>{file.filename}</strong>
                            <span>{file.source.split(/\r?\n/).length.toLocaleString("pt-BR")} linhas · pronto para análise</span>
                          </div>
                          <button
                            type="button"
                            className="icon-button remove-file"
                            aria-label={`Remover ${file.filename}`}
                            onClick={() => onRemoveFile(index)}
                          >
                            <X size={16} />
                          </button>
                        </div>
                      ))}
                    </div>
                  ) : (
                    <>
                      <div className="upload-icon"><Upload size={22} /></div>
                      <strong>Arraste seus arquivos até aqui</strong>
                      <span>
                        ou{" "}
                        <button className="browse-button" type="button" onClick={() => fileInput.current?.click()}>
                          escolha no computador
                        </button>
                      </span>
                      <small>Até {MAX_BATCH_FILES} arquivos · limite de 1 MB por arquivo</small>
                    </>
                  )}
                </div>
              ) : (
                <div className="code-editor">
                  <div className="editor-topbar">
                    <div className="editor-dots"><i /><i /><i /></div>
                    <input
                      className="filename-input"
                      aria-label="Nome do arquivo"
                      value={filename}
                      onChange={(event) => onFilenameChange(event.target.value)}
                      placeholder="nome-do-arquivo.py"
                      maxLength={120}
                    />
                    <span className="editor-language">{filename.split(".").pop()?.toUpperCase() || "CODE"}</span>
                  </div>
                  <CodeEditor
                    filename={filename}
                    source={source}
                    onChange={onSourceChange}
                  />
                  <div className="editor-footer">
                    <span>
                      <span className="editor-live-dot" />{" "}
                      {isApiMode ? "CONECTADO À API · HISTÓRICO ATIVO" : "LOCAL · NENHUM ENVIO EXTERNO"}
                    </span>
                    <span>{source.length.toLocaleString("pt-BR")} / 1.000.000 caracteres</span>
                  </div>
                </div>
              )}

              {error && <div className="error-notice" role="alert"><AlertTriangle size={15} /> {error}</div>}

              <div className="scan-controls">
                <span className="scan-note">
                  <Shield size={14} />{" "}
                  {isApiMode ? "Código enviado à API configurada para auditoria." : "Seu código permanece neste dispositivo."}
                </span>
                <button className="btn button-primary scan-button" type="submit" disabled={isScanning}>
                  {isScanning
                    ? <><RefreshCw size={16} className="spin" /> Analisando</>
                    : <><ScanLine size={16} /> Iniciar análise <ArrowRight size={15} /></>}
                </button>
              </div>
            </form>

            <div className="demo-divider"><span>OU CARREGUE UM EXEMPLO VULNERÁVEL</span></div>
            <div className="demo-buttons">
              <button type="button" onClick={() => onUseSample("python")}>
                <span className="language-icon python-icon">Py</span> Exemplo Python <ArrowUpRight size={13} />
              </button>
              <button type="button" onClick={() => onUseSample("javascript")}>
                <span className="language-icon js-icon">JS</span> Exemplo JavaScript <ArrowUpRight size={13} />
              </button>
            </div>
          </div>
        </div>

        <div className="col-12 col-xl-4">
          <aside className="side-insights">
            <div className="insight-card score-card">
              <div className="insight-heading"><span>POSTURA DE SEGURANÇA</span><Activity size={15} /></div>
              <div className="score-display">
                <div className={`score-ring ${latestScan && scoreFor(latestScan) < 50 ? "score-risk" : ""}`}>
                  <span>{latestScan ? scoreFor(latestScan) : "—"}</span>
                  {latestScan && <small>/100</small>}
                </div>
                <div className="score-explainer">
                  <strong>{latestScan ? "Último resultado" : "Pronto para começar"}</strong>
                  <span>{latestScan ? `${findingOccurrences(latestScan)} achado(s) detectado(s)` : "Sua análise aparecerá aqui"}</span>
                </div>
              </div>
              <div className="mini-meter"><span style={{ width: `${latestScan ? scoreFor(latestScan) : 0}%` }} /></div>
              <div className="score-range"><span>RISCO ALTO</span><span>MAIS SEGURO</span></div>
            </div>

            <div className="insight-card quick-card">
              <div className="insight-heading"><span>BASE DE VERIFICAÇÃO</span><Radar size={15} /></div>
              <div className="quick-rule-list">
                <div><span className="quick-icon"><Bug size={14} /></span><span>Injeção e execução</span><Check size={14} /></div>
                <div><span className="quick-icon"><LockKeyhole size={14} /></span><span>Segredos e autenticação</span><Check size={14} /></div>
                <div><span className="quick-icon"><Layers3 size={14} /></span><span>OWASP Top 10:2025</span><Check size={14} /></div>
              </div>
              <button className="text-link" type="button" onClick={onOpenCoverage}>
                Ver mapa OWASP completo <ArrowRight size={13} />
              </button>
            </div>

            <div className="privacy-note">
              <span className="privacy-note-icon"><LockKeyhole size={15} /></span>
              <p>
                <strong>{isApiMode ? "Auditoria sincronizada" : "Privacidade primeiro"}</strong><br />
                {isApiMode
                  ? "O código é analisado pela API com checagem opcional de dependências e histórico na conta."
                  : "O código é analisado no navegador e não é enviado a nenhum servidor."}
              </p>
            </div>
          </aside>
        </div>
      </section>

      {isScanning && (
        <section className="scan-progress-card" aria-live="polite">
          <div className="progress-main">
            <div className="progress-orb"><Radar size={22} /></div>
            <div className="progress-copy">
              <span className="eyebrow">ANÁLISE EM ANDAMENTO</span>
              <h3>
                {batchProgress
                  ? `Analisando arquivo ${batchProgress.current} de ${batchProgress.total}`
                  : "Executando regras de segurança"}
              </h3>
              <p>{batchProgress ? batchProgress.filename : filename || "código-colado.txt"}</p>
            </div>
            <span className="progress-percent">{progressPercent}%</span>
          </div>
          <div className="progress-track"><span style={{ width: `${progressPercent}%` }} /></div>
        </section>
      )}

      {analysis && (
        <section className="results-section" ref={resultsRef}>
          <div className="results-heading">
            <div>
              <div className="eyebrow"><span className="results-pulse" /> SCAN CONCLUÍDO · {analysis.durationMs} MS</div>
              <h2>Relatório de análise</h2>
              <p>{analysis.filename} <span>·</span> {analysis.linesAnalyzed.toLocaleString("pt-BR")} linhas <span>·</span> {analysis.language}</p>
            </div>
            <button
              className="btn button-primary pdf-button"
              type="button"
              disabled={isDownloadingReport}
              onClick={() => void onExportReport(analysis)}
            >
              {isDownloadingReport ? <RefreshCw size={16} className="spin" /> : <FileDown size={16} />}
              {isDownloadingReport ? "Gerando relatório..." : "Baixar relatório PDF"}
            </button>
          </div>
          {reportError && <div className="error-notice" role="alert"><AlertTriangle size={15} /> {reportError}</div>}

          {pendingReanalysis && (
            <div className="fix-applied-banner" role="status">
              <span>
                <Check size={15} /> Correção aplicada no editor. Reanalise o código para validar o novo índice.
              </span>
              <button
                className="btn button-primary"
                type="button"
                disabled={isScanning}
                onClick={() => void onReanalyzeEditor()}
              >
                <RefreshCw size={14} /> Reanalisar código
              </button>
            </div>
          )}

          {analysis.onlineDependencyCheck && (
            <div className="sca-status-banner" role="status">
              <PackageCheck size={16} />
              <span>
                <strong>Dependências (OSV / PyPI / npm):</strong>{" "}
                {analysis.onlineDependencyCheck.packagesChecked} pacote(s) verificado(s) · status{" "}
                <code>{analysis.onlineDependencyCheck.status}</code>
                {analysis.onlineDependencyCheck.message ? ` — ${analysis.onlineDependencyCheck.message}` : ""}
              </span>
            </div>
          )}

          {analysis.aiSummary && (
            <div className="sca-status-banner" role="status">
              <Sparkles size={16} />
              <span>
                <strong>Triagem por IA:</strong>{" "}
                {analysis.aiSummary.status === "ativa"
                  ? `ativa (${analysis.aiSummary.calls} chamada(s)${analysis.aiSummary.model ? ` · ${analysis.aiSummary.model}` : ""})`
                  : `indisponível (${analysis.aiSummary.errorCode ?? "serviço fora do ar"}) — resultados das regras preservados.`}
              </span>
            </div>
          )}

          {batchResults.length > 1 && (
            <div className="batch-results" aria-label="Resultados por arquivo">
              <span>{batchResults.length} arquivos analisados</span>
              <div className="batch-result-tabs" role="tablist" aria-label="Selecionar relatório do arquivo">
                {batchResults.map((item) => (
                  <button
                    type="button"
                    role="tab"
                    aria-selected={analysis.id === item.id}
                    className={analysis.id === item.id ? "selected" : ""}
                    key={item.id}
                    onClick={() => onSelectBatchResult(item)}
                  >
                    <FileCode2 size={13} /> {item.filename}
                    <span>{findingOccurrences(item)} achado(s)</span>
                  </button>
                ))}
              </div>
            </div>
          )}

          <div className="result-kpis">
            <div className="result-kpi result-total"><span>ACHADOS</span><strong>{counts.occurrences}</strong><small>{analysis.findings.length} categorias</small></div>
            <div className="result-kpi result-critical"><span>CRÍTICOS</span><strong>{counts.critical}</strong><small>correção imediata</small></div>
            <div className="result-kpi result-high"><span>ALTOS</span><strong>{counts.high}</strong><small>prioridade alta</small></div>
            <div className="result-kpi result-score"><span>ÍNDICE</span><strong>{currentScore}<small>/100</small></strong><small>índice estático</small></div>
          </div>

          <div className="findings-panel">
            <div className="findings-toolbar">
              <div>
                <h3>Achados prioritários</h3>
                <span>
                  {activeOwaspCategory
                    ? `Filtrado por ${activeOwaspCategory.id}: ${activeOwaspCategory.title}`
                    : `${counts.occurrences} ocorrência(s) em ${analysis.findings.length} categoria(s)`}
                </span>
                {activeOwaspCategory && (
                  <button
                    className="clear-owasp-filter"
                    type="button"
                    onClick={onClearOwaspFilter}
                  >
                    Limpar filtro <X size={11} />
                  </button>
                )}
              </div>
              <div className="filter-tabs" aria-label="Filtrar por severidade">
                {["Todas", "Crítica", "Alta", "Média", "Baixa"].map((severity) => (
                  <button
                    className={filter === severity ? "active" : ""}
                    type="button"
                    key={severity}
                    onClick={() => onFilterChange(severity)}
                  >
                    {severity}{severity === "Todas" ? ` · ${analysis.findings.length}` : ""}
                  </button>
                ))}
              </div>
            </div>
            {analysis.findings.length ? (
              <div className="finding-list">
                {filteredFindings.map((finding) => (
                  <FindingRow
                    finding={finding}
                    filename={analysis.filename}
                    key={finding.id}
                    onApplyFix={canApplyFixInEditor ? onApplyFix : undefined}
                  />
                ))}
                {filteredFindings.length === 0 && (
                  <div className="no-findings">Nenhum achado com essa severidade.</div>
                )}
              </div>
            ) : (
              <div className="clean-result">
                <BadgeCheck size={29} />
                <strong>Nenhum padrão sinalizado</strong>
                <span>As regras atuais não encontraram vulnerabilidades conhecidas neste trecho.</span>
              </div>
            )}
            <div className="findings-footer">
              <AlertTriangle size={14} /> Confirme cada achado no contexto da arquitetura antes do deploy.
            </div>
          </div>

          {analysis.aiFindings && analysis.aiFindings.length > 0 && (
            <section className="ai-findings-panel" aria-label="Sugestões adicionais da IA">
              <div className="findings-toolbar">
                <div>
                  <h3><Sparkles size={15} /> Pontos adicionais sugeridos pela IA</h3>
                  <span>Revisão complementar separada das {analysis.rulesRun} regras estáticas.</span>
                </div>
              </div>
              <div className="ai-findings-list">
                {analysis.aiFindings.map((item) => (
                  <article className="ai-finding-card" key={`${item.id}-${item.line}`}>
                    <div className="ai-finding-card-head">
                      <strong>{item.title}</strong>
                      <span>{item.category} · linha {item.line} · {Math.round(item.confidence * 100)}%</span>
                    </div>
                    <p>{item.reason}</p>
                    <small>{item.notice}</small>
                  </article>
                ))}
              </div>
            </section>
          )}

          <div className="owasp-mini-map">
            <div>
              <div className="eyebrow">REFERÊNCIA DE SEGURANÇA</div>
              <h3>Como os achados se conectam ao OWASP</h3>
              <p>Veja a classificação completa e o que cada categoria verifica automaticamente.</p>
            </div>
            <button className="btn button-secondary" type="button" onClick={onOpenCoverage}>
              Abrir mapa OWASP <ArrowRight size={14} />
            </button>
            <div className="mini-category-row">
              {owaspCategories.map((category) => {
                const hasFinding = analysis.findings.some((finding) => finding.owaspId === category.id);
                return (
                  <span
                    className={hasFinding ? "category-flagged" : ""}
                    key={category.id}
                    title={`${category.id}:2025 · ${category.title}`}
                  >
                    {category.id}
                  </span>
                );
              })}
            </div>
          </div>
        </section>
      )}
    </>
  );
}
