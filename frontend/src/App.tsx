import {
  ArrowDown,
  ArrowUpRight,
  BookOpenCheck,
  Braces,
  ChevronRight,
  Code2,
  FileSearch,
  Gauge,
  History,
  Layers3,
  LogOut,
  Menu,
  ScanLine,
  X,
} from "lucide-react";
import {
  useCallback,
  useEffect,
  useMemo,
  useRef,
  useState,
  type ChangeEvent,
  type DragEvent,
  type FormEvent,
} from "react";
import { AuthPage, type AuthMode } from "./components/AuthPage";
import { Logo, ThemeToggle, type Theme } from "./components/Brand";
import { DashboardView } from "./components/DashboardView";
import { HistoryView } from "./components/HistoryView";
import { LandingPage } from "./components/LandingPage";
import { OwaspPanel } from "./components/OwaspPanel";
import { RepositoryTab } from "./components/RepositoryTab";
import { ScannerView, type InputMode } from "./components/ScannerView";
import { sampleSources } from "./data/sampleSources";
import {
  analysisService,
  authenticateWithApi,
  getApiToken,
  isApiMode,
  logoutFromApi,
  repositoryAnalysisService,
  restoreSession,
} from "./services/analysisService";
import type { Analysis, AnalysisInput, SuggestedFix } from "./types";
import {
  applySuggestedFixToSource,
  findingOccurrences,
} from "./utils/analysisMetrics";

type View = "dashboard" | "scanner" | "repository" | "coverage" | "history";
type Portal = "landing" | "auth" | "workspace";

const THEME_STORAGE_KEY = "vibecheck.theme";
const MAX_BATCH_FILES = 20;

function extractResetTokenFromHash(): string {
  const hash = window.location.hash;
  if (!hash.startsWith("#")) return "";
  const params = new URLSearchParams(hash.slice(1));
  return params.get("reset_token")?.trim() ?? "";
}

/**
 * Componente raiz do VibeCheck: gerencia sessão, tema, atalhos de teclado,
 * estado compartilhado de análises e roteamento entre as visões do workspace.
 */
function App() {
  const [portal, setPortal] = useState<Portal>("landing");
  const [isRestoringSession, setIsRestoringSession] = useState<boolean>(
    () => !extractResetTokenFromHash() && Boolean(getApiToken()),
  );
  const [authMode, setAuthMode] = useState<AuthMode>("login");
  const [resetToken, setResetToken] = useState("");
  const [userEmail, setUserEmail] = useState("");
  const [theme, setTheme] = useState<Theme>(() =>
    localStorage.getItem(THEME_STORAGE_KEY) === "light" ? "light" : "dark",
  );
  const [view, setView] = useState<View>("dashboard");
  const [mode, setMode] = useState<InputMode>("file");
  const [source, setSource] = useState("");
  const [filename, setFilename] = useState("");
  const [selectedFiles, setSelectedFiles] = useState<AnalysisInput[]>([]);
  const [analysis, setAnalysis] = useState<Analysis | null>(null);
  const [editorAnalysisId, setEditorAnalysisId] = useState<string | null>(null);
  const [pendingReanalysis, setPendingReanalysis] = useState(false);
  const [batchResults, setBatchResults] = useState<Analysis[]>([]);
  const [batchProgress, setBatchProgress] = useState<{
    current: number;
    total: number;
    filename: string;
  } | null>(null);
  const [history, setHistory] = useState<Analysis[]>([]);
  const [isScanning, setIsScanning] = useState(false);
  const [dragging, setDragging] = useState(false);
  const [error, setError] = useState("");
  const [sidebarOpen, setSidebarOpen] = useState(false);
  const [sidebarCollapsed, setSidebarCollapsed] = useState(false);
  const [filter, setFilter] = useState("Todas");
  const [owaspCategoryFilter, setOwaspCategoryFilter] = useState<string | null>(null);
  const [historyLoaded, setHistoryLoaded] = useState(false);
  const [reportError, setReportError] = useState("");
  const [isDownloadingReport, setIsDownloadingReport] = useState(false);
  const fileInput = useRef<HTMLInputElement>(null);
  const resultsRef = useRef<HTMLElement>(null);

  const reloadHistory = useCallback(async () => {
    try {
      setHistory(await analysisService.getHistory());
      setHistoryLoaded(true);
    } catch (cause) {
      setHistoryLoaded(true);
      setError(
        cause instanceof Error
          ? cause.message
          : "Não foi possível carregar o histórico.",
      );
    }
  }, []);

  useEffect(() => {
    const tokenFromHash = extractResetTokenFromHash();
    if (tokenFromHash) {
      setIsRestoringSession(false);
      setResetToken(tokenFromHash);
      setAuthMode("reset-confirm");
      setPortal("auth");
      window.history.replaceState(
        null,
        "",
        `${window.location.pathname}${window.location.search}`,
      );
      return;
    }

    let cancelled = false;
    void restoreSession()
      .then((session) => {
        if (cancelled || !session) return;
        setUserEmail(session.email);
        setPortal("workspace");
      })
      .catch(() => undefined)
      .finally(() => {
        if (!cancelled) setIsRestoringSession(false);
      });
    return () => {
      cancelled = true;
    };
  }, []);

  useEffect(() => {
    if (portal === "workspace") {
      void reloadHistory();
    }
  }, [portal, reloadHistory]);

  useEffect(() => {
    document.documentElement.dataset.theme = theme;
    document.documentElement.style.colorScheme = theme;
    localStorage.setItem(THEME_STORAGE_KEY, theme);
  }, [theme]);

  useEffect(() => {
    if (portal !== "workspace") return;
    function onKeyDown(event: KeyboardEvent) {
      if (!(event.metaKey || event.ctrlKey) || event.altKey || event.shiftKey) return;
      const target = event.target as HTMLElement | null;
      if (
        target &&
        (target.tagName === "INPUT" ||
          target.tagName === "TEXTAREA" ||
          target.tagName === "SELECT" ||
          target.isContentEditable)
      ) {
        return;
      }
      const viewByKey: Record<string, View> = {
        "1": "dashboard",
        "2": "scanner",
        "3": "repository",
        "4": "coverage",
        "5": "history",
      };
      const nextView = viewByKey[event.key];
      if (!nextView) return;
      event.preventDefault();
      setView(nextView);
      setSidebarOpen(false);
      setError("");
      if (nextView === "scanner") setOwaspCategoryFilter(null);
    }
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [portal]);

  const filteredFindings = useMemo(() => {
    if (!analysis) return [];
    return analysis.findings.filter(
      (finding) =>
        (!owaspCategoryFilter || finding.owaspId === owaspCategoryFilter) &&
        (filter === "Todas" || finding.severity === filter),
    );
  }, [analysis, filter, owaspCategoryFilter]);

  function setViewAndClose(nextView: View) {
    setView(nextView);
    setSidebarOpen(false);
    setError("");
    if (nextView === "scanner") setOwaspCategoryFilter(null);
  }

  async function loadFiles(fileList: FileList | File[]) {
    const files = Array.from(fileList);
    if (!files.length) return;
    if (files.length > MAX_BATCH_FILES) {
      setError(`Selecione no máximo ${MAX_BATCH_FILES} arquivos por análise.`);
      return;
    }

    const oversized = files.filter((file) => file.size > 1_000_000);
    const validFiles = files.filter((file) => file.size <= 1_000_000);
    try {
      const inputs = await Promise.all(
        validFiles.map(async (file) => ({
          filename: file.name,
          source: await file.text(),
        })),
      );
      setSelectedFiles(inputs);
      setFilename(inputs[0]?.filename ?? "");
      setSource(inputs[0]?.source ?? "");
      setMode("file");
      setAnalysis(null);
      setEditorAnalysisId(null);
      setPendingReanalysis(false);
      setBatchResults([]);
      setError(
        oversized.length
          ? `${oversized.map((file) => file.name).join(", ")}: limite de 1 MB por arquivo excedido; ${oversized.length === 1 ? "este arquivo não foi adicionado" : "estes arquivos não foram adicionados"}.`
          : "",
      );
    } catch {
      setError(
        "Não foi possível ler os arquivos selecionados. Verifique se são arquivos de texto UTF-8.",
      );
    }
  }

  function handleFileChange(event: ChangeEvent<HTMLInputElement>) {
    if (event.target.files) void loadFiles(event.target.files);
    event.target.value = "";
  }

  function handleDrop(event: DragEvent<HTMLDivElement>) {
    event.preventDefault();
    setDragging(false);
    void loadFiles(event.dataTransfer.files);
  }

  async function executeScan(inputs: AnalysisInput[], fromEditor: boolean) {
    const emptyInputs = inputs.filter((input) => !input.source.trim());
    const analyzableInputs = inputs.filter((input) => input.source.trim());
    if (!analyzableInputs.length) {
      setError(
        fromEditor
          ? "Cole o código que deseja analisar."
          : `Não há conteúdo para analisar: ${emptyInputs.map((input) => input.filename).join(", ")}.`,
      );
      return;
    }
    if (analyzableInputs.some((input) => new Blob([input.source]).size > 1_000_000)) {
      setError("Cada arquivo ou trecho deve ter no máximo 1 MB.");
      return;
    }

    setError("");
    setAnalysis(null);
    setEditorAnalysisId(null);
    setPendingReanalysis(false);
    setBatchResults([]);
    setBatchProgress(null);
    setIsScanning(true);
    try {
      const completed: Analysis[] = [];
      const failures = emptyInputs.map((input) => `${input.filename}: arquivo vazio`);
      for (const [index, input] of analyzableInputs.entries()) {
        setBatchProgress({
          current: index + 1,
          total: analyzableInputs.length,
          filename: input.filename,
        });
        try {
          completed.push(await analysisService.analyze(input));
        } catch (cause) {
          const reason = cause instanceof Error ? cause.message : "erro inesperado";
          failures.push(`${input.filename}: ${reason}`);
        }
      }

      setBatchResults(completed);
      const primary = completed[0] ?? null;
      setAnalysis(primary);
      setEditorAnalysisId(fromEditor && primary ? primary.id : null);
      setFilter("Todas");
      setOwaspCategoryFilter(null);
      setError(failures.length ? `Não foi possível analisar ${failures.join(" · ")}` : "");
      if (completed.length) {
        await reloadHistory();
        window.setTimeout(
          () => resultsRef.current?.scrollIntoView({ behavior: "smooth", block: "start" }),
          100,
        );
      }
    } finally {
      setIsScanning(false);
      setBatchProgress(null);
    }
  }

  async function handleScannerSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const inputs: AnalysisInput[] =
      mode === "file"
        ? selectedFiles
        : [{ filename: filename || "codigo-colado.txt", source }];
    if (!inputs.length) {
      setError("Escolha ao menos um arquivo para iniciar.");
      return;
    }
    await executeScan(inputs, mode === "paste");
  }

  function handleApplyFix(lineNumber: number, fix: SuggestedFix): boolean {
    const updated = applySuggestedFixToSource(source, lineNumber, fix);
    if (updated === null) return false;
    setSource(updated);
    setPendingReanalysis(true);
    return true;
  }

  function useSample(which: keyof typeof sampleSources) {
    const sample = sampleSources[which];
    setFilename(sample.filename);
    setSource(sample.source);
    setSelectedFiles([]);
    setMode("paste");
    setAnalysis(null);
    setEditorAnalysisId(null);
    setPendingReanalysis(false);
    setBatchResults([]);
    setError("");
    setView("scanner");
    window.scrollTo({ top: 0, behavior: "smooth" });
  }

  async function clearHistory() {
    try {
      await analysisService.clearHistory();
      setHistory([]);
      setAnalysis(null);
      setEditorAnalysisId(null);
      setPendingReanalysis(false);
      setBatchResults([]);
      setError("");
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : "Não foi possível limpar o histórico.");
    }
  }

  async function exportReport(item: Analysis) {
    setReportError("");
    setIsDownloadingReport(true);
    try {
      const { downloadSecurityReport } = await import("./services/pdfReport");
      downloadSecurityReport(item);
    } catch (cause) {
      setReportError(
        cause instanceof Error
          ? `Não foi possível gerar o relatório PDF: ${cause.message}`
          : "Não foi possível gerar o relatório PDF.",
      );
    } finally {
      setIsDownloadingReport(false);
    }
  }

  function openReportFromHistory(item: Analysis) {
    setBatchResults([]);
    setAnalysis(item);
    setEditorAnalysisId(null);
    setPendingReanalysis(false);
    setFilter("Todas");
    setOwaspCategoryFilter(null);
    setView("scanner");
    window.setTimeout(
      () => resultsRef.current?.scrollIntoView({ behavior: "smooth", block: "start" }),
      80,
    );
  }

  function toggleSidebar() {
    if (window.matchMedia("(max-width: 700px)").matches) {
      setSidebarOpen((open) => !open);
      return;
    }
    setSidebarCollapsed((collapsed) => !collapsed);
  }

  const historyScans = history.length;
  const totalFindings = history.reduce(
    (total, item) => total + findingOccurrences(item),
    0,
  );
  const latestScan = history[0];
  const canApplyFixInEditor =
    mode === "paste" && analysis !== null && analysis.id === editorAnalysisId;

  if (isRestoringSession) {
    return (
      <main className="session-loading-screen" data-theme={theme} aria-busy="true">
        <div className="session-loading-card">
          <Logo />
          <div className="session-loading-indicator">
            <span className="session-loading-spinner" aria-hidden="true" />
            <span>Carregando workspace...</span>
          </div>
        </div>
      </main>
    );
  }

  if (portal === "landing") {
    return (
      <LandingPage
        theme={theme}
        onToggleTheme={() => setTheme((current) => (current === "dark" ? "light" : "dark"))}
        onLogin={() => { setAuthMode("login"); setPortal("auth"); }}
        onSignup={() => { setAuthMode("signup"); setPortal("auth"); }}
      />
    );
  }

  if (portal === "auth") {
    return (
      <AuthPage
        mode={authMode}
        resetToken={resetToken}
        onModeChange={setAuthMode}
        onAuthenticate={async (email, password, authAction) => {
          const session = await authenticateWithApi(authAction, email, password);
          setUserEmail(session.email);
          setPortal("workspace");
          setError("");
        }}
        onResetConfirmed={() => {
          setResetToken("");
          setAuthMode("login");
        }}
        onBack={() => setPortal("landing")}
      />
    );
  }

  return (
    <div className={`app-shell ${sidebarCollapsed ? "sidebar-is-collapsed" : ""}`} id="inicio" data-theme={theme}>
      <div
        className={`sidebar-backdrop ${sidebarOpen ? "visible" : ""}`}
        onClick={() => setSidebarOpen(false)}
        aria-hidden="true"
      />
      <aside
        id="workspace-navigation"
        className={`sidebar ${sidebarOpen ? "sidebar-open" : ""} ${sidebarCollapsed ? "sidebar-collapsed" : ""}`}
      >
        <div className="sidebar-brand">
          <Logo />
          <button
            className="icon-button sidebar-close"
            type="button"
            aria-label="Fechar menu"
            onClick={() => setSidebarOpen(false)}
          >
            <X size={18} />
          </button>
        </div>

        <span className="sidebar-label">WORKSPACE</span>
        <nav className="side-nav" aria-label="Navegação do workspace">
          <button
            type="button"
            className={`side-link ${view === "dashboard" ? "active" : ""}`}
            aria-label="Dashboard"
            title="Dashboard (Ctrl/Cmd+1)"
            onClick={() => setViewAndClose("dashboard")}
          >
            <Gauge size={17} />
            <span>Dashboard</span>
          </button>
          <button
            type="button"
            className={`side-link ${view === "scanner" ? "active" : ""}`}
            aria-label="Scanner"
            title="Scanner (Ctrl/Cmd+2)"
            onClick={() => setViewAndClose("scanner")}
          >
            <ScanLine size={17} />
            <span>Scanner</span>
          </button>
          <button
            type="button"
            className={`side-link ${view === "repository" ? "active" : ""}`}
            aria-label="Repositório"
            title="Repositório (Ctrl/Cmd+3)"
            onClick={() => setViewAndClose("repository")}
          >
            <FileSearch size={17} />
            <span>Repositório</span>
          </button>
          <button
            type="button"
            className={`side-link ${view === "coverage" ? "active" : ""}`}
            aria-label="Cobertura OWASP"
            title="Cobertura OWASP"
            onClick={() => setViewAndClose("coverage")}
          >
            <Layers3 size={17} />
            <span>Cobertura OWASP</span>
            <span className="nav-count">10</span>
          </button>
          <button
            type="button"
            className={`side-link ${view === "history" ? "active" : ""}`}
            aria-label="Histórico"
            title="Histórico"
            onClick={() => setViewAndClose("history")}
          >
            <History size={17} />
            <span>Histórico</span>
            {historyScans > 0 && <span className="nav-count">{historyScans}</span>}
          </button>
        </nav>

        <span className="sidebar-label sidebar-label-gap">EXEMPLOS</span>
        <div className="side-nav">
          <button
            className="side-link"
            type="button"
            aria-label="Exemplo Python"
            title="Exemplo Python"
            onClick={() => useSample("python")}
          >
            <Code2 size={17} />
            <span>Exemplo Python</span>
            <ArrowDown className="shortcut-arrow" size={13} />
          </button>
          <button
            className="side-link"
            type="button"
            aria-label="Exemplo JavaScript"
            title="Exemplo JavaScript"
            onClick={() => useSample("javascript")}
          >
            <Braces size={17} />
            <span>Exemplo JavaScript</span>
            <ArrowDown className="shortcut-arrow" size={13} />
          </button>
        </div>

        <div className="sidebar-bottom">
          <button
            type="button"
            className="side-link reference-link"
            aria-label="Documentação OWASP"
            title="Documentação OWASP"
            onClick={() => setViewAndClose("coverage")}
          >
            <BookOpenCheck size={16} />
            <span>Documentação OWASP</span>
            <ArrowUpRight size={13} />
          </button>
        </div>
      </aside>

      <div className="main-shell">
        <header className="topbar">
          <div className="topbar-start">
            <button
              type="button"
              className="icon-button mobile-menu"
              aria-label="Alternar menu de navegação"
              aria-controls="workspace-navigation"
              onClick={toggleSidebar}
            >
              <Menu size={19} />
            </button>
            <span className="breadcrumb-root">Workspace</span>
            <ChevronRight size={14} />
            <span className="breadcrumb-current">
              {view === "dashboard"
                ? "Dashboard"
                : view === "scanner"
                  ? "Análise de código"
                  : view === "repository"
                    ? "Repositório"
                    : view === "coverage"
                      ? "OWASP Top 10"
                      : "Histórico"}
            </span>
          </div>
          <div className="topbar-end">
            <span className="workspace-user-email">{userEmail}</span>
            <details className="profile-menu">
              <summary className="avatar-small profile-trigger" aria-label="Abrir opções do perfil" title={userEmail}>
                {userEmail.slice(0, 1).toUpperCase() || "VC"}
              </summary>
              <div className="profile-popover">
                <span className="profile-menu-email">{userEmail}</span>
                <ThemeToggle
                  theme={theme}
                  onToggle={() => setTheme((current) => (current === "dark" ? "light" : "dark"))}
                  className="profile-menu-action"
                />
                <button
                  className="profile-menu-action"
                  type="button"
                  onClick={() => {
                    logoutFromApi();
                    setUserEmail("");
                    setHistory([]);
                    setHistoryLoaded(false);
                    setAnalysis(null);
                    setPortal("landing");
                  }}
                >
                  <LogOut size={15} /> <span>Sair da conta</span>
                </button>
              </div>
            </details>
          </div>
        </header>

        <main className="main-content">
          {view === "dashboard" && (
            <DashboardView
              history={history}
              onStartScan={() => setView("scanner")}
              onOpenRepository={() => setView("repository")}
              onOpenHistory={() => setView("history")}
              onOpenReport={openReportFromHistory}
            />
          )}

          {view === "scanner" && (
            <ScannerView
              mode={mode}
              onModeChange={setMode}
              source={source}
              onSourceChange={(next) => {
                setSource(next);
                setPendingReanalysis(false);
              }}
              filename={filename}
              onFilenameChange={setFilename}
              selectedFiles={selectedFiles}
              onRemoveFile={(index) => {
                const remaining = selectedFiles.filter((_, fileIndex) => fileIndex !== index);
                setSelectedFiles(remaining);
                setFilename(remaining[0]?.filename ?? "");
                setSource(remaining[0]?.source ?? "");
                setAnalysis(null);
                setBatchResults([]);
              }}
              fileInput={fileInput}
              onFileChange={handleFileChange}
              dragging={dragging}
              onDraggingChange={setDragging}
              onDrop={handleDrop}
              onSubmit={handleScannerSubmit}
              onUseSample={useSample}
              isScanning={isScanning}
              batchProgress={batchProgress}
              error={error}
              historyScans={historyScans}
              totalFindings={totalFindings}
              latestScan={latestScan}
              analysis={analysis}
              batchResults={batchResults}
              onSelectBatchResult={(item) => {
                setAnalysis(item);
                setEditorAnalysisId(null);
                setPendingReanalysis(false);
                setFilter("Todas");
                setOwaspCategoryFilter(null);
              }}
              resultsRef={resultsRef}
              filter={filter}
              onFilterChange={setFilter}
              filteredFindings={filteredFindings}
              owaspCategoryFilter={owaspCategoryFilter}
              onClearOwaspFilter={() => setOwaspCategoryFilter(null)}
              onOpenCoverage={() => setView("coverage")}
              reportError={reportError}
              isDownloadingReport={isDownloadingReport}
              onExportReport={exportReport}
              canApplyFixInEditor={canApplyFixInEditor}
              pendingReanalysis={pendingReanalysis}
              onApplyFix={handleApplyFix}
              onReanalyzeEditor={() =>
                executeScan([{ filename: filename || "codigo-colado.txt", source }], true)
              }
            />
          )}

          {view === "coverage" && (
            <OwaspPanel
              findings={analysis?.findings ?? []}
              hasAnalysis={analysis !== null}
              onBack={() => {
                setOwaspCategoryFilter(null);
                setView("scanner");
              }}
              onViewFindings={(categoryId) => {
                setOwaspCategoryFilter(categoryId);
                setFilter("Todas");
                setView("scanner");
                window.setTimeout(
                  () => resultsRef.current?.scrollIntoView({ behavior: "smooth", block: "start" }),
                  120,
                );
              }}
            />
          )}

          {view === "repository" && (
            <RepositoryTab
              apiEnabled={isApiMode}
              service={repositoryAnalysisService}
            />
          )}

          {view === "history" && (
            <HistoryView
              history={history}
              historyLoaded={historyLoaded}
              error={error}
              reportError={reportError}
              isDownloadingReport={isDownloadingReport}
              onClearHistory={clearHistory}
              onOpenReport={openReportFromHistory}
              onExportReport={exportReport}
              onStartScan={() => setView("scanner")}
            />
          )}

          <footer className="app-footer">
            <span><Logo /> <span className="footer-copy">Security clarity for every commit.</span></span>
            <span>
              <a href="https://top10.owasp.org/2025/" target="_blank" rel="noreferrer">
                OWASP Top 10:2025
              </a>{" "}
              <ArrowUpRight size={12} />
            </span>
          </footer>
        </main>
      </div>
    </div>
  );
}

export default App;
