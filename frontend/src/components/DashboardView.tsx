import {
  ArrowRight,
  BadgeCheck,
  ChevronRight,
  Clock3,
  Code2,
  FileSearch,
  Gauge,
  ScanLine,
  ShieldAlert,
} from "lucide-react";
import type { Analysis } from "../types";
import {
  countSeverities,
  findingOccurrences,
  riskLabelFor,
  scoreFor,
  severityStyle,
} from "../utils/analysisMetrics";
import { IconBadge } from "./Brand";

/** Visão geral enxuta com KPIs legíveis, postura de risco, atividade recente e status CI/CD. */
export function DashboardView({
  history,
  onStartScan,
  onOpenRepository,
  onOpenHistory,
  onOpenReport,
}: {
  history: Analysis[];
  onStartScan: () => void;
  onOpenRepository: () => void;
  onOpenHistory: () => void;
  onOpenReport: (item: Analysis) => void;
}) {
  const historyScans = history.length;
  const latestScan = history[0];
  const latestCounts = latestScan
    ? countSeverities(latestScan.findings)
    : { critical: 0, high: 0, medium: 0, low: 0, occurrences: 0 };
  const latestCriticalFindings = latestCounts.critical + latestCounts.high;
  const latestRiskScore = latestScan ? scoreFor(latestScan) : null;
  const latestRiskLabel = riskLabelFor(latestRiskScore);

  return (
    <>
      <header className="page-header">
        <div>
          <span className="eyebrow eyebrow-accent">VISÃO GERAL</span>
          <h1>Painel de segurança</h1>
          <p>
            {latestScan
              ? `Última revisão em ${latestScan.filename} · ${new Date(latestScan.createdAt).toLocaleString("pt-BR")}`
              : "Acompanhe análises recentes, severidades prioritárias e status de automação."}
          </p>
        </div>
        <div className="page-header-actions">
          <button className="btn btn-secondary" type="button" onClick={onOpenRepository}>
            <FileSearch size={15} /> Analisar repositório
          </button>
          <button className="btn btn-primary" type="button" onClick={onStartScan}>
            <ScanLine size={15} /> Nova análise
          </button>
        </div>
      </header>

      <section className="metric-strip" aria-label="Indicadores de segurança">
        <div className="metric-tile">
          <IconBadge tone="violet"><FileSearch size={16} /></IconBadge>
          <div className="metric-tile-copy">
            <span>Análises realizadas</span>
            <strong>{historyScans}</strong>
            <span className="metric-caption">no histórico</span>
          </div>
        </div>
        <div className="metric-tile">
          <IconBadge tone={latestCriticalFindings > 0 ? "red" : "lime"}><ShieldAlert size={16} /></IconBadge>
          <div className="metric-tile-copy">
            <span>Críticos e altos</span>
            <strong>{latestCriticalFindings}</strong>
            <span className="metric-caption">na última análise</span>
          </div>
        </div>
        <div className="metric-tile">
          <IconBadge tone="blue"><Code2 size={16} /></IconBadge>
          <div className="metric-tile-copy">
            <span>Linhas analisadas</span>
            <strong>{latestScan ? latestScan.linesAnalyzed.toLocaleString("pt-BR") : "—"}</strong>
            <span className="metric-caption">na última análise</span>
          </div>
        </div>
        <div className="metric-tile">
          <IconBadge tone="lime"><Gauge size={16} /></IconBadge>
          <div className="metric-tile-copy">
            <span>Índice de segurança</span>
            <strong>
              {latestRiskScore ?? "—"}
              {latestRiskScore !== null && <small>/100</small>}
            </strong>
            <span className="metric-caption">{latestRiskLabel}</span>
          </div>
        </div>
      </section>

      <section className="dashboard-grid">
        <div className="workspace-card">
          <div className="card-heading">
            <div>
              <span className="eyebrow">POSTURA DE SEGURANÇA</span>
              <h2>{latestScan ? "Resumo da última análise" : "Nenhuma análise registrada"}</h2>
              <p>
                {latestScan
                  ? `${latestScan.filename} · ${new Date(latestScan.createdAt).toLocaleString("pt-BR")}`
                  : "Execute uma auditoria de arquivo ou repositório para acompanhar a distribuição de risco."}
              </p>
            </div>
            <span className={`status-chip ${latestCriticalFindings > 0 ? "is-risk" : latestScan ? "is-good" : ""}`}>
              {latestScan ? latestRiskLabel.toUpperCase() : "SEM DADOS"}
            </span>
          </div>

          {latestScan ? (
            <>
              <div className="dashboard-risk-summary">
                <div className={`dashboard-score ${latestRiskScore !== null && latestRiskScore < 55 ? "is-risk" : ""}`}>
                  <strong>{latestRiskScore}</strong>
                  <span>/100</span>
                </div>
                <div className="dashboard-risk-copy">
                  <strong>{latestRiskLabel}</strong>
                  <span>
                    {latestCounts.occurrences} ocorrência(s) identificada(s) em{" "}
                    {latestScan.linesAnalyzed.toLocaleString("pt-BR")} linhas.
                  </span>
                </div>
                <button className="text-link" type="button" onClick={() => onOpenReport(latestScan)}>
                  Abrir relatório <ArrowRight size={13} />
                </button>
              </div>
              <div className="dashboard-severity-list" aria-label="Achados por severidade">
                {([
                  ["Crítica", latestCounts.critical],
                  ["Alta", latestCounts.high],
                  ["Média", latestCounts.medium],
                  ["Baixa", latestCounts.low],
                ] as const).map(([severity, count]) => (
                  <div className="dashboard-severity-row" key={severity}>
                    <span className={`severity-dot ${severityStyle(severity)}`} />
                    <span>{severity}</span>
                    <strong>{count}</strong>
                    <div className="dashboard-severity-track">
                      <span
                        className={severityStyle(severity)}
                        style={{
                          width: `${latestCounts.occurrences ? Math.max(count ? 4 : 0, (count / latestCounts.occurrences) * 100) : 0}%`,
                        }}
                      />
                    </div>
                  </div>
                ))}
              </div>
              <p className="dashboard-score-note">
                O índice é ponderado pela quantidade e severidade dos achados estáticos como guia de priorização.
              </p>
            </>
          ) : (
            <div className="dashboard-empty-state">
              <strong>Comece sua primeira auditoria</strong>
              <p>Envie arquivos, cole um trecho no editor ou informe a URL de um repositório Git.</p>
              <button className="btn btn-primary" type="button" onClick={onStartScan}>
                Iniciar análise <ArrowRight size={14} />
              </button>
            </div>
          )}
        </div>

        <div className="dashboard-side-column">
          <div className="workspace-card">
            <div className="card-heading">
              <div>
                <span className="eyebrow">ATIVIDADE</span>
                <h2>Análises recentes</h2>
              </div>
              {historyScans > 0 && (
                <button className="text-link" type="button" onClick={onOpenHistory}>
                  Ver todas <ArrowRight size={13} />
                </button>
              )}
            </div>
            {historyScans > 0 ? (
              <div className="dashboard-recent-list">
                {history.slice(0, 4).map((item) => {
                  const count = findingOccurrences(item);
                  return (
                    <button
                      className="dashboard-recent-item"
                      key={item.id}
                      type="button"
                      onClick={() => onOpenReport(item)}
                    >
                      <span className={`dashboard-recent-icon ${count ? "has-findings" : ""}`}>
                        {count ? <ShieldAlert size={15} /> : <BadgeCheck size={15} />}
                      </span>
                      <span className="dashboard-recent-meta">
                        <strong>{item.filename}</strong>
                        <small>{item.language} · {new Date(item.createdAt).toLocaleDateString("pt-BR")}</small>
                      </span>
                      <span className="dashboard-recent-result">
                        <strong>{count}</strong>
                        <small>achados</small>
                      </span>
                      <ChevronRight size={14} />
                    </button>
                  );
                })}
              </div>
            ) : (
              <div className="dashboard-activity-empty">
                <Clock3 size={17} />
                <span>As análises recentes aparecerão aqui.</span>
              </div>
            )}
          </div>

          <div className="workspace-card">
            <div className="card-heading">
              <div>
                <span className="eyebrow">AUTOMAÇÃO</span>
                <h2>Integrações CI/CD</h2>
              </div>
            </div>
            <div className="dashboard-integrations">
              <div><span className="integration-status-live" /><span>GitHub Actions</span><strong>PR + Apply suggestion</strong></div>
              <div><span className="integration-status-live" /><span>GitLab CI</span><strong>CLI SARIF + API Git</strong></div>
              <div><span className="integration-status-live" /><span>Bitbucket Pipelines</span><strong>CLI JSON</strong></div>
            </div>
            <p className="dashboard-integration-note">
              Comentários inline automáticos no GitHub e relatórios padronizados para pipelines.
            </p>
          </div>
        </div>
      </section>
    </>
  );
}
