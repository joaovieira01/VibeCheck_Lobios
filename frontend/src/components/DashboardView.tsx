import {
  Activity,
  ArrowRight,
  BadgeCheck,
  ChevronRight,
  Clock3,
  Code2,
  FileSearch,
  Gauge,
  LockKeyhole,
  ScanLine,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
} from "lucide-react";
import { isApiMode } from "../services/analysisService";
import type { Analysis } from "../types";
import {
  countSeverities,
  findingOccurrences,
  riskLabelFor,
  scoreFor,
  severityStyle,
} from "../utils/analysisMetrics";
import { IconBadge } from "./Brand";

/** Visão geral com indicadores da última análise, histórico recente e status de integrações CI/CD. */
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
      <section className="welcome-row dashboard-welcome-row">
        <div className="welcome-copy">
          <div className="eyebrow welcome-eyebrow">
            <span className="eyebrow-spark"><Sparkles size={12} /></span>
            VISÃO GERAL DO WORKSPACE
          </div>
          <h1>
            Segurança do código,<br />
            <span>em um só lugar.</span>
          </h1>
          <p>
            Acompanhe análises, entenda os riscos prioritários e escolha o próximo
            passo para proteger seu projeto.
          </p>
          <div className="welcome-tags">
            <span>
              <ShieldCheck size={13} />{" "}
              {isApiMode ? "Histórico sincronizado na conta" : "Código analisado localmente"}
            </span>
            <span>
              <Activity size={13} />{" "}
              {latestScan
                ? `Atualizado ${new Date(latestScan.createdAt).toLocaleString("pt-BR")}`
                : "Pronto para a primeira análise"}
            </span>
          </div>
          <div className="dashboard-welcome-actions">
            <button
              className="btn button-primary dashboard-scan-button"
              type="button"
              onClick={onStartScan}
            >
              <ScanLine size={15} /> Nova análise <ArrowRight size={14} />
            </button>
            <button
              className="btn button-secondary dashboard-scan-button"
              type="button"
              onClick={onOpenRepository}
            >
              <FileSearch size={15} /> Analisar repositório
            </button>
          </div>
        </div>
        <div className="welcome-visual" aria-hidden="true">
          <div className="visual-orbit orbit-one" />
          <div className="visual-orbit orbit-two" />
          <div className="visual-cross cross-a" />
          <div className="visual-cross cross-b" />
          <div className="visual-core">
            <div className="visual-core-inner">
              <Gauge size={43} strokeWidth={1.3} />
            </div>
          </div>
          <span className="visual-chip chip-a"><LockKeyhole size={13} /> secure</span>
          <span className="visual-chip chip-b"><Activity size={13} /> review</span>
          <span className="visual-glow" />
        </div>
      </section>

      <section className="metric-strip dashboard-metrics" aria-label="Indicadores de segurança">
        <div className="metric-tile">
          <IconBadge tone="violet"><FileSearch size={17} /></IconBadge>
          <div><span>ANÁLISES REALIZADAS</span><strong>{historyScans}</strong></div>
          <span className="metric-caption">no histórico</span>
        </div>
        <div className="metric-tile">
          <IconBadge tone={latestCriticalFindings > 0 ? "red" : "lime"}><ShieldAlert size={17} /></IconBadge>
          <div><span>ACHADOS CRÍTICOS E ALTOS</span><strong>{latestCriticalFindings}</strong></div>
          <span className="metric-caption">na última análise</span>
        </div>
        <div className="metric-tile">
          <IconBadge tone="blue"><Code2 size={17} /></IconBadge>
          <div><span>LINHAS ANALISADAS</span><strong>{latestScan ? latestScan.linesAnalyzed.toLocaleString("pt-BR") : "—"}</strong></div>
          <span className="metric-caption">na última análise</span>
        </div>
        <div className="metric-tile">
          <IconBadge tone="lime"><Gauge size={17} /></IconBadge>
          <div><span>ÍNDICE DE SEGURANÇA</span><strong>{latestRiskScore ?? "—"}<small>{latestRiskScore !== null ? "/100" : ""}</small></strong></div>
          <span className="metric-caption">{latestRiskLabel}</span>
        </div>
      </section>

      <section className="workspace-grid row g-3 align-items-start">
        <div className="col-12 col-xl-7">
          <div className="workspace-card scan-card dashboard-posture-card">
            <div className="card-heading">
              <div>
                <div className="eyebrow">POSTURA DE SEGURANÇA</div>
                <h2>{latestScan ? "Resumo da última análise" : "Seu painel de segurança começa aqui"}</h2>
                <p>
                  {latestScan
                    ? `${latestScan.filename} · ${new Date(latestScan.createdAt).toLocaleString("pt-BR")}`
                    : "Faça uma análise para acompanhar indicadores reais sobre seus arquivos."}
                </p>
              </div>
              <span className={`privacy-chip ${latestCriticalFindings > 0 ? "privacy-chip-risk" : ""}`}>
                {latestScan ? latestRiskLabel.toUpperCase() : "SEM DADOS"}
              </span>
            </div>

            {latestScan ? (
              <>
                <div className={`dashboard-risk-summary ${latestRiskScore !== null && latestRiskScore < 55 ? "dashboard-risk-summary-risk" : ""}`}>
                  <div className={`dashboard-score ${latestRiskScore !== null && latestRiskScore < 55 ? "dashboard-score-risk" : ""}`}>
                    <strong>{latestRiskScore}</strong><span>/100</span>
                  </div>
                  <div className="dashboard-risk-copy">
                    <strong>{latestRiskLabel}</strong>
                    <span>
                      {latestCounts.occurrences} ocorrência(s) identificada(s) em{" "}
                      {latestScan.linesAnalyzed.toLocaleString("pt-BR")} linhas.
                    </span>
                  </div>
                  <button className="text-link" type="button" onClick={() => onOpenReport(latestScan)}>
                    Ver relatório <ArrowRight size={13} />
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
                  O índice é ponderado pela quantidade e severidade dos achados estáticos e serve como guia de priorização.
                </p>
              </>
            ) : (
              <div className="dashboard-empty-state">
                <span className="dashboard-empty-icon"><ScanLine size={21} /></span>
                <div>
                  <strong>Nenhuma análise por enquanto</strong>
                  <p>Envie um arquivo, cole um trecho ou analise um repositório para ver severidades e correções aqui.</p>
                </div>
                <button className="btn button-primary" type="button" onClick={onStartScan}>
                  Iniciar análise <ArrowRight size={14} />
                </button>
              </div>
            )}
          </div>
        </div>

        <div className="col-12 col-xl-5 dashboard-side-column">
          <div className="workspace-card scan-card dashboard-recent-card">
            <div className="card-heading">
              <div>
                <div className="eyebrow">ATIVIDADE</div>
                <h2>Análises recentes</h2>
                <p>Seus últimos arquivos revisados.</p>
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
                <Clock3 size={18} />
                <span>As análises recentes aparecerão aqui.</span>
              </div>
            )}
          </div>

          <div className="workspace-card scan-card dashboard-integration-card">
            <div className="card-heading">
              <div>
                <div className="eyebrow">AUTOMAÇÃO</div>
                <h2>Integração com CI/CD</h2>
              </div>
              <span className="privacy-chip"><Activity size={12} /> ATIVO</span>
            </div>
            <div className="dashboard-integrations">
              <div><span className="integration-status integration-status-live" /><span>GitHub Actions</span><strong>PR + API Git</strong></div>
              <div><span className="integration-status integration-status-live" /><span>GitLab CI</span><strong>CLI SARIF + API Git</strong></div>
              <div><span className="integration-status integration-status-live" /><span>Bitbucket Pipelines</span><strong>CLI JSON</strong></div>
            </div>
            <p className="dashboard-integration-note">
              O GitHub publica comentários inline no Pull Request; GitLab e Bitbucket geram relatórios SARIF/JSON no pipeline.
            </p>
          </div>
        </div>
      </section>
    </>
  );
}
