import {
  AlertTriangle,
  ArrowRight,
  Clock3,
  FileDown,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  X,
} from "lucide-react";
import { isApiMode } from "../services/analysisService";
import type { Analysis } from "../types";
import { findingOccurrences } from "../utils/analysisMetrics";
import { IconBadge } from "./Brand";

/** Lista o histórico recente de análises por arquivo com reabertura de relatório e exportação em PDF. */
export function HistoryView({
  history,
  historyLoaded,
  error,
  reportError,
  isDownloadingReport,
  onClearHistory,
  onOpenReport,
  onExportReport,
  onStartScan,
}: {
  history: Analysis[];
  historyLoaded: boolean;
  error: string;
  reportError: string;
  isDownloadingReport: boolean;
  onClearHistory: () => Promise<void>;
  onOpenReport: (item: Analysis) => void;
  onExportReport: (item: Analysis) => Promise<void>;
  onStartScan: () => void;
}) {
  return (
    <section className="workspace-card history-section">
      <div className="section-heading-row">
        <div>
          <div className="eyebrow">
            {isApiMode ? "HISTÓRICO SINCRONIZADO NA CONTA" : "HISTÓRICO LOCAL DO NAVEGADOR"}
          </div>
          <h2>Histórico de análises</h2>
          <p>
            {isApiMode
              ? "As análises executadas na API ficam vinculadas à sua conta."
              : "As análises são armazenadas localmente neste navegador."}
          </p>
        </div>
        {history.length > 0 && (
          <button
            className="btn button-secondary danger-button"
            type="button"
            onClick={() => void onClearHistory()}
          >
            <X size={14} /> Limpar histórico
          </button>
        )}
      </div>
      {error && <div className="error-notice" role="alert"><AlertTriangle size={15} /> {error}</div>}
      {reportError && <div className="error-notice" role="alert"><AlertTriangle size={15} /> {reportError}</div>}
      {!historyLoaded ? (
        <div className="history-empty"><RefreshCw className="spin" size={20} /><span>Carregando seu histórico...</span></div>
      ) : history.length ? (
        <div className="history-list">
          {history.map((item) => {
            const count = findingOccurrences(item);
            return (
              <article className="history-item" key={item.id}>
                <IconBadge tone={count ? "red" : "lime"}>
                  {count ? <ShieldAlert size={17} /> : <ShieldCheck size={17} />}
                </IconBadge>
                <div className="history-item-main">
                  <strong>{item.filename}</strong>
                  <span>
                    {item.language} <i /> {new Date(item.createdAt).toLocaleString("pt-BR")} <i />{" "}
                    {item.linesAnalyzed.toLocaleString("pt-BR")} linhas
                  </span>
                </div>
                <span className="history-findings">{count} achados</span>
                <button className="text-link" type="button" onClick={() => onOpenReport(item)}>
                  Ver relatório <ArrowRight size={13} />
                </button>
                <button
                  className="icon-button history-download"
                  aria-label={`Baixar relatório de ${item.filename}`}
                  disabled={isDownloadingReport}
                  type="button"
                  onClick={() => void onExportReport(item)}
                >
                  {isDownloadingReport ? <RefreshCw size={15} className="spin" /> : <FileDown size={16} />}
                </button>
              </article>
            );
          })}
        </div>
      ) : (
        <div className="history-empty">
          <div className="history-empty-icon"><Clock3 size={22} /></div>
          <strong>Seu histórico começa aqui</strong>
          <span>Quando você fizer uma análise, os resultados aparecerão nesta lista.</span>
          <button className="btn button-primary" type="button" onClick={onStartScan}>
            Fazer primeira análise <ArrowRight size={14} />
          </button>
        </div>
      )}
    </section>
  );
}
