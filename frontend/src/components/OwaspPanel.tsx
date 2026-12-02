import {
  AlertTriangle,
  ArrowRight,
  ArrowUpRight,
  Eye,
  Layers3,
  ScanLine,
  Search,
  ShieldAlert,
  X,
} from "lucide-react";
import { useMemo, useState } from "react";
import { owaspCategories } from "../data/owasp";
import type { Finding } from "../types";
import { severityStyle } from "../utils/analysisMetrics";

/** Painel de referência e mapeamento dos achados atuais para o OWASP Top 10:2025. */
export function OwaspPanel({
  findings,
  hasAnalysis,
  onBack,
  onViewFindings,
}: {
  findings: Finding[];
  hasAnalysis: boolean;
  onBack: () => void;
  onViewFindings: (categoryId: string) => void;
}) {
  const [search, setSearch] = useState("");
  const [filter, setFilter] = useState<"all" | "findings" | "manual">("all");

  const categoryCounts = useMemo(() => {
    const counts = new Map<string, Finding[]>();
    findings.forEach((finding) => {
      counts.set(finding.owaspId, [...(counts.get(finding.owaspId) ?? []), finding]);
    });
    return counts;
  }, [findings]);

  const filteredCategories = useMemo(() => {
    const normalizedSearch = search.trim().toLocaleLowerCase("pt-BR");
    return owaspCategories.filter((category) => {
      const categoryFindings = categoryCounts.get(category.id) ?? [];
      if (filter === "findings" && categoryFindings.length === 0) return false;
      if (filter === "manual" && category.automated) return false;
      if (!normalizedSearch) return true;
      return [
        category.id,
        category.name,
        category.title,
        category.guidance,
        ...categoryFindings.map((finding) => finding.title),
      ].some((value) => value.toLocaleLowerCase("pt-BR").includes(normalizedSearch));
    });
  }, [categoryCounts, filter, search]);

  const flaggedCategories = categoryCounts.size;
  const categoriesWithAutomation = owaspCategories.filter((category) => category.automated).length;
  const manualReviewCount = owaspCategories.length - categoriesWithAutomation;
  const occurrenceCount = findings.reduce((total, finding) => total + finding.locations.length, 0);

  return (
    <section className="workspace-card coverage-section">
      <div className="coverage-hero">
        <div className="coverage-hero-copy">
          <div className="eyebrow welcome-eyebrow">
            <span className="eyebrow-spark"><Layers3 size={12} /></span>
            REFERÊNCIA DE SEGURANÇA
          </div>
          <h2>OWASP Top 10 <span className="heading-year">2025</span></h2>
          <p>
            Entenda o que cada categoria cobre, quais sinais apareceram na análise
            e onde uma revisão humana ainda é importante.
          </p>
        </div>
        <button className="btn button-secondary coverage-back-button" onClick={onBack} type="button">
          <ArrowRight className="coverage-back-icon" size={14} /> Voltar à análise
        </button>
      </div>

      <div className="coverage-overview" aria-label="Resumo da cobertura OWASP">
        <article className={`coverage-overview-card ${hasAnalysis && flaggedCategories ? "coverage-overview-risk" : ""}`}>
          <span className="coverage-overview-icon"><ShieldAlert size={16} /></span>
          <span className="coverage-overview-copy">
            <small>{hasAnalysis ? "CATEGORIAS COM SINAIS" : "ANÁLISE NECESSÁRIA"}</small>
            <strong>{hasAnalysis ? `${flaggedCategories}` : "—"}<span>{hasAnalysis ? ` / ${owaspCategories.length}` : ""}</span></strong>
          </span>
          <span className="coverage-overview-note">{hasAnalysis ? `${occurrenceCount} ocorrência(s)` : "Aguardando análise de código"}</span>
        </article>
        <article className="coverage-overview-card">
          <span className="coverage-overview-icon"><Eye size={16} /></span>
          <span className="coverage-overview-copy">
            <small>REVISÃO HUMANA</small>
            <strong>{manualReviewCount}<span> categoria</span></strong>
          </span>
          <span className="coverage-overview-note">Design inseguro</span>
        </article>
      </div>

      {hasAnalysis && (
        <div className="coverage-progress" aria-label={`${flaggedCategories} de 10 categorias com sinais`}>
          <div className="coverage-progress-copy">
            <strong>Visão desta análise</strong>
            <span>{flaggedCategories} de {owaspCategories.length} categorias têm sinais correspondentes às regras atuais.</span>
          </div>
          <div className="coverage-progress-track">
            <span style={{ width: `${(flaggedCategories / owaspCategories.length) * 100}%` }} />
          </div>
          <strong className="coverage-progress-value">{Math.round((flaggedCategories / owaspCategories.length) * 100)}%</strong>
        </div>
      )}

      <div className="coverage-controls">
        <label className="coverage-search">
          <Search size={15} />
          <input
            aria-label="Buscar categoria ou achado OWASP"
            placeholder="Buscar categoria ou achado..."
            value={search}
            onChange={(event) => setSearch(event.target.value)}
          />
          {search && <button type="button" aria-label="Limpar busca OWASP" onClick={() => setSearch("")}><X size={13} /></button>}
        </label>
        <div className="coverage-filter-tabs" role="group" aria-label="Filtrar categorias OWASP">
          {([
            ["all", "Todas", owaspCategories.length],
            ["findings", "Com sinais", hasAnalysis ? flaggedCategories : null],
            ["manual", "Revisão manual", manualReviewCount],
          ] as const).map(([value, label, count]) => (
            <button
              type="button"
              className={filter === value ? "active" : ""}
              aria-pressed={filter === value}
              key={value}
              onClick={() => setFilter(value)}
            >
              {label}{count !== null && <span>{count}</span>}
            </button>
          ))}
        </div>
      </div>

      {filteredCategories.length ? (
        <div className="owasp-grid">
          {filteredCategories.map((category, index) => {
            const categoryFindings = categoryCounts.get(category.id) ?? [];
            const occurrenceCountForCategory = categoryFindings.reduce(
              (total, finding) => total + finding.locations.length,
              0,
            );
            return (
              <article
                className={`owasp-card ${categoryFindings.length ? "has-findings" : ""}`}
                key={category.id}
                style={{ animationDelay: `${Math.min(index, 9) * 25}ms` }}
              >
                <div className="owasp-card-top">
                  <span className="owasp-id">{category.id}</span>
                  <span className={`owasp-status ${categoryFindings.length ? "flagged" : hasAnalysis ? "review" : "pending"}`}>
                    {categoryFindings.length
                      ? `${occurrenceCountForCategory} sinal(is)`
                      : hasAnalysis
                        ? "Sem sinal detectado"
                        : "Aguardando análise"}
                  </span>
                </div>
                <h3>{category.title}</h3>
                <p className="owasp-card-english">{category.name}</p>
                <p className="owasp-card-guidance">{category.guidance}</p>
                <div className="owasp-card-meta">
                  <span className={`owasp-method ${category.automated ? "automated" : "manual"}`}>
                    {category.automated ? <ScanLine size={12} /> : <Eye size={12} />}
                    {category.automated ? "Heurísticas + revisão contextual" : "Requer revisão manual"}
                  </span>
                  <a
                    className="owasp-external-link"
                    href={category.url}
                    target="_blank"
                    rel="noreferrer"
                    aria-label={`Abrir documentação OWASP de ${category.title}`}
                  >
                    OWASP <ArrowUpRight size={12} />
                  </a>
                </div>
                {categoryFindings.length > 0 && (
                  <div className="owasp-findings">
                    <div className="owasp-findings-heading">
                      <strong>Achados relacionados</strong>
                      <span>{categoryFindings.length}</span>
                    </div>
                    {categoryFindings.slice(0, 3).map((finding) => (
                      <div className="owasp-finding-item" key={finding.id}>
                        <span className={`severity-dot ${severityStyle(finding.severity)}`} />
                        <span>{finding.title}</span>
                        <small>{finding.locations.length === 1 ? `linha ${finding.locations[0]}` : `${finding.locations.length} linhas`}</small>
                      </div>
                    ))}
                    {categoryFindings.length > 3 && <span className="owasp-more-findings">+{categoryFindings.length - 3} categoria(s) de achado</span>}
                    <button className="owasp-view-findings" type="button" onClick={() => onViewFindings(category.id)}>
                      Abrir relatório da análise <ArrowRight size={13} />
                    </button>
                  </div>
                )}
              </article>
            );
          })}
        </div>
      ) : (
        <div className="coverage-no-results">
          <Search size={19} />
          <strong>Nenhuma categoria encontrada</strong>
          <span>Ajuste a busca ou escolha outro filtro.</span>
          <button type="button" onClick={() => { setSearch(""); setFilter("all"); }}>Limpar filtros</button>
        </div>
      )}

      <div className="coverage-footnote">
        <AlertTriangle size={16} />
        <span>
          <strong>Importante sobre a cobertura</strong>
          “Sem sinal” significa que as regras atuais não encontraram um padrão correspondente neste arquivo. Algumas categorias exigem contexto de arquitetura ou análise de fluxo adicional.
        </span>
      </div>
      <div className="coverage-resources">
        <span>REFERÊNCIAS PARA APROFUNDAR</span>
        <div className="source-links">
          <a href="https://top10.owasp.org/2025/" target="_blank" rel="noreferrer">
            OWASP Top 10 oficial <ArrowUpRight size={13} />
          </a>
          <a href="https://owasp.org/www-project-benchmark/" target="_blank" rel="noreferrer">
            OWASP Benchmark <ArrowUpRight size={13} />
          </a>
          <a href="https://owasp.org/www-project-application-security-verification-standard/" target="_blank" rel="noreferrer">
            OWASP ASVS <ArrowUpRight size={13} />
          </a>
        </div>
      </div>
    </section>
  );
}
