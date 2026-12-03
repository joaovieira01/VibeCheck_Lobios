import {
  ArrowRight,
  ArrowUpRight,
  GitPullRequest,
  Menu,
  X,
} from "lucide-react";
import { useState } from "react";
import { owaspCategories } from "../data/owasp";
import { TOTAL_RULES } from "../services/scanner";
import { Logo, ThemeToggle, type Theme } from "./Brand";

/** Página inicial com arquitetura editorial, prévia estruturada de auditoria e cobertura CI/CD. */
export function LandingPage({
  onLogin,
  onSignup,
  theme,
  onToggleTheme,
}: {
  onLogin: () => void;
  onSignup: () => void;
  theme: Theme;
  onToggleTheme: () => void;
}) {
  const [mobileNavOpen, setMobileNavOpen] = useState(false);

  return (
    <div className="marketing-shell" id="inicio">
      <header className="marketing-nav">
        <Logo />
        <nav
          id="marketing-navigation"
          className={`marketing-nav-links ${mobileNavOpen ? "is-open" : ""}`}
          aria-label="Navegação principal"
        >
          <a href="#recursos" onClick={() => setMobileNavOpen(false)}>Recursos</a>
          <a href="#fluxo" onClick={() => setMobileNavOpen(false)}>Fluxo operacional</a>
          <a href="#cobertura" onClick={() => setMobileNavOpen(false)}>OWASP Top 10</a>
          <a href="#integracao" onClick={() => setMobileNavOpen(false)}>CI/CD</a>
        </nav>
        <div className="marketing-nav-actions">
          <button
            type="button"
            className="marketing-menu-toggle"
            aria-label={mobileNavOpen ? "Fechar menu de navegação" : "Abrir menu de navegação"}
            aria-controls="marketing-navigation"
            aria-expanded={mobileNavOpen}
            onClick={() => setMobileNavOpen((open) => !open)}
          >
            {mobileNavOpen ? <X size={18} /> : <Menu size={18} />}
          </button>
          <ThemeToggle theme={theme} onToggle={onToggleTheme} className="marketing-theme-toggle" />
          <button type="button" className="btn btn-secondary btn-sm" onClick={onLogin}>
            Entrar
          </button>
          <button type="button" className="btn btn-primary btn-sm" onClick={onSignup}>
            Acessar plataforma <ArrowRight size={14} />
          </button>
        </div>
      </header>

      <main>
        <section className="marketing-hero">
          <div className="hero-copy">
            <span className="eyebrow eyebrow-accent">
              AUDITORIA DE CÓDIGO · OWASP TOP 10:2025
            </span>
            <h1>
              Segurança no ritmo em que você <span>escreve código.</span>
            </h1>
            <p className="hero-lead">
              Audite trechos, lotes de arquivos e repositórios GitHub ou GitLab antes do
              deploy — com linha exata, referência CWE, triagem contextual por IA e correção em um clique.
            </p>
            <div className="hero-actions">
              <button type="button" className="btn btn-primary" onClick={onSignup}>
                Começar agora <ArrowRight size={15} />
              </button>
              <a className="btn btn-secondary" href="#fluxo">
                Ver fluxo operacional
              </a>
            </div>
            <div className="hero-metrics" aria-label="Indicadores da plataforma">
              <div>
                <strong>{TOTAL_RULES}</strong>
                <span>regras estáticas + SCA</span>
              </div>
              <div>
                <strong>OWASP 2025</strong>
                <span>categorias A01 a A10</span>
              </div>
              <div>
                <strong>&lt; 2 min</strong>
                <span>por repositório</span>
              </div>
            </div>
          </div>

          <div className="hero-panel" aria-label="Prévia da análise de segurança">
            <div className="hero-panel-head">
              <span>AUDITORIA · API/PAYMENTS.PY</span>
              <span className="hero-panel-live">
                <i /> ATIVO
              </span>
            </div>
            <div className="hero-panel-code">
              <div className="hero-panel-line">
                <span>11</span>
                <code>def get_invoice(db, invoice_id):</code>
              </div>
              <div className="hero-panel-line is-alert">
                <span>12</span>
                <code>{"  return db.execute(f\"SELECT * FROM invoices WHERE id = {invoice_id}\")"}</code>
              </div>
              <div className="hero-panel-line">
                <span>14</span>
                <code>def notify_webhook(url, payload):</code>
              </div>
              <div className="hero-panel-line is-alert">
                <span>15</span>
                <code>  return requests.post(url, json=payload, verify=False)</code>
              </div>
            </div>
            <div className="hero-panel-findings">
              <div className="hero-finding-item">
                <div>
                  <strong>Possível SQL Injection · linha 12</strong>
                  <small>CWE-89 · A05:2025 · Crítica</small>
                </div>
                <span className="hero-finding-badge is-ai">IA · 95%</span>
              </div>
              <div className="hero-finding-item">
                <div>
                  <strong>Validação TLS desativada · linha 15</strong>
                  <small>CWE-295 · A04:2025 · Alta</small>
                </div>
                <span className="hero-finding-badge is-fix">verify=True</span>
              </div>
            </div>
          </div>
        </section>

        <section className="marketing-section" id="recursos">
          <div className="section-header">
            <span className="eyebrow eyebrow-accent">01 / CAPACIDADES</span>
            <h2>Da primeira linha ao pull request.</h2>
            <p>
              Construído para equipes que aceleram entregas com assistentes de IA sem abrir mão
              de controle sobre credenciais, injeções e dependências.
            </p>
          </div>
          <div className="capabilities-grid">
            <article className="capability-card">
              <div className="capability-top">
                <span className="capability-index">01</span>
                <span className="capability-tag">EDITOR &amp; LOTES</span>
              </div>
              <h3>Arquivos, lotes e correção em um clique</h3>
              <p>
                Inspecione código colado no editor com realce de sintaxe ou até 20 arquivos em lote,
                aplique patches determinísticos direto no trecho e revalide na hora.
              </p>
            </article>
            <article className="capability-card">
              <div className="capability-top">
                <span className="capability-index">02</span>
                <span className="capability-tag">REPOSITÓRIOS &amp; SCA</span>
              </div>
              <h3>Auditoria de projeto via ZIP ou URL Git</h3>
              <p>
                Aponte um repositório GitHub/GitLab ou envie um arquivo ZIP para varrer o projeto
                inteiro, checar pacotes em OSV/PyPI/npm e consolidar por severidade.
              </p>
            </article>
            <article className="capability-card">
              <div className="capability-top">
                <span className="capability-index">03</span>
                <span className="capability-tag">TRIAGEM &amp; CI/CD</span>
              </div>
              <h3>Triagem por IA e revisão automática em PRs</h3>
              <p>
                Camada opcional de IA confirma riscos e sinaliza falsos positivos com grau de confiança,
                enquanto o bot comenta inline nas linhas alteradas de Pull Requests.
              </p>
            </article>
          </div>
        </section>

        <section className="marketing-section" id="fluxo">
          <div className="workflow-split">
            <div className="section-header">
              <span className="eyebrow eyebrow-accent">02 / FLUXO OPERACIONAL</span>
              <h2>Visibilidade clara em cada etapa do commit.</h2>
              <p>
                Sem configuração pesada para começar. Do diagnóstico imediato no workspace ao gate
                automatizado no pipeline da equipe.
              </p>
              <div style={{ marginTop: 22 }}>
                <button type="button" className="btn btn-primary" onClick={onSignup}>
                  Abrir workspace <ArrowRight size={15} />
                </button>
              </div>
            </div>

            <div className="operational-panel">
              <div className="operational-panel-head">
                <span>VISÃO OPERACIONAL</span>
                <span className="hero-panel-live"><i /> PIPELINE</span>
              </div>
              <div className="operational-steps">
                <div className="operational-step">
                  <span>01</span>
                  <div>
                    <strong>Varredura estática e de dependências</strong>
                    <p>
                      {TOTAL_RULES} regras mapeadas para CWE e OWASP Top 10:2025 combinadas à
                      consulta em registries oficiais (PyPI, npm e OSV).
                    </p>
                  </div>
                </div>
                <div className="operational-step">
                  <span>02</span>
                  <div>
                    <strong>Triagem contextual com mascaramento</strong>
                    <p>
                      Segredos são mascarados antes da análise complementar por IA, preservando todos
                      os achados das regras e explicando o impacto real.
                    </p>
                  </div>
                </div>
                <div className="operational-step">
                  <span>03</span>
                  <div>
                    <strong>Correção guiada e relatório auditável</strong>
                    <p>
                      Aplique correções diretamente no editor, exporte relatórios executivos em PDF ou
                      aplique sugestões direto no Pull Request.
                    </p>
                  </div>
                </div>
              </div>
              <div className="operational-tags">
                <span>SAST</span>
                <span>SCA OSV</span>
                <span>TRIAGEM IA</span>
                <span>SARIF</span>
                <span>PDF</span>
              </div>
            </div>
          </div>
        </section>

        <section className="marketing-section" id="cobertura">
          <div className="section-header">
            <span className="eyebrow eyebrow-accent">03 / COBERTURA OWASP</span>
            <h2>Alinhado ao OWASP Top 10:2025.</h2>
            <p>
              Transparência sobre quais categorias contam com regras automatizadas e quais exigem
              revisão arquitetural.
            </p>
          </div>
          <div className="owasp-compact-grid">
            {owaspCategories.map((category) => (
              <a
                className="owasp-compact-row"
                href={category.url}
                target="_blank"
                rel="noreferrer"
                key={category.id}
              >
                <span className="owasp-compact-id">{category.id}</span>
                <strong>{category.title}</strong>
                <span className={`owasp-compact-status ${category.automated ? "is-auto" : ""}`}>
                  {category.automated ? "automatizado" : "manual"}
                </span>
                <ArrowUpRight size={14} />
              </a>
            ))}
          </div>
        </section>

        <section className="marketing-section" id="integracao">
          <div className="cicd-grid">
            <div>
              <div className="section-header" style={{ marginBottom: 16 }}>
                <span className="eyebrow eyebrow-accent">04 / INTEGRAÇÕES CI/CD</span>
                <h2>Segurança perto do Pull Request.</h2>
                <p>
                  Execute no fluxo de integração contínua sem executar código não confiável do PR e
                  com saída padronizada para revisão.
                </p>
              </div>
              <div className="cicd-list">
                <div className="cicd-item">
                  <strong>GitHub Actions</strong>
                  <span>Comentários inline + Apply suggestion</span>
                </div>
                <div className="cicd-item">
                  <strong>GitLab CI</strong>
                  <span>CLI --changed-since + artefato SARIF</span>
                </div>
                <div className="cicd-item">
                  <strong>Bitbucket Pipelines</strong>
                  <span>Gate por severidade + relatório JSON</span>
                </div>
              </div>
            </div>

            <div className="pr-preview-card">
              <div className="pr-preview-head">
                <span style={{ display: "inline-flex", alignItems: "center", gap: 6 }}>
                  <GitPullRequest size={14} /> github-actions · revisão inline
                </span>
                <span>CWE-489 · A02:2025</span>
              </div>
              <div className="pr-preview-body">
                <strong style={{ fontSize: 14 }}>Alta — Modo debug habilitado</strong>
                <p style={{ margin: 0, fontSize: 13, color: "var(--subtle)" }}>
                  Desative o modo de depuração em ambientes acessíveis e controle via variável de ambiente.
                </p>
                <div className="pr-diff-box">
                  <div className="pr-diff-minus">- DEBUG = True</div>
                  <div className="pr-diff-plus">+ DEBUG = False</div>
                </div>
              </div>
            </div>
          </div>
        </section>

        <section className="marketing-cta-band">
          <div>
            <span className="eyebrow eyebrow-accent">PRONTO PARA AUDITAR</span>
            <h2>Comece pelo próximo commit.</h2>
            <p>Acesse o workspace para analisar arquivos, repositórios Git ou exportar relatórios.</p>
          </div>
          <button type="button" className="btn btn-primary" onClick={onSignup}>
            Entrar no workspace <ArrowRight size={15} />
          </button>
        </section>
      </main>

      <footer className="marketing-footer">
        <Logo />
        <span>VibeCheck · Auditoria de segurança para código e repositórios</span>
        <a href="https://top10.owasp.org/2025/" target="_blank" rel="noreferrer">
          OWASP Top 10:2025 <ArrowUpRight size={12} />
        </a>
      </footer>
    </div>
  );
}
