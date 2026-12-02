import {
  Activity,
  AlertTriangle,
  ArrowRight,
  ArrowUpRight,
  Braces,
  Bug,
  CheckCircle2,
  Code2,
  FileCode2,
  FileDown,
  Fingerprint,
  GitPullRequest,
  Layers3,
  LockKeyhole,
  Menu,
  MessageSquare,
  MoveRight,
  ScanLine,
  ShieldCheck,
  Sparkles,
  Upload,
  X,
} from "lucide-react";
import { useState } from "react";
import { owaspCategories } from "../data/owasp";
import { isApiMode } from "../services/analysisService";
import { TOTAL_RULES } from "../services/scanner";
import { Logo, ThemeToggle, type Theme } from "./Brand";

/** Página inicial pública apresentando o fluxo de análise, cobertura OWASP e integrações CI/CD. */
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
    <div className="marketing-shell">
      <header className="marketing-nav">
        <Logo />
        <nav
          id="marketing-navigation"
          className={`marketing-nav-links ${mobileNavOpen ? "is-open" : ""}`}
          aria-label="Navegação principal"
        >
          <a href="#recursos" onClick={() => setMobileNavOpen(false)}>Recursos</a>
          <a href="#analise-em-lote" onClick={() => setMobileNavOpen(false)}>Análise em lote</a>
          <a href="#como-funciona" onClick={() => setMobileNavOpen(false)}>Como funciona</a>
          <a href="#cobertura" onClick={() => setMobileNavOpen(false)}>Cobertura</a>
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
            {mobileNavOpen ? <X size={19} /> : <Menu size={19} />}
          </button>
          <ThemeToggle theme={theme} onToggle={onToggleTheme} className="marketing-theme-toggle" />
          <button type="button" className="marketing-login" onClick={onLogin}>Entrar</button>
          <button type="button" className="button-primary marketing-cta" onClick={onSignup}>
            Começar agora <ArrowRight size={15} />
          </button>
        </div>
      </header>

      <main>
        <section className="marketing-hero">
          <div className="hero-copy">
            <div className="eyebrow welcome-eyebrow">
              <span className="eyebrow-spark"><Sparkles size={12} /></span>
              AUDITORIA DE SEGURANÇA PARA CÓDIGO GERADO POR IA
            </div>
            <h1>Encontre riscos.<br /><span>Corrija antes do deploy.</span></h1>
            <p>
              Audite trechos, lotes de arquivos e repositórios inteiros contra o
              OWASP Top 10:2025 com linha exata, evidência CWE e correção sugerida em um clique.
            </p>
            <div className="hero-actions">
              <button type="button" className="button-primary" onClick={onSignup}>
                Analisar meu código <ArrowRight size={16} />
              </button>
              <a className="hero-secondary" href="#como-funciona">
                Conhecer a plataforma <MoveRight size={15} />
              </a>
            </div>
            <div className="hero-trust">
              <span>
                <LockKeyhole size={14} />{" "}
                {isApiMode ? "Autenticação e histórico persistido na API" : "Execução privada no navegador"}
              </span>
              <span>
                <ShieldCheck size={14} />{" "}
                {isApiMode ? "API conectada e análise de repositórios ativa" : `${TOTAL_RULES} regras estáticas integradas`}
              </span>
            </div>
          </div>
          <div className="hero-art" aria-label="Prévia ilustrativa da análise">
            <div className="hero-art-glow" />
            <div className="hero-art-grid" />
            <div className="hero-scan-window">
              <div className="hero-window-bar">
                <span><i /><i /><i /></span>
                <span>api / users.py</span>
                <span className="hero-live"><i /> SCAN</span>
              </div>
              <div className="hero-code-lines">
                <span><i>12</i> <b>def</b> get_user(user_id):</span>
                <span><i>13</i> &nbsp; query = <em>{'f"SELECT ... {user_id}"'}</em></span>
                <span className="hero-code-alert"><i>14</i> &nbsp; return db.execute(query)</span>
                <span><i>15</i></span>
              </div>
              <div className="hero-finding-float">
                <span className="finding-severity critical"><AlertTriangle size={14} /></span>
                <span><strong>SQL Injection</strong><small>app.py · linha 14</small></span>
                <span className="hero-critical-label">CRÍTICO</span>
              </div>
              <div className="hero-scan-status">
                <span /> {TOTAL_RULES} regras verificadas <CheckCircle2 size={14} />
              </div>
            </div>
            <span className="hero-orbit hero-orbit-one" />
            <span className="hero-orbit hero-orbit-two" />
            <span className="hero-art-chip"><ShieldCheck size={14} /> OWASP TOP 10:2025</span>
          </div>
          <div className="hero-bottom-note">
            <span />{" "}
            {isApiMode
              ? "VIBECHECK · API CONECTADA · ANÁLISE DE REPOSITÓRIOS E CI/CD"
              : "VIBECHECK · ANÁLISE ESTÁTICA + OWASP TOP 10:2025"}
          </div>
        </section>

        <section className="marketing-proof" aria-label="Capacidades da plataforma">
          <div><strong>{TOTAL_RULES}</strong><span>regras estáticas + dependências</span></div>
          <i />
          <div><strong>10</strong><span>categorias OWASP</span></div>
          <i />
          <div>
            <strong>{isApiMode ? "API" : "Local"}</strong>
            <span>{isApiMode ? "histórico, Git URL e SCA no servidor" : "análise imediata no navegador"}</span>
          </div>
          <i />
          <div><strong>20</strong><span>arquivos por lote</span></div>
        </section>

        <section className="marketing-section" id="recursos">
          <div className="marketing-section-heading">
            <span className="eyebrow"><span className="section-index">01 /</span> UM FLUXO DE TRABALHO, NÃO SÓ UM ALERTA</span>
            <p>
              Entenda o que chamou atenção, onde está o padrão e aplique a correção
              recomendada antes de publicar.
            </p>
            <h2>Da primeira linha ao<br /><span>plano de correção.</span></h2>
          </div>
          <div className="marketing-feature-grid">
            <article className="marketing-feature feature-purple">
              <span className="feature-icon"><ScanLine size={19} /></span>
              <span className="eyebrow feature-index"><span className="feature-number">01</span> / ANALISAR</span>
              <h3>Arquivos, lotes ou repositórios completos.</h3>
              <p>Analise até 20 arquivos simultâneos no editor ou envie repositórios completos via ZIP e URL GitHub/GitLab pela API.</p>
              <div className="feature-decoration"><Code2 size={74} strokeWidth={0.7} /></div>
            </article>
            <article className="marketing-feature feature-red">
              <span className="feature-icon"><Bug size={19} /></span>
              <span className="eyebrow feature-index"><span className="feature-number">02</span> / ENTENDER</span>
              <h3>Veja o contexto, não só a severidade.</h3>
              <p>Explore evidências linha a linha, referências CWE/OWASP, impacto potencial e triagem opcional por IA.</p>
              <div className="feature-decoration"><Fingerprint size={74} strokeWidth={0.7} /></div>
            </article>
            <article className="marketing-feature feature-lime">
              <span className="feature-icon"><FileDown size={19} /></span>
              <span className="eyebrow feature-index"><span className="feature-number">03</span> / AGIR</span>
              <h3>Corrija em um clique ou exporte em PDF.</h3>
              <p>Aplique correções sugeridas direto no editor de código, revalide na hora e exporte relatórios executivos em PDF.</p>
              <div className="feature-decoration"><ShieldCheck size={74} strokeWidth={0.7} /></div>
            </article>
          </div>
        </section>

        <section className="marketing-batch" id="analise-em-lote">
          <div className="batch-copy">
            <span className="eyebrow"><span className="section-index">02 /</span> ANÁLISE EM LOTE · ATÉ 20 ARQUIVOS</span>
            <p>
              Rode uma análise por arquivo, acompanhe o progresso e alterne entre
              relatórios individuais. Cada resultado continua ligado ao seu
              próprio código e localização.
            </p>
            <h2>Mais arquivos.<br /><span>Um fluxo claro.</span></h2>
            <div className="batch-benefits">
              <span><CheckCircle2 size={15} /> Seleção múltipla ou arrastar e soltar</span>
              <span><CheckCircle2 size={15} /> Relatório separado para cada arquivo</span>
              <span><CheckCircle2 size={15} /> Limite de 1 MB por arquivo e 25 MB por ZIP</span>
            </div>
            <button type="button" className="text-link" onClick={onSignup}>
              Abrir workspace de análise <ArrowRight size={14} />
            </button>
          </div>
          <div className="batch-visual" aria-label="Prévia ilustrativa de análise em lote">
            <div className="batch-visual-orbit batch-visual-orbit-one" />
            <div className="batch-visual-orbit batch-visual-orbit-two" />
            <div className="batch-scan-beam" />
            <div className="batch-visual-heading"><Layers3 size={15} /> REVISÃO DE ARQUIVOS <span>3 / 20</span></div>
            <article className="batch-file-card batch-file-one">
              <span className="batch-file-icon"><FileCode2 size={15} /></span>
              <span><strong>auth.ts</strong><small>TypeScript · 148 linhas</small></span>
              <CheckCircle2 size={15} />
            </article>
            <article className="batch-file-card batch-file-two">
              <span className="batch-file-icon batch-file-icon-risk"><Code2 size={15} /></span>
              <span><strong>routes.py</strong><small>Python · 92 linhas</small></span>
              <span className="batch-file-count">2 sinais</span>
            </article>
            <article className="batch-file-card batch-file-three">
              <span className="batch-file-icon"><Braces size={15} /></span>
              <span><strong>config.json</strong><small>JSON · 34 linhas</small></span>
              <CheckCircle2 size={15} />
            </article>
            <div className="batch-progress"><span /></div>
            <span className="batch-visual-note"><ScanLine size={13} /> Um relatório por arquivo</span>
          </div>
        </section>

        <section className="marketing-process" id="como-funciona">
          <div className="process-copy">
            <span className="eyebrow"><span className="section-index">03 /</span> RÁPIDO, TRANSPARENTE, AUDITÁVEL</span>
            <p>
              As {TOTAL_RULES} regras rodam em milissegundos no navegador ou no backend
              FastAPI com histórico persistido, checagem de dependências (SCA) e triagem por IA.
            </p>
            <h2>Segurança com<br /><span>clareza em cada etapa.</span></h2>
            <button type="button" className="text-link" onClick={onSignup}>
              Iniciar primeira análise <ArrowRight size={14} />
            </button>
          </div>
          <div className="process-steps">
            <article><span>01</span><div><strong>Envie o código ou repositório</strong><p>Cole um trecho no editor, selecione arquivos ou aponte um repositório Git.</p></div><Upload size={17} /></article>
            <article><span>02</span><div><strong>Inspecione os achados</strong><p>Veja linha exata, CWE, severidade OWASP e correção sugerida.</p></div><Activity size={17} /></article>
            <article><span>03</span><div><strong>Corrija e exporte</strong><p>Aplique o ajuste no editor, reanalise e baixe o relatório em PDF.</p></div><FileDown size={17} /></article>
          </div>
        </section>

        <section className="marketing-owasp" id="cobertura">
          <div>
            <span className="eyebrow"><span className="section-index">04 /</span> COBERTURA ESTRUTURADA</span>
            <p>
              As {TOTAL_RULES} regras mapeiam vulnerabilidades críticas às categorias
              OWASP Top 10:2025, indicando claramente o que é automatizado e o que requer revisão humana.
            </p>
            <h2>Alinhado ao<br /><span>OWASP Top 10:2025.</span></h2>
            <a className="text-link" href="https://top10.owasp.org/2025/" target="_blank" rel="noreferrer">
              Consultar fonte oficial <ArrowUpRight size={14} />
            </a>
          </div>
          <div className="marketing-owasp-list">
            {owaspCategories.map((category) => (
              <a href={category.url} target="_blank" rel="noreferrer" key={category.id}>
                <span>{category.id}</span><strong>{category.title}</strong>
                <span className={category.automated ? "map-status" : "map-manual"}>
                  {category.automated ? "heurísticas + contexto" : "revisão manual"}
                </span>
                <ArrowUpRight size={13} />
              </a>
            ))}
          </div>
        </section>

        <section className="marketing-integration" id="integracao">
          <div className="integration-copy">
            <span className="eyebrow"><span className="section-index">05 /</span> DO CÓDIGO AO PULL REQUEST</span>
            <p>
              Integre ao pipeline com GitHub Actions (comentários inline em PRs),
              GitLab CI e Bitbucket Pipelines via CLI SARIF/JSON, além de análise direta de repositórios na plataforma.
            </p>
            <h2>Segurança mais perto<br /><span>do seu fluxo.</span></h2>
            <div className="integration-tags">
              <span><GitPullRequest size={14} /> GitHub, GitLab e Bitbucket</span>
              <span><MessageSquare size={14} /> Comentários inline e SARIF</span>
              <span><ShieldCheck size={14} /> Gate por severidade</span>
            </div>
          </div>
          <div className="integration-preview">
            <div className="integration-preview-bar"><span><i /><i /><i /></span><strong>GitHub Actions · CI/CD</strong><span className="integration-status"><span /> ativo</span></div>
            <div className="integration-pr"><GitPullRequest size={16} /><span><strong>Revisão do Pull Request</strong><small>Verifica linhas adicionadas com bloqueio configurável</small></span><CheckCircle2 size={16} /></div>
            <div className="integration-comment"><span className="integration-comment-icon"><Bug size={14} /></span><span><strong>Possível risco identificado</strong><small>Comentário associado à linha alterada, com contexto e recomendação.</small></span></div>
            <p>Combine varredura automática no CI com revisão humana nas decisões de arquitetura.</p>
          </div>
        </section>

        <section className="marketing-bottom-cta">
          <div className="cta-decoration"><ShieldCheck size={47} strokeWidth={1.2} /></div>
          <span className="eyebrow">SEU PRÓXIMO COMMIT PODE SER MAIS SEGURO</span>
          <h2>Vamos começar pelo código?</h2>
          <p>Analise código-fonte, repositórios Git e Pull Requests em minutos.</p>
          <button type="button" className="button-primary" onClick={onSignup}>Acessar workspace <ArrowRight size={15} /></button>
        </section>
      </main>

      <footer className="marketing-footer">
        <Logo />
        <span>{isApiMode ? "Workspace conectado à API FastAPI" : "Workspace em modo local no navegador"}</span>
        <a href="https://top10.owasp.org/2025/" target="_blank" rel="noreferrer">OWASP Top 10:2025 <ArrowUpRight size={12} /></a>
      </footer>
    </div>
  );
}
