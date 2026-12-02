import {
  AlertTriangle,
  ArrowRight,
  ArrowUpRight,
  CheckCircle2,
  Eye,
  EyeOff,
  KeyRound,
  LockKeyhole,
  Mail,
  RefreshCw,
  ScanLine,
  ShieldCheck,
} from "lucide-react";
import { useState, type FormEvent } from "react";
import {
  confirmPasswordReset,
  isApiMode,
  requestPasswordReset,
} from "../services/analysisService";
import { Logo } from "./Brand";

export type AuthMode = "login" | "signup" | "reset" | "reset-confirm";

/**
 * Fluxo de autenticação completo: login, cadastro, solicitação de recuperação
 * por e-mail e confirmação de nova senha via token.
 */
export function AuthPage({
  mode,
  resetToken = "",
  onModeChange,
  onAuthenticate,
  onResetConfirmed,
  onBack,
}: {
  mode: AuthMode;
  resetToken?: string;
  onModeChange: (mode: AuthMode) => void;
  onAuthenticate: (email: string, password: string, mode: "login" | "signup") => Promise<void>;
  onResetConfirmed: () => void;
  onBack: () => void;
}) {
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [confirmPassword, setConfirmPassword] = useState("");
  const [showPassword, setShowPassword] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  const isSignup = mode === "signup";
  const isReset = mode === "reset";
  const isResetConfirm = mode === "reset-confirm";

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setError("");
    setNotice("");

    if (isReset) {
      setSubmitting(true);
      try {
        const message = await requestPasswordReset(email);
        setNotice(message);
      } catch (cause) {
        setError(
          cause instanceof Error
            ? cause.message
            : "Não foi possível solicitar a recuperação de senha.",
        );
      } finally {
        setSubmitting(false);
      }
      return;
    }

    if (isResetConfirm) {
      if (!resetToken) {
        setError("Token de recuperação ausente ou inválido. Solicite um novo link.");
        return;
      }
      if (password.length < 8) {
        setError("Use uma senha com pelo menos 8 caracteres.");
        return;
      }
      if (password !== confirmPassword) {
        setError("As senhas informadas não coincidem.");
        return;
      }
      setSubmitting(true);
      try {
        await confirmPasswordReset(resetToken, password);
        setPassword("");
        setConfirmPassword("");
        setNotice("Senha redefinida com sucesso. Entre com a nova senha.");
        onResetConfirmed();
      } catch (cause) {
        setError(
          cause instanceof Error
            ? cause.message
            : "Não foi possível redefinir a senha.",
        );
      } finally {
        setSubmitting(false);
      }
      return;
    }

    if (password.length < 8) {
      setError("Use uma senha com pelo menos 8 caracteres.");
      return;
    }

    setSubmitting(true);
    try {
      await onAuthenticate(email.trim(), password, mode);
    } catch (cause) {
      setError(
        cause instanceof Error
          ? cause.message
          : "Não foi possível entrar. Verifique suas credenciais e a conexão com a API.",
      );
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <main className="auth-shell">
      <div className="auth-ambient auth-ambient-one" />
      <div className="auth-ambient auth-ambient-two" />
      <header className="auth-topbar">
        <Logo />
        <button className="auth-back-link" type="button" onClick={onBack}>
          <ArrowRight size={14} /> Voltar ao início
        </button>
      </header>
      <div className="auth-layout">
        <section className="auth-story">
          <span className="eyebrow">
            <span className="online-indicator" /> {isApiMode ? "API CONECTADA" : "MODO LOCAL"}
          </span>
          <h1>Segurança começa<br />com <span>visibilidade.</span></h1>
          <p>
            {isApiMode
              ? "Entre com sua conta para sincronizar análises de arquivos, repositórios Git e histórico."
              : "Acesse o workspace local para auditar códigos no navegador sem enviar dados a servidores externos."}
          </p>
          <div className="auth-story-list">
            <span><CheckCircle2 size={15} /> {isApiMode ? "Sessão e histórico persistidos no backend" : "Código processado localmente"}</span>
            <span><CheckCircle2 size={15} /> {isApiMode ? "Análise de repositórios ZIP e GitHub/GitLab" : "Histórico salvo neste navegador"}</span>
            <span><CheckCircle2 size={15} /> {isApiMode ? "Dados isolados por usuário" : "Exportação de relatórios em PDF"}</span>
          </div>
          <div className="auth-story-visual" aria-hidden="true">
            <div className="story-orbit story-orbit-a" />
            <div className="story-orbit story-orbit-b" />
            <div className="story-shield"><ShieldCheck size={42} /></div>
            <span className="story-node node-a"><LockKeyhole size={13} /></span>
            <span className="story-node node-b"><ScanLine size={13} /></span>
          </div>
        </section>

        <section className="auth-card" aria-labelledby="auth-title">
          <div className="auth-card-brand">
            <Logo />
            <span className="auth-local-badge"><i /> {isApiMode ? "API ATIVA" : "LOCAL"}</span>
          </div>
          <div className="auth-card-heading">
            <span className="eyebrow">
              {isResetConfirm
                ? "NOVA SENHA"
                : isReset
                  ? "RECUPERAÇÃO DE ACESSO"
                  : isSignup
                    ? "CRIE SUA CONTA"
                    : "ACESSE SUA CONTA"}
            </span>
            <h2 id="auth-title">
              {isResetConfirm
                ? "Definir nova senha"
                : isReset
                  ? "Recuperar acesso"
                  : isSignup
                    ? "Vamos começar."
                    : "Entre no workspace."}
            </h2>
            <p>
              {isResetConfirm
                ? "Escolha uma nova senha com pelo menos 8 caracteres para sua conta."
                : isReset
                  ? (isApiMode
                    ? "Informe o e-mail cadastrado para receber o link de recuperação."
                    : "A recuperação por e-mail requer a API do VibeCheck conectada.")
                  : isSignup
                    ? (isApiMode
                      ? "Crie sua conta para salvar o histórico de análises e auditar repositórios."
                      : "Crie um perfil local para organizar seu histórico neste dispositivo.")
                    : (isApiMode
                      ? "Entre com suas credenciais para continuar no workspace."
                      : "Entre com seu perfil local para acessar o workspace.")}
            </p>
          </div>

          <form className="auth-form" onSubmit={submit}>
            {!isResetConfirm && (
              <>
                <label htmlFor="auth-email">E-mail</label>
                <div className="auth-input-wrap">
                  <Mail size={16} />
                  <input
                    id="auth-email"
                    type="email"
                    autoComplete="email"
                    required
                    value={email}
                    onChange={(event) => setEmail(event.target.value)}
                    placeholder="voce@empresa.com"
                  />
                </div>
              </>
            )}

            {!isReset && (
              <>
                <div className="auth-label-row">
                  <label htmlFor="auth-password">
                    {isResetConfirm ? "Nova senha" : "Senha"}
                  </label>
                  {!isSignup && !isResetConfirm && (
                    <button
                      type="button"
                      onClick={() => {
                        setError("");
                        setNotice("");
                        onModeChange("reset");
                      }}
                    >
                      Esqueceu a senha?
                    </button>
                  )}
                </div>
                <div className="auth-input-wrap">
                  <KeyRound size={16} />
                  <input
                    id="auth-password"
                    type={showPassword ? "text" : "password"}
                    autoComplete={isSignup || isResetConfirm ? "new-password" : "current-password"}
                    required
                    minLength={8}
                    value={password}
                    onChange={(event) => setPassword(event.target.value)}
                    placeholder={isSignup || isResetConfirm ? "Mínimo de 8 caracteres" : "Sua senha"}
                  />
                  <button
                    className="password-toggle"
                    type="button"
                    onClick={() => setShowPassword((visible) => !visible)}
                    aria-label={showPassword ? "Ocultar senha" : "Mostrar senha"}
                  >
                    {showPassword ? <EyeOff size={16} /> : <Eye size={16} />}
                  </button>
                </div>
              </>
            )}

            {isResetConfirm && (
              <>
                <label htmlFor="auth-password-confirm">Confirmar nova senha</label>
                <div className="auth-input-wrap">
                  <KeyRound size={16} />
                  <input
                    id="auth-password-confirm"
                    type={showPassword ? "text" : "password"}
                    autoComplete="new-password"
                    required
                    minLength={8}
                    value={confirmPassword}
                    onChange={(event) => setConfirmPassword(event.target.value)}
                    placeholder="Repita a nova senha"
                  />
                </div>
              </>
            )}

            {error && <div className="error-notice" role="alert"><AlertTriangle size={15} /> {error}</div>}
            {notice && <div className="auth-notice" role="status"><CheckCircle2 size={15} /> {notice}</div>}

            <button className="btn button-primary auth-submit" type="submit" disabled={submitting}>
              {submitting ? (
                <><RefreshCw size={15} className="spin" /> Processando...</>
              ) : (
                <>
                  {isResetConfirm
                    ? "Salvar nova senha"
                    : isReset
                      ? "Enviar link de recuperação"
                      : isSignup
                        ? "Criar conta"
                        : "Entrar"}
                  <ArrowRight size={15} />
                </>
              )}
            </button>
          </form>

          <div className="auth-mode-switch">
            {isReset || isResetConfirm ? (
              <button
                type="button"
                onClick={() => {
                  setError("");
                  setNotice("");
                  onModeChange("login");
                }}
              >
                Voltar ao login
              </button>
            ) : isSignup ? (
              <span>
                Já tem acesso?{" "}
                <button type="button" onClick={() => { setError(""); onModeChange("login"); }}>
                  Entrar
                </button>
              </span>
            ) : (
              <span>
                Novo por aqui?{" "}
                <button type="button" onClick={() => { setError(""); onModeChange("signup"); }}>
                  Criar conta
                </button>
              </span>
            )}
          </div>

          <div className="auth-disclaimer">
            <LockKeyhole size={13} />{" "}
            {isApiMode
              ? "Sessão autenticada pela API com proteção por senha e expiração."
              : "Modo local ativo neste navegador. Configure VITE_API_URL para conectar ao backend."}
          </div>
        </section>
      </div>
      <footer className="auth-footer">
        <span>{isApiMode ? "VIBECHECK · WORKSPACE CONECTADO" : "VIBECHECK · MODO LOCAL"}</span>
        <a href="https://top10.owasp.org/2025/" target="_blank" rel="noreferrer">
          OWASP Top 10:2025 <ArrowUpRight size={12} />
        </a>
      </footer>
    </main>
  );
}
