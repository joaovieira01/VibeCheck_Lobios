import {
  AlertTriangle,
  ArrowLeft,
  ArrowRight,
  ArrowUpRight,
  CheckCircle2,
  Eye,
  EyeOff,
  KeyRound,
  Mail,
  RefreshCw,
} from "lucide-react";
import { useState, type FormEvent } from "react";
import {
  confirmPasswordReset,
  requestPasswordReset,
} from "../services/analysisService";
import { Logo } from "./Brand";

export type AuthMode = "login" | "signup" | "reset" | "reset-confirm";

/**
 * Fluxo de autenticação: login, cadastro, solicitação de recuperação por e-mail
 * e definição de nova senha via token.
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
          : "Não foi possível entrar. Verifique suas credenciais.",
      );
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <main className="auth-shell">
      <header className="auth-topbar">
        <Logo />
        <button className="auth-back-link" type="button" onClick={onBack}>
          <ArrowLeft size={14} /> Voltar ao início
        </button>
      </header>

      <div className="auth-layout">
        <section className="auth-story">
          <span className="eyebrow eyebrow-accent">VIBECHECK WORKSPACE</span>
          <h1>
            Auditoria objetiva antes de ir para <span>produção.</span>
          </h1>
          <p>
            Acesse seu painel para revisar trechos no editor, auditar repositórios GitHub/GitLab e
            acompanhar o histórico de segurança dos seus projetos.
          </p>
          <div className="auth-story-list">
            <span><CheckCircle2 size={15} /> Análise estática com 41 regras OWASP Top 10:2025</span>
            <span><CheckCircle2 size={15} /> Auditoria completa de repositórios ZIP e URL Git</span>
            <span><CheckCircle2 size={15} /> Correções sugeridas em 1 clique e exportação PDF</span>
          </div>
        </section>

        <section className="auth-card" aria-labelledby="auth-title">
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
                    ? "Criar conta"
                    : "Entrar no workspace"}
            </h2>
            <p>
              {isResetConfirm
                ? "Escolha uma nova senha com pelo menos 8 caracteres."
                : isReset
                  ? "Informe o e-mail cadastrado para receber o link de recuperação."
                  : isSignup
                    ? "Crie sua conta para salvar o histórico de análises e auditar repositórios."
                    : "Entre com seu e-mail e senha para continuar."}
            </p>
          </div>

          <form className="auth-form" onSubmit={submit}>
            {!isResetConfirm && (
              <>
                <label htmlFor="auth-email">E-mail</label>
                <div className="auth-input-wrap">
                  <Mail size={15} />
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
                  <KeyRound size={15} />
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
                    {showPassword ? <EyeOff size={15} /> : <Eye size={15} />}
                  </button>
                </div>
              </>
            )}

            {isResetConfirm && (
              <>
                <label htmlFor="auth-password-confirm">Confirmar nova senha</label>
                <div className="auth-input-wrap">
                  <KeyRound size={15} />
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

            <button className="btn btn-primary auth-submit" type="submit" disabled={submitting}>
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
        </section>
      </div>

      <footer className="auth-footer">
        <span>VibeCheck · Application Security</span>
        <a href="https://top10.owasp.org/2025/" target="_blank" rel="noreferrer">
          OWASP Top 10:2025 <ArrowUpRight size={12} />
        </a>
      </footer>
    </main>
  );
}
