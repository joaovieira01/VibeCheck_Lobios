import { Moon, Sun } from "lucide-react";
import type { ReactNode } from "react";

export type Theme = "dark" | "light";

/** Logotipo principal da marca VibeCheck. */
export function Logo() {
  return (
    <a className="brand" href="#inicio" aria-label="VibeCheck início">
      <span className="brand-mark">
        <img src="./vibecheck-icon.svg" alt="" />
      </span>
      <span className="brand-name">
        Vibe<span>Check</span>
      </span>
    </a>
  );
}

/** Selo discreto para ícones de indicadores e listas. */
export function IconBadge({
  children,
  tone = "violet",
}: {
  children: ReactNode;
  tone?: "violet" | "lime" | "red" | "blue";
}) {
  return <span className={`icon-badge tone-${tone}`}>{children}</span>;
}

/** Alternador acessível entre tema escuro e tema claro. */
export function ThemeToggle({
  theme,
  onToggle,
  className = "",
}: {
  theme: Theme;
  onToggle: () => void;
  className?: string;
}) {
  const label = theme === "dark" ? "Ativar tema claro" : "Ativar tema escuro";
  const Icon = theme === "dark" ? Sun : Moon;

  return (
    <button
      className={`theme-toggle ${className}`}
      type="button"
      aria-label={label}
      title={label}
      onClick={onToggle}
    >
      <Icon size={15} />
      <span>{label}</span>
    </button>
  );
}
