import { Check, Copy, Wand2 } from "lucide-react";
import { useState } from "react";
import type { SuggestedFix } from "../types";

/** Copia o trecho corrigido para a área de transferência do navegador. */
export async function copySuggestedFix(
  fix: SuggestedFix,
  clipboard: Pick<Clipboard, "writeText"> | undefined,
): Promise<void> {
  if (!clipboard) {
    throw new Error("A área de transferência não está disponível neste navegador.");
  }
  await clipboard.writeText(fix.after);
}

/**
 * Exibe o diff determinístico de correção por ocorrência e permite copiar
 * ou aplicar o ajuste em um clique diretamente no editor de código.
 */
export function FindingFix({
  fixes,
  locations,
  onApplyFix,
}: {
  fixes: SuggestedFix[];
  locations: number[];
  onApplyFix?: (lineNumber: number, fix: SuggestedFix) => boolean;
}) {
  const [copiedIndex, setCopiedIndex] = useState<number | null>(null);
  const [appliedIndices, setAppliedIndices] = useState<number[]>([]);
  const [actionError, setActionError] = useState<{ index: number; message: string } | null>(null);

  async function copyFix(fix: SuggestedFix, index: number) {
    setActionError(null);
    try {
      await copySuggestedFix(fix, navigator.clipboard);
      setCopiedIndex(index);
    } catch (error) {
      setCopiedIndex(null);
      setActionError({
        index,
        message:
          error instanceof Error
            ? error.message
            : "Não foi possível copiar. Selecione e copie o código manualmente.",
      });
    }
  }

  function handleApply(lineNumber: number, fix: SuggestedFix, index: number) {
    if (!onApplyFix) return;
    setActionError(null);
    const applied = onApplyFix(lineNumber, fix);
    if (applied) {
      setAppliedIndices((prev) => (prev.includes(index) ? prev : [...prev, index]));
      return;
    }
    setActionError({
      index,
      message: "A linha já foi alterada no editor. Revise ou reanalise o código.",
    });
  }

  return (
    <section className="finding-fix" aria-label="Correção sugerida">
      <div className="finding-fix-heading">
        <div>
          <span className="detail-label">CORREÇÃO SUGERIDA</span>
          <p>Revise cada alteração e adapte-a ao contexto antes de aplicar.</p>
        </div>
      </div>
      {fixes.map((fix, index) => {
        const lineNumber = locations[index];
        const isApplied = appliedIndices.includes(index);
        return (
          <div className="finding-fix-item" key={`${lineNumber}-${index}`}>
            <div className="finding-fix-item-heading">
              <span className="finding-fix-line">LINHA {lineNumber}</span>
              <div className="finding-fix-actions">
                {onApplyFix && (
                  <button
                    className={`finding-fix-apply ${isApplied ? "is-applied" : ""}`}
                    type="button"
                    disabled={isApplied}
                    onClick={() => handleApply(lineNumber, fix, index)}
                  >
                    {isApplied ? <Check size={14} /> : <Wand2 size={14} />}
                    {isApplied ? "Correção aplicada" : "Aplicar correção"}
                  </button>
                )}
                <button
                  className="finding-fix-copy"
                  type="button"
                  onClick={() => void copyFix(fix, index)}
                >
                  {copiedIndex === index ? <Check size={14} /> : <Copy size={14} />}
                  {copiedIndex === index ? "Correção copiada" : "Copiar correção"}
                </button>
              </div>
            </div>
            <p>{fix.explanation}</p>
            <div className="finding-fix-diff">
              <div className="finding-fix-before">
                <span>ANTES</span>
                <pre><code>{fix.before}</code></pre>
              </div>
              <div className="finding-fix-after">
                <span>DEPOIS</span>
                <pre><code>{fix.after}</code></pre>
              </div>
            </div>
            {actionError?.index === index && (
              <p className="finding-fix-error" role="alert">{actionError.message}</p>
            )}
          </div>
        );
      })}
      {copiedIndex !== null && (
        <span className="sr-only" aria-live="polite">Correção da linha {locations[copiedIndex]} copiada.</span>
      )}
    </section>
  );
}
