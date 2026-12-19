import { useEffect, useState } from "react";
import { AlertTriangle, ShieldAlert, X } from "lucide-react";
import { useI18n } from "../i18n";
import { Button } from "../shell/primitives";

export type RiskLevel = "low" | "medium" | "high";

export interface RiskConfirmImpactItem {
  label: string;
  value: string;
}

interface RiskConfirmModalProps {
  open: boolean;
  risk: RiskLevel;
  title: string;
  summary: string;
  impacts?: RiskConfirmImpactItem[];
  rollbackNote?: string;
  requireReasonInput?: boolean;
  reasonLabel?: string;
  reasonPlaceholder?: string;
  initialReason?: string;
  confirmLabel?: string;
  cancelLabel?: string;
  busy?: boolean;
  onCancel: () => void;
  onConfirm: (reason: string) => void | Promise<void>;
}

/**
 * Unified risk-tiered confirmation modal (docs/6.3 U17).
 * Replaces ad-hoc `window.confirm` and `window.prompt` calls with explicit
 * object/environment/count/data-impact and rollback visibility.
 */
export function RiskConfirmModal({
  open,
  risk,
  title,
  summary,
  impacts = [],
  rollbackNote,
  requireReasonInput = false,
  reasonLabel,
  reasonPlaceholder,
  initialReason = "",
  confirmLabel,
  cancelLabel,
  busy = false,
  onCancel,
  onConfirm,
}: RiskConfirmModalProps) {
  const { t } = useI18n();
  const effectiveReasonLabel = reasonLabel ?? t("riskConfirmDefaultReasonLabel");
  const effectiveReasonPlaceholder =
    reasonPlaceholder ?? t("riskConfirmDefaultReasonPlaceholder");
  const effectiveConfirmLabel = confirmLabel ?? t("riskConfirmDefaultConfirmLabel");
  const effectiveCancelLabel = cancelLabel ?? t("riskConfirmDefaultCancelLabel");
  const [reason, setReason] = useState(initialReason);

  useEffect(() => {
    if (open) {
      setReason(initialReason);
    }
  }, [open, initialReason]);

  if (!open) return null;

  const isHigh = risk === "high";
  const isMedium = risk === "medium";
  const headerClass = isHigh
    ? "border-rose-200 bg-rose-50/80 text-rose-900"
    : isMedium
      ? "border-amber-200 bg-amber-50/80 text-amber-900"
      : "border-ink-200 bg-ink-50/80 text-ink-900";
  const canConfirm = !busy && (!requireReasonInput || reason.trim().length > 0);

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-ink-950/45 p-4 backdrop-blur-[1px]"
      role="dialog"
      aria-modal="true"
      data-testid="risk-confirm-modal"
      data-risk-level={risk}
    >
      <div className="w-full max-w-lg overflow-hidden rounded-xl border border-ink-200 bg-white shadow-2xl">
        <div className={`flex items-start justify-between gap-3 border-b px-4 py-3 ${headerClass}`}>
          <div className="flex items-start gap-2.5">
            {isHigh ? (
              <ShieldAlert className="mt-0.5 h-5 w-5 shrink-0 text-rose-600" />
            ) : (
              <AlertTriangle className="mt-0.5 h-5 w-5 shrink-0 text-amber-600" />
            )}
            <div>
              <h3 className="text-sm font-semibold">{title}</h3>
              <p className="mt-0.5 text-xs opacity-90">{summary}</p>
            </div>
          </div>
          <button
            type="button"
            aria-label={effectiveCancelLabel}
            onClick={onCancel}
            disabled={busy}
            className="rounded-md p-1 text-ink-500 hover:bg-white/70 hover:text-ink-900 disabled:opacity-40"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        <div className="space-y-3 px-4 py-4 text-xs text-ink-700">
          {impacts.length > 0 && (
            <div className="rounded-lg border border-ink-200 bg-ink-50/60 p-3">
              <div className="mb-1.5 text-[11px] font-semibold uppercase tracking-wide text-ink-500">
                {t("riskConfirmImpactScopeHeading")}
              </div>
              <dl className="space-y-1">
                {impacts.map((item) => (
                  <div key={`${item.label}:${item.value}`} className="flex items-start justify-between gap-3">
                    <dt className="shrink-0 text-ink-500">{item.label}</dt>
                    <dd className="break-all text-right font-medium text-ink-900">{item.value}</dd>
                  </div>
                ))}
              </dl>
            </div>
          )}

          {rollbackNote && (
            <div className="rounded-lg border border-sky-200 bg-sky-50/70 px-3 py-2 text-[11px] text-sky-900">
              {rollbackNote}
            </div>
          )}

          {requireReasonInput && (
            <label className="block space-y-1">
              <span className="font-medium text-ink-800">{effectiveReasonLabel}</span>
              <input
                type="text"
                data-testid="risk-confirm-reason-input"
                value={reason}
                disabled={busy}
                onChange={(e) => setReason(e.target.value)}
                placeholder={effectiveReasonPlaceholder}
                className="w-full rounded-lg border border-ink-300 bg-white px-3 py-2 text-xs text-ink-900 outline-none focus:border-accent"
              />
            </label>
          )}
        </div>

        <div className="flex items-center justify-end gap-2 border-t border-ink-100 bg-ink-50/50 px-4 py-3">
          <Button
            size="sm"
            variant="secondary"
            data-testid="risk-confirm-cancel-btn"
            disabled={busy}
            onClick={onCancel}
          >
            {effectiveCancelLabel}
          </Button>
          <Button
            size="sm"
            variant={isHigh ? "danger" : "primary"}
            data-testid="risk-confirm-submit-btn"
            disabled={!canConfirm}
            onClick={() => void onConfirm(reason.trim())}
          >
            {effectiveConfirmLabel}
          </Button>
        </div>
      </div>
    </div>
  );
}
