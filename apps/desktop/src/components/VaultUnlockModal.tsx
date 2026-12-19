import { useEffect, useState } from "react";
import { KeyRound, Lock, ShieldAlert, Unlock, X } from "lucide-react";
import { useI18n } from "../i18n";
import { dispatch } from "../services/bridge";
import ConfirmL3Modal from "./ConfirmL3Modal";

export interface VaultStatusDto {
  backend: string;
  schema_version: number;
  master_password_configured: boolean;
  unlocked: boolean;
  idle_lock_secs: number;
  legacy_v1_pending_migration?: boolean;
}

export type VaultModalMode = "unlock" | "set_password";

export interface VaultUnlockModalProps {
  open: boolean;
  initialMode?: VaultModalMode;
  vaultStatus: VaultStatusDto | null;
  errorCode?: string | null;
  onClose: () => void;
  onSuccess: (nextStatus: VaultStatusDto) => void;
}

export default function VaultUnlockModal({
  open,
  initialMode = "unlock",
  vaultStatus,
  errorCode = null,
  onClose,
  onSuccess,
}: VaultUnlockModalProps) {
  const { t } = useI18n();
  const [mode, setMode] = useState<VaultModalMode>(initialMode);
  const [passphrase, setPassphrase] = useState("");
  const [currentPassphrase, setCurrentPassphrase] = useState("");
  const [newPassphrase, setNewPassphrase] = useState("");
  const [confirmPassphrase, setConfirmPassphrase] = useState("");
  const [idleLockSecs, setIdleLockSecs] = useState("900");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [confirmL3Open, setConfirmL3Open] = useState(false);

  useEffect(() => {
    if (!open) return;
    setMode(initialMode);
    setPassphrase("");
    setCurrentPassphrase("");
    setNewPassphrase("");
    setConfirmPassphrase("");
    setIdleLockSecs(String(vaultStatus?.idle_lock_secs ?? 900));
    setError(null);
    setConfirmL3Open(false);
  }, [open, initialMode, vaultStatus?.idle_lock_secs]);

  if (!open) return null;

  const isKeyringUnavailable = errorCode === "KEYRING_UNAVAILABLE";
  const isOsKeyringBackend = vaultStatus?.backend === "os_keyring";
  const parsedIdleSecs = (() => {
    const n = Number.parseInt(idleLockSecs.trim(), 10);
    return Number.isFinite(n) && n >= 0 ? n : 900;
  })();

  const handleRetryKeyring = async () => {
    setBusy(true);
    setError(null);
    try {
      const res = await dispatch(null, { command: "vault_status" });
      if (res.ok && res.data && typeof res.data === "object") {
        const st = res.data as VaultStatusDto;
        if (st.unlocked) {
          onSuccess(st);
          onClose();
          return;
        }
      }
      setError(
        res.error
          ? `${res.error.code}: ${res.error.message}`
          : t("vaultKeyringUnavailableHint")
      );
    } finally {
      setBusy(false);
    }
  };

  const handleUnlockSubmit = async () => {
    if (!passphrase) {
      setError("INVALID_PARAMS: passphrase required");
      return;
    }
    setBusy(true);
    setError(null);
    try {
      const res = await dispatch(null, {
        command: "vault_unlock",
        params: {
          passphrase,
          idle_lock_secs: parsedIdleSecs,
        },
      });
      if (!res.ok || !res.data) {
        setError(`${res.error?.code ?? "VAULT_LOCKED"}: ${res.error?.message ?? ""}`);
        return;
      }
      setPassphrase("");
      onSuccess(res.data as VaultStatusDto);
      onClose();
    } finally {
      setBusy(false);
    }
  };

  const handlePrepareSetPassword = () => {
    if (!newPassphrase.trim()) {
      setError("INVALID_PARAMS: new passphrase required");
      return;
    }
    if (newPassphrase !== confirmPassphrase) {
      setError(t("vaultPassphraseMismatchErr"));
      return;
    }
    setError(null);
    setConfirmL3Open(true);
  };

  const handleConfirmSetPassword = async () => {
    setBusy(true);
    setError(null);
    try {
      const res = await dispatch(null, {
        command: "vault_set_master_password",
        params: {
          current_passphrase: currentPassphrase ? currentPassphrase : null,
          new_passphrase: newPassphrase,
          idle_lock_secs: parsedIdleSecs,
        },
      });
      if (!res.ok || !res.data) {
        setConfirmL3Open(false);
        setError(`${res.error?.code ?? "VAULT_SET_FAILED"}: ${res.error?.message ?? ""}`);
        return;
      }
      setConfirmL3Open(false);
      setCurrentPassphrase("");
      setNewPassphrase("");
      setConfirmPassphrase("");
      onSuccess(res.data as VaultStatusDto);
      onClose();
    } finally {
      setBusy(false);
    }
  };

  return (
    <>
      <div
        data-testid="vault-unlock-modal"
        className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/55 p-4 backdrop-blur-xs"
        role="dialog"
        aria-modal="true"
      >
        <div className="w-full max-w-md rounded-2xl border border-slate-200 bg-white p-5 shadow-2xl">
          <div className="flex items-start justify-between gap-3">
            <div className="flex items-center gap-2.5">
              <div className="flex h-9 w-9 shrink-0 items-center justify-center rounded-xl bg-amber-100 text-amber-700">
                {mode === "set_password" ? (
                  <KeyRound className="h-5 w-5" />
                ) : (
                  <Lock className="h-5 w-5" />
                )}
              </div>
              <div>
                <div className="text-[11px] font-semibold uppercase tracking-wide text-slate-500">
                  {t("vaultStatusLabel")}:{" "}
                  {vaultStatus?.unlocked ? t("vaultStatusUnlocked") : t("vaultStatusLocked")}
                </div>
                <h3 className="text-base font-bold text-slate-900">
                  {mode === "set_password" ? t("vaultSetPasswordTitle") : t("vaultUnlockTitle")}
                </h3>
              </div>
            </div>
            <button
              type="button"
              onClick={onClose}
              disabled={busy}
              aria-label={t("close")}
              className="rounded-lg p-1 text-slate-400 hover:bg-slate-100 hover:text-slate-700"
            >
              <X className="h-4 w-4" />
            </button>
          </div>

          {(isKeyringUnavailable || (isOsKeyringBackend && mode === "unlock")) && (
            <div
              data-testid="vault-keyring-unavailable-banner"
              className="mt-3 space-y-2 rounded-xl border border-amber-300 bg-amber-50 p-3 text-xs text-amber-950"
            >
              <div className="flex items-start gap-2 font-medium">
                <ShieldAlert className="mt-0.5 h-4 w-4 shrink-0 text-amber-700" />
                <span>{t("vaultKeyringUnavailableHint")}</span>
              </div>
              <div className="flex flex-wrap gap-2">
                <button
                  type="button"
                  data-testid="vault-retry-keyring-btn"
                  disabled={busy}
                  onClick={() => void handleRetryKeyring()}
                  className="rounded-lg border border-amber-400 bg-white px-2.5 py-1 text-[11px] font-semibold text-amber-900 hover:bg-amber-100 disabled:opacity-50"
                >
                  {t("refreshBtn")} (OS Keyring)
                </button>
                <button
                  type="button"
                  data-testid="vault-switch-file-vault-btn"
                  disabled={busy}
                  onClick={() => {
                    setMode("set_password");
                    setError(null);
                  }}
                  className="rounded-lg bg-slate-900 px-2.5 py-1 text-[11px] font-semibold text-white hover:bg-slate-800 disabled:opacity-50"
                >
                  {t("vaultSetPasswordBtn")}
                </button>
              </div>
            </div>
          )}

          <p className="mt-3 text-xs leading-relaxed text-slate-600">
            {mode === "set_password" ? t("vaultSetPasswordDesc") : t("vaultUnlockDesc")}
          </p>

          {mode === "unlock" ? (
            <form
              className="mt-3 space-y-3 text-xs"
              onSubmit={(e) => {
                e.preventDefault();
                void handleUnlockSubmit();
              }}
            >
              <div>
                <label className="mb-1 block font-medium text-slate-700">
                  {t("vaultPassphraseLabel")}
                </label>
                <input
                  data-testid="vault-unlock-passphrase-input"
                  type="password"
                  autoFocus
                  value={passphrase}
                  onChange={(e) => setPassphrase(e.target.value)}
                  className="w-full rounded-lg border border-slate-200 px-3 py-2 font-mono text-xs"
                />
              </div>
              <div>
                <label className="mb-1 block font-medium text-slate-700">
                  {t("vaultIdleLockLabel")}
                </label>
                <input
                  data-testid="vault-idle-lock-input"
                  type="number"
                  min={0}
                  value={idleLockSecs}
                  onChange={(e) => setIdleLockSecs(e.target.value)}
                  className="w-full rounded-lg border border-slate-200 px-3 py-1.5 font-mono text-xs"
                />
              </div>

              {error && (
                <div
                  data-testid="vault-modal-error"
                  className="rounded-lg border border-rose-200 bg-rose-50 px-3 py-2 font-mono text-[11px] text-rose-800"
                >
                  {error}
                </div>
              )}

              <div className="flex flex-wrap items-center justify-between gap-2 pt-2">
                <button
                  type="button"
                  data-testid="vault-open-set-password-mode-btn"
                  disabled={busy}
                  onClick={() => {
                    setMode("set_password");
                    setError(null);
                  }}
                  className="text-[11px] font-medium text-slate-600 underline hover:text-slate-900"
                >
                  {t("vaultSetPasswordBtn")}
                </button>
                <div className="flex items-center gap-2">
                  <button
                    type="button"
                    disabled={busy}
                    onClick={onClose}
                    className="rounded-lg border border-slate-200 bg-white px-3.5 py-2 font-medium text-slate-700 hover:bg-slate-50"
                  >
                    {t("cancelBtn")}
                  </button>
                  <button
                    type="submit"
                    data-testid="vault-unlock-submit-btn"
                    disabled={busy || !passphrase}
                    className="inline-flex items-center gap-1.5 rounded-lg bg-slate-900 px-4 py-2 font-semibold text-white hover:bg-slate-800 disabled:opacity-50"
                  >
                    <Unlock className="h-3.5 w-3.5" />
                    <span>{busy ? t("executingEllipsis") : t("vaultUnlockBtn")}</span>
                  </button>
                </div>
              </div>
            </form>
          ) : (
            <form
              className="mt-3 space-y-3 text-xs"
              onSubmit={(e) => {
                e.preventDefault();
                handlePrepareSetPassword();
              }}
            >
              {vaultStatus?.master_password_configured && (
                <div>
                  <label className="mb-1 block font-medium text-slate-700">
                    {t("vaultCurrentPassphraseLabel")}
                  </label>
                  <input
                    data-testid="vault-current-passphrase-input"
                    type="password"
                    value={currentPassphrase}
                    onChange={(e) => setCurrentPassphrase(e.target.value)}
                    className="w-full rounded-lg border border-slate-200 px-3 py-2 font-mono text-xs"
                  />
                </div>
              )}
              <div>
                <label className="mb-1 block font-medium text-slate-700">
                  {t("vaultNewPassphraseLabel")}
                </label>
                <input
                  data-testid="vault-new-passphrase-input"
                  type="password"
                  autoFocus
                  value={newPassphrase}
                  onChange={(e) => setNewPassphrase(e.target.value)}
                  className="w-full rounded-lg border border-slate-200 px-3 py-2 font-mono text-xs"
                />
              </div>
              <div>
                <label className="mb-1 block font-medium text-slate-700">
                  {t("vaultConfirmPassphraseLabel")}
                </label>
                <input
                  data-testid="vault-confirm-passphrase-input"
                  type="password"
                  value={confirmPassphrase}
                  onChange={(e) => setConfirmPassphrase(e.target.value)}
                  className="w-full rounded-lg border border-slate-200 px-3 py-2 font-mono text-xs"
                />
              </div>
              <div>
                <label className="mb-1 block font-medium text-slate-700">
                  {t("vaultIdleLockLabel")}
                </label>
                <input
                  data-testid="vault-set-idle-lock-input"
                  type="number"
                  min={0}
                  value={idleLockSecs}
                  onChange={(e) => setIdleLockSecs(e.target.value)}
                  className="w-full rounded-lg border border-slate-200 px-3 py-1.5 font-mono text-xs"
                />
              </div>

              {error && (
                <div
                  data-testid="vault-modal-error"
                  className="rounded-lg border border-rose-200 bg-rose-50 px-3 py-2 font-mono text-[11px] text-rose-800"
                >
                  {error}
                </div>
              )}

              <div className="flex flex-wrap items-center justify-between gap-2 pt-2">
                {vaultStatus?.master_password_configured && (
                  <button
                    type="button"
                    data-testid="vault-switch-unlock-mode-btn"
                    disabled={busy}
                    onClick={() => {
                      setMode("unlock");
                      setError(null);
                    }}
                    className="text-[11px] font-medium text-slate-600 underline hover:text-slate-900"
                  >
                    {t("vaultUnlockBtn")}
                  </button>
                )}
                <div className="ml-auto flex items-center gap-2">
                  <button
                    type="button"
                    disabled={busy}
                    onClick={onClose}
                    className="rounded-lg border border-slate-200 bg-white px-3.5 py-2 font-medium text-slate-700 hover:bg-slate-50"
                  >
                    {t("cancelBtn")}
                  </button>
                  <button
                    type="submit"
                    data-testid="vault-set-password-submit-btn"
                    disabled={busy || !newPassphrase.trim() || !confirmPassphrase}
                    className="inline-flex items-center gap-1.5 rounded-lg bg-slate-900 px-4 py-2 font-semibold text-white hover:bg-slate-800 disabled:opacity-50"
                  >
                    <KeyRound className="h-3.5 w-3.5" />
                    <span>{t("vaultSetPasswordBtn")}</span>
                  </button>
                </div>
              </div>
            </form>
          )}
        </div>
      </div>

      <ConfirmL3Modal
        open={confirmL3Open}
        title={t("vaultSetPasswordTitle")}
        description={t("vaultSetPasswordDesc")}
        targetSummary={`backend=profile_file_vault · idle_lock_secs=${parsedIdleSecs}`}
        confirmLabel={t("vaultSetPasswordBtn")}
        busy={busy}
        onCancel={() => setConfirmL3Open(false)}
        onConfirm={() => void handleConfirmSetPassword()}
      />
    </>
  );
}
