import { useState } from "react";
import { useI18n } from "../i18n";
import { Button, Field, Panel, PanelHeader } from "../shell/primitives";
import { normalizeGitHubRepository } from "../utils/githubRepository";

export default function OpenSourceProjectsView({
  onUseRepository,
}: {
  onUseRepository: (url: string) => void;
}) {
  const { t } = useI18n();
  const [repository, setRepository] = useState("");
  const [invalid, setInvalid] = useState(false);

  return (
    <div className="mx-auto max-w-6xl">
      <Panel>
        <PanelHeader title={t("templatesSectionOpenSource")} desc={t("templatesOpenSourceDesc")} />
        <form className="space-y-3 p-4" onSubmit={(event) => {
          event.preventDefault();
          const url = normalizeGitHubRepository(repository);
          if (!url) {
            setInvalid(true);
            return;
          }
          onUseRepository(url);
        }}>
          <Field label={t("wizardGitUrl")}>
            <input
              aria-label={t("wizardGitUrl")}
              aria-invalid={invalid}
              aria-describedby={invalid ? "opensource-repo-error" : undefined}
              type="text"
              inputMode="url"
              autoComplete="off"
              value={repository}
              onChange={(event) => {
                setRepository(event.target.value);
                setInvalid(false);
              }}
              placeholder="https://github.com/owner/repo"
              className="w-full rounded-lg border border-ink-200 px-3 py-2 text-sm"
            />
          </Field>
          {invalid && (
            <p id="opensource-repo-error" role="alert" className="text-sm text-red-700">
              {t("templatesOpenSourceInvalid")}
            </p>
          )}
          <Button type="submit" disabled={!repository.trim()}>
            {t("templatesOpenSourceContinue")}
          </Button>
        </form>
      </Panel>
    </div>
  );
}
