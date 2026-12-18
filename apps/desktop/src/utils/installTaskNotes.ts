const INSTALL_TASK_PREFIX = "[wpmmcc:install-task]\n";

export function installTaskNote(lines: readonly string[]): string {
  return INSTALL_TASK_PREFIX + lines.join("\n");
}

export function isInstallTask(note: string | null): boolean {
  return note?.startsWith(INSTALL_TASK_PREFIX) ?? false;
}

export function visibleBoardNote(note: string): string {
  return isInstallTask(note) ? note.slice(INSTALL_TASK_PREFIX.length) : note;
}
