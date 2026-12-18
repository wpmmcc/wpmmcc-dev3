export function normalizeGitHubRepository(input: string): string | null {
  const match = /^https:\/\/github\.com\/([a-z0-9-]+)\/([a-z0-9_.-]+)\/?$/i.exec(input.trim());
  if (!match) return null;
  const [, owner, repository] = match;
  const name = repository.replace(/\.git$/i, "");
  if (!name || name === "." || name === "..") return null;
  return `https://github.com/${owner}/${name}.git`;
}
