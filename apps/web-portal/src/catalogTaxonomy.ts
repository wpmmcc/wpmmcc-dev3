import taxonomy from "../../../docs/catalog-standard/taxonomy.json" with { type: "json" };

/** The same dictionary the server validates release requests against. */
export const CATALOG_TAXONOMY = taxonomy;

const TAG_LABELS = new Map(taxonomy.tags.map((t) => [t.id, t.label]));

/** Splits a stored comma-separated tag list into display labels; unknown ids stay as they are. */
export function catalogTagLabels(tags: string | undefined): string[] {
  return (tags ?? "")
    .split(",")
    .map((t) => t.trim())
    .filter(Boolean)
    .map((t) => TAG_LABELS.get(t) ?? t);
}
