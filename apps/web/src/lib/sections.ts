export interface Section {
  slug: string;
  label: string;
  href: string;
}

const defs: ReadonlyArray<readonly [string, string]> = [
  ["", "Overview"],
  ["projects", "Projects"],
  ["assets", "Assets"],
  ["scan-center", "Scan Center"],
  ["scan-history", "Scan History"],
  ["vulnerabilities", "Vulnerabilities"],
  ["attack-surface", "Attack Surface"],
  ["auth-profiles", "Authentication Profiles"],
  ["log-intelligence", "Log Intelligence"],
  ["security-events", "Security Events"],
  ["incidents", "Incidents"],
  ["ai-analyst", "AI Security Analyst"],
  ["reports", "Reports"],
  ["remediation", "Remediation"],
  ["settings", "Settings"],
];

export const SECTIONS: readonly Section[] = defs.map(([slug, label]) => ({
  slug,
  label,
  href: slug === "" ? "/" : `/${slug}`,
}));

export function sectionBySlug(slug: string): Section {
  const s = SECTIONS.find((x) => x.slug === slug);
  if (!s) throw new Error(`Unknown section: ${slug}`);
  return s;
}
