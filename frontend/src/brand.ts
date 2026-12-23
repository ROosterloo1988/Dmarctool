// Product name and tagline: the one place in the frontend (backend: backend/dmarc/branding.py).
export const BRAND = {
  name: "Signet",
  tagline: "DMARC monitoring & enforcement",
} as const;

export function pageTitle(page?: string): string {
  return page ? `${page} · ${BRAND.name}` : `${BRAND.name} – ${BRAND.tagline}`;
}
