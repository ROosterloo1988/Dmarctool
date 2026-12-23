import { BRAND } from "../brand";
import { NAME_BOX, NAME_PATH, S_PATH, WAX_PATH } from "../brandMark";

// The wax seal mark, coloured by the theme's --brand-wax / --brand-emboss.
export function LogoMark({ size = 28, title }: { size?: number; title?: string }) {
  return (
    <svg width={size} height={size} viewBox="0 0 64 64" role={title ? "img" : undefined} aria-hidden={title ? undefined : true}
         aria-label={title} focusable="false" style={{ flex: "none" }}>
      <path d={WAX_PATH} fill="var(--brand-wax)" />
      <circle cx="32" cy="32" r="19.5" fill="none" stroke="var(--brand-emboss)" strokeWidth="2.6" />
      <path d={S_PATH} fill="none" stroke="var(--brand-emboss)" strokeWidth="4.4" strokeLinecap="round" strokeLinejoin="round" />
    </svg>
  );
}

// The name as the same outline as the logo files, so it looks identical everywhere (no web font needed).
export function NameMark({ height }: { height: number }) {
  const width = (height * NAME_BOX.width) / NAME_BOX.height;
  return (
    <svg className="wordmark-name" width={width} height={height}
         viewBox={`${NAME_BOX.x} ${NAME_BOX.y} ${NAME_BOX.width} ${NAME_BOX.height}`} role="img" aria-label={BRAND.name}>
      <path d={NAME_PATH} fill="currentColor" />
    </svg>
  );
}

export function Wordmark({ size = 28, tagline = false }: { size?: number; tagline?: boolean }) {
  return (
    <span className="wordmark">
      <LogoMark size={size} />
      <span className="wordmark-text">
        <NameMark height={Math.round(size * (tagline ? 0.62 : 0.7))} />
        {tagline && <span className="wordmark-tagline">{BRAND.tagline}</span>}
      </span>
    </span>
  );
}
