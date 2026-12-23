# Signet: huisstijl

**Signet — DMARC monitoring & enforcement.** Een signet is een zegelring: het zegel bewijst
wie de afzender is. Het beeldmerk is een **lakafdruk**: een onregelmatige lakklodder met een
ingedrukte rand en een S.

## Logo

| Bestand (`frontend/public/`) | Gebruik |
|---|---|
| `logo.svg` / `logo-on-dark.svg` | Beeldmerk op een lichte / donkere achtergrond |
| `logo-wordmark(-on-dark).svg` | Beeldmerk met de naam: zijbalk, kopteksten |
| `logo-lockup(-on-dark).svg` | Met de ondertitel: loginpagina, documenten, presentaties |
| `logo-mono.svg` | Eén kleur (`currentColor`), voor print, stempels en watermerken |
| `favicon.svg`, `favicon-32.png`, `apple-touch-icon.png`, `icon-192/512.png` | Browser en telefoon |

- **Minimale maat:** het beeldmerk 16 px; het woordmerk 20 px hoog.
- **Vrije ruimte:** rondom minimaal een kwart van de hoogte van het beeldmerk.
- **Niet doen:**
  - de lakvorm vervormen, draaien of van schaduw voorzien;
  - de S vervangen door andere tekst;
  - het logo op een drukke foto zetten;
  - het lakrood vervangen door een andere kleur (de eenkleurige versie mag wel).
- **Woordmerk:** "Signet" in Manrope ExtraBold, omgezet naar paden (SIL Open Font
  License 1.1). In de app is het dezelfde vorm, zonder externe fonts.
- **Opnieuw maken:** `python3 frontend/scripts/brand/build_svgs.py` maakt de SVG's (en
  `src/brandMark.ts`), en `node frontend/scripts/brand/render-icons.mjs` maakt de PNG's.

## Kleuren

Merkkleuren zijn er **alleen voor het logo en merkmomenten** (loginpagina, mailkop).
**Nooit** gebruiken voor knoppen, links of status. Interactie is blauw, en status heeft eigen
kleuren, steeds met een icoon en tekst.

| Token | Licht | Donker | Gebruik |
|---|---|---|---|
| `--brand-wax` | `#a8231c` | `#e0483d` | Lakvorm van het logo |
| `--brand-emboss` | `#fde3dc` | `#fff1ed` | Rand en S in het logo |
| `--brand-ink` | `#8c1d17` | `#ffa094` | Tekst in merkkleur |
| `--brand-tint` | `#fbebe8` | `#2a1714` | Rustig merkvlak |
| `--accent` | `#2370cd` | `#2370cd` | Knoppen (witte tekst) |
| `--link` | `#1b64be` | `#6aabf1` | Links |
| `--good` / `--warning` / `--serious` / `--critical` | vaste waarden | vaste waarden | Alleen voor status, met `-ink` en `--tint-*` voor tekst en vlak |

**Contrast:** alle combinaties van tekst, status en merk halen WCAG AA (minimaal 4,5:1 voor
tekst en 3:1 voor beeld), in licht en donker. Controle:

```bash
node frontend/scripts/check-contrast.mjs
```

## Typografie

- Interface: de systeemletter (`--font-sans`), code `--font-mono`. Er worden geen
  webfonts geladen, vanwege de strikte CSP.
- Maten: `--fs-xs` 12, `--fs-sm` 13, `--fs-base` 14, `--fs-md` 15, `--fs-lg` 20 en
  `--fs-xl` 26 px. Niets kleiner dan 12 px.
- Toon: kort en zakelijk, in het Engels in de interface en in het Nederlands in de
  documentatie. Schrijf "Signet", niet "SIGNET" of "signet".
