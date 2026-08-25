# VW Transformation Blueprint — "Smarter Than Layoffs"

A neutral, evidence-based alternative to Volkswagen's July 2026 restructuring plan
(reported ~100,000 job cuts and four German plant closures: Hanover, Emden, Zwickau,
Audi Neckarsulm) — designed to be usable by **both** sides of the negotiation:
VW management and IG Metall / works council.

**Thesis:** VW can close its cost gap by combining its own technology, AI/GPU compute,
public transition instruments, and the domain knowledge of its own workforce —
converting plants instead of closing them, cutting cost-per-car instead of people —
with concrete deadlines keyed to the real negotiation calendar.

## The solution

**[docs/BLUEPRINT.md](docs/BLUEPRINT.md)** — the full proposal: the standoff in numbers,
the deal skeleton, four pillars (convert don't close · AI inside · the workforce engine ·
people power), the honest job math, and a timeline keyed to real contractual and
statutory deadlines.

| Path | What it is |
|---|---|
| `docs/BLUEPRINT.md` | **The blueprint — start here** |
| `research/` | Evidence base — one file per question, every figure with a source URL and verification vote |
| `vw-transformation-blueprint.html` | Source of the bilingual (EN/DE) web page presenting the blueprint |

## Unrelated: `awg-chain/`

`awg-chain/` is a separate, self-contained Go module that has nothing to do with
the blueprint above. It implements cascaded (multi-hop) AmneziaWG tunnels on top
of [`amneziawg-go`](https://github.com/amnezia-vpn/amneziawg-go). It lives here
only because this was the repository available when it was written; it is meant
to be moved into a fork of `amneziawg-go`, or published on its own. See
[`awg-chain/README.md`](awg-chain/README.md).

## Language

Deliverable is bilingual: English and German (negotiation-grade vocabulary —
Standortsicherung, Beschäftigungssicherung, Transformationsgesellschaft).

## Method: both chairs

Every proposal in the blueprint is written twice before it ships — once as VW
management would attack it ("does this actually close the cost gap?") and once
as the works council would attack it ("does this actually protect real people?").
Only proposals that survive both chairs stay in.

## License & authorship

MIT License — see [LICENSE](LICENSE). Free to use, adapt, and redistribute:
this blueprint is meant to be picked up, torn apart, and improved by anyone
at the table.

Authored by **Novid**, co-developed with **Claude Fable 5 (Anthropic)** —
research, drafting, and verification were done in collaboration; errors that
survived verification are ours jointly.
