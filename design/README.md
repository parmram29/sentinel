# Kanaima design

Working files for the Kanaima identity and the SIEM centre.

| File | What it is |
| --- | --- |
| `Main.dc.html` | The SIEM watch floor - live `guard_event` stream |
| `Triage.dc.html` | Findings triage, worst first, with scanner corroboration |
| `Mark.dc.html` | The shield-and-jaguar mark, its scale test, and the palette |
| `canvas.json` | Layout of the three artboards |
| `kanaima-siem.html` | The assembled canvas. **Generated** - never edit by hand |

Edit the `.dc.html` files, re-seed, republish. Editing the assembled file
directly is the one thing that does not survive the next regeneration.

## The direction, in short

**Sentinel is the platform. Kanaima is the intelligence inside it.**

Kanaimà is the shape-shifting hunter of Guyanese Amerindian tradition, which
takes the form of a jaguar. A tool that watches without stopping has no better
name available to it.

### Palette

Deliberately NOT the `zinc-950` + `emerald-500` the app currently uses - that
is Tailwind's default pairing and it is what every generated dashboard on the
internet looks like.

| Token | Value | Where |
| --- | --- | --- |
| night | `#0B0A09` | page ground. Warm near-black, not blue-black |
| surface | `#1C1917` | raised panels |
| border | `#2A2724` | every rule and edge |
| bone | `#F5F1EA` | primary text |
| ash | `#A39C92` | secondary text |
| muted | `#8C857B` | labels and metadata |
| eyeshine | `#E8A33D` | the accent, and the jaguar's eyes |

Severity, worst to least: `#E2483A` `#E8913D` `#D4B95F` `#7E9E86` `#6B7B8C`.

**Amber appears nowhere except attention and the eyes.** Everything else is
bone and ash, which is what makes it mean something when it shows up.

### Type

- **Instrument Serif** - headings and figures
- **Archivo** - interface text
- **JetBrains Mono** - data, addresses, timestamps, code

An editorial serif in a security tool is the deliberate departure. Nearly
every SIEM is monospace throughout, which is exactly why they are hard to tell
apart. Mono on data reads as precision; mono on prose reads as costume.

### The mark

A melanistic jaguar in the shield, carrying **ghost rosettes** - a black
jaguar's markings are still there, showing only when the light catches them.
Rendered barely above the ground colour on purpose.

It degrades in stages: 64px keeps rosettes and muzzle, 32px keeps skull and
ears, 16px keeps shield, skull and eyes. That last one is what a browser tab
gets.

Vector rather than a photograph, and not as a compromise: a photograph cannot
be a favicon, cannot sit inside a shield outline, and cannot hold up at 16px.

## Contrast

Checked against WCAG AA, because claiming accessibility and not measuring it
is worse than not claiming it. Two failures were found and fixed:

- muted labels were `#6B655D` at **3.43:1** - below the 4.5:1 floor for normal
  text. Now `#8C857B` at **5.42:1**.
- code line numbers were `#4A4038` at **1.93:1**. Now `#7A6F65` at **3.99:1**,
  which clears the 3:1 bar for non-essential graphical elements; the code they
  index passes AA for normal text.

Every severity colour clears 4.5:1 on the ground.

## Not yet decided

- Whether the SIEM's top band survives contact with a real 1,200-event hour
- Whether the serif holds up at small sizes on a low-DPI display
- A photographic hero image, if the project ever gets a landing page. That is
  a separate asset from the mark and should stay separate.
