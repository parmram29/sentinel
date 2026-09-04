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

## Revision, after the first pass was rejected

The first version used an editorial serif and a jaguar carrying rosettes,
muzzle and whiskers. Both were wrong: the serif read soft where it needed to
read severe, and the detail made the mark fussy.

What replaced it, and what rendering it in a browser caught:

1. **The mark did not render at all.** Black head, black shield - the
   silhouette had no edge and only the eyes appeared. Pure black on pure black
   is invisible; it now carries a rim light from above, which is how a black
   animal reads in any real photograph.
2. **Then it read as a house cat.** Tall pointed ears, narrow skull. A
   jaguar's head is BROADER THAN IT IS TALL with small rounded ears set low
   and wide - and with no interior detail the proportions are the only thing
   carrying the species. Two further passes.
3. **The SIEM had 350px of dead space** below the last row.
4. **The sparkline was too faint to read.**

None of those were visible from the source. Rendering it is what found them.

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
| black | `#000000` | page ground |
| surface | `#121110` | raised panels |
| border | `#262320` | every rule and edge |
| bone | `#F5F1EA` | primary text |
| ash | `#A39C92` | secondary text |
| muted | `#8C857B` | labels and metadata |
| eyeshine | `#FFC24D` | the accent, and the jaguar's eyes |

Severity, worst to least: `#E2483A` `#E8913D` `#D4B95F` `#7E9E86` `#6B7B8C`.

**Amber appears nowhere except attention and the eyes.** Everything else is
bone and ash, which is what makes it mean something when it shows up.

### Type

- **Archivo Black** - the wordmark, headings and figures. Uppercase, tight
  tracking. Heavy and blunt, like the animal.
- **Archivo** - interface text, same family so the system stays coherent
- **JetBrains Mono** - data, addresses, timestamps, code

Two families rather than three. Mono stays on data, where it reads as
precision; on prose it reads as costume, which is why every all-mono security
tool looks like every other one.

### The mark

A black jaguar in the shield, matching the reference: the face **emerges from
darkness** rather than being drawn on it.

**There is no outline anywhere.** Light falls from above, the brow catches it,
and the jaw falls away to pure black. The eyes are the only real light source
in the entire interface, with a little of their own glow spilling onto the
muzzle.

Three earlier attempts and what each got wrong:

1. **Rim-lit outline.** Read as a drawing of a cat, not a cat in the dark.
2. **Broad radial glow.** Read as fog - a soft blob with no form in it.
3. **Directional falloff.** Correct. A head is legible because light has a
   direction, and a purely radial glow has none.

At 16px the head is gone entirely and what survives is the shield and two
eyes. That is the honest floor, and it is still recognisable - which is also
what the reference does at small sizes.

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
