# Arbella OS brand

Masters for the Arbella OS look (design `docs/specs/2026-11-04-visual-identity-design.md`). The rendered files live in
`image/mkosi.extra` and are committed; the image build does not render anything.

| Master | Renders to |
|---|---|
| `logo.svg` | `usr/share/icons/hicolor/<N>x<N>/apps/os-logo.png` (16 to 512) and `scalable/apps/os-logo.svg` |
| `logo.svg` at 72 px | `usr/share/pixmaps/ubuntu-logo-text.svg` and `ubuntu-logo-text-dark.svg`: Ubuntu's Settings shows these on the About page, not os-release `LOGO` |
| `logo-symbolic.svg` | `usr/share/icons/hicolor/symbolic/apps/os-logo-symbolic.svg` |
| `wordmark.py` + `fonts/` | `usr/share/arbella-os/brand/wordmark-light.svg` (outlines; devices need no font) |
| `wallpaper.html` | `usr/share/backgrounds/arbella-os/os-{day,night}.jpg` (3840x2400) |

Re-render after changing a master:

```bash
pip install pillow fonttools   # once
bash image/brand/render.sh     # needs Chrome or Chromium; CHROME=<path> to choose
```

`render.sh` fails when a wallpaper shows banding (`banding.py`). `image/tests/check-tree.sh` item 51 checks the outputs.

The logo, for whoever changes it: the Arbella mark itself, a ship whose hull is an open book, with a guiding star; Arbella OS
has no mark of its own (2026-12-22). It is flat: navy `#0D2240` and white, no gradient and no glow. The geometry is copied
from the Arbella brand master and is never redrawn here; when the master changes, copy it again. The wallpaper is a picture of its own: the light
rising between the hills, with rings spreading out from it. The look itself carries no religious symbol, so every school can
use it.

Plus Jakarta Sans is licensed under the SIL Open Font License 1.1 (`fonts/OFL.txt`).

## The product name

The product is called Arbella OS (task 28, 2026-12-15; it replaced the earlier plan of a build-time brand config).
Everything a person sees says Arbella OS: os-release `NAME`/`PRETTY_NAME`, the wordmark, session, wallpaper and
extension names, notification titles, installer, first-run and Ventoy text, the firmware boot entry of a new install,
the downloads (`ArbellaOS-installer_*`, `ArbellaOS-ventoy_*`, the `ArbellaOS` Ventoy folder) and the command line
`arbella-os`. `image/tests/check-tree.sh` item 86 fails when the old name reaches such a place.

"Arbella OS" stays as the internal code name wherever machines in the field depend on it, and is never renamed:
`ImageId`, partition labels and update file names (`ArbellaOS_<v>`, `ArbellaOS-root`), `EFI/ArbellaOS/` on the ESP,
`DesktopNames`, unit, directory and package names, the protocol, and key material (the MOK certificate CN
"MastersOS Secure Boot 2026", key names).
