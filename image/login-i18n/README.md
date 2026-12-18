# Login screen text

`os-login.pot` lists the login screen's own strings (`os-login@arbellalabs.com/strings.js`); English is the source and the fallback. One `<language>.po` per language pack in `mkosi.conf`, machine-translated in one pass, no human review (design 2026-11-01). `zh-hans` is `zh_CN.po`, `zh-hant` is `zh_TW.po`. `mkosi.build` compiles them into the extension's `locale/`. `check-tree.sh` rule 50 requires every msgid in every catalogue with the same `%s`.

System notices outside the login screen (desktop notifications and dialogs from the system scripts and agent) have their own domain, `os-system`, in `../system-i18n/` with the same language set.
