# Localization validation

Run `npm run i18n:validate` before delivery. The validator checks exact key parity across English, Modern Standard Arabic, and Egyptian Arabic; non-empty values; identical placeholder sets; all six plural categories; and every static `data-i18n` hook in the UI.

The runtime translator throws on a missing key instead of displaying a raw key or silently falling back to another language. Locale selection is `en`, `ar`, or `ar_EG`; Arabic locales use RTL and English uses LTR.
