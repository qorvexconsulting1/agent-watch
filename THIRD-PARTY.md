# Third-party parts

Every build collects the full licence texts of what it ships into THIRD-PARTY-LICENCES.txt, inside the app folder. One of them, ldap3, comes with mitmproxy under the LGPL licence. It is unchanged, and its source is at https://github.com/cannatag/ldap3.

- [mitmproxy](https://github.com/mitmproxy/mitmproxy), MIT licence. Used by traffic_reader.py to read one app's traffic when the user turns that on. The packaged app includes it and the libraries it needs.
- [LiteLLM price list](https://github.com/BerriAI/litellm), MIT licence. prices.json is a cut-down copy, dated inside the file.
- [pywebview](https://github.com/r0x0r/pywebview), BSD licence. Opens the app window.
