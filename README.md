# Reflected XSS Scanner (Python)

A lightweight Python-based reflected XSS scanner built for testing vulnerable frontend pages.  
Designed as part of a 48-hour assignment to demonstrate payload generation, context-based scanning, and simple reflection detection.

---

## 🔥 Features

- Sends automated **GET & POST** requests  
- Tests **4 reflection contexts**:
  - `text` (HTML text nodes)
  - `attr` (attribute values)
  - `attrname` (attribute names)
  - `js` (JavaScript string contexts)
- Simple `PayloadBuilder` class that chooses payloads based on context
- Reflection detection using **substring matching**
- Clean terminal output + **HTML report** (`xss_report.html`)
- Designed to test intentionally vulnerable pages (like a Django template)

---

## 🧩 Assumptions

- The target page reflects input directly into HTML (without escaping), e.g.:

  ```html
  <p>{{ q|safe }}</p>
  <img alt="{{ q|safe }}">
  <div {{ q|safe }}="value">
  <script>var x = "{{ q|safe }}";</script>
