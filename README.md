# 🛡️ Applocker Policy Parser

A Python-based tool to parse Windows Applocker policy `.xml` files and convert them into clean, navigable `.html` reports. Designed for penetration testers, system administrators, and security analysts who want quick visibility into Applocker rulesets.

---

## 🔍 Features

* ✅ Parses Applocker XML policies (`.xml`)
* 🧩 Supports all rule collections:
  * Executable
  * Windows Installer
  * Script
  * DLL
  * Packaged Apps
* 📄 Generates formatted HTML for easy viewing
* 📌 Highlights enforcement modes, rule conditions, and user scopes
* 🔍 Simple command-line interface, no external dependencies

---

## 📦 Requirements

* Python 3.6+

---

## 🚀 Usage

```bash
python3 applocker_parser.py [options] <input_file>
```

### Positional Argument

| Argument     | Description                      |
| ------------ | -------------------------------- |
| `input_file` | Path to the AppLocker XML policy |

### Optional Arguments

| Flag             | Description                                                           | Default                   |
| ---------------- | --------------------------------------------------------------------- | ------------------------- |
| `-o`, `--output` | Output HTML file                                                      | `applocker_report.html`   |
| `-t`, `--title`  | Custom report title                                                   | `AppLocker Policy Report` |
| `--template`     | Path to a custom HTML template (with placeholders like `{{ title }}`) | `applocker_template.html` |
| `--version`      | Show tool version and exit                                            | `AppLocker Parser 2.0`    |

---

## 🧪 Examples

### Basic usage

```bash
python3 applocker_parser.py corp_applocker.xml
```

### Custom output file and report title

```bash
python3 applocker_parser.py -o corp_report.html -t "Corporate AppLocker Policy" corp_applocker.xml
```

### Using a custom HTML template

```bash
python3 applocker_parser.py --template custom_template.html corp_applocker.xml
```

---

## 🎨 HTML Template Tokens

When using a custom HTML template, you can include the following placeholders:

* `{{ title }}`
* `{{ timestamp }}`
* `{{ total_rules }}`
* `{{ allow_rules }}`
* `{{ deny_rules }}`
* `{{ rules_json }}`
* `{{ enforcement.Exe }}`
* `{{ enforcement.Msi }}`
* `{{ enforcement.Script }}`
* `{{ enforcement.Dll }}`

These will be automatically replaced during report generation.

---

## 📄 Output

The generated HTML report includes:

* Overview of all rule collections
* Rule metadata: name, user/group, action (Allow/Deny), and conditions
* Expandable rule details for easy reading
* Timestamped header for reporting purposes

---

## 🔒 Risk Indicator

* Rules allowing access for `S-1-1-0` (Everyone) are flagged with `🔍 INVESTIGATE` in the HTML output for easy auditing.
* Rules that are set to `DENY` are flagged with `✅ SAFE` in the HTML output.
* All other Rules are flagged with `⚠️ NEUTRAL` in the HTML output.

---

## 📁 Sample

Example input:

```xml
<AppLockerPolicy Version="1">
  <RuleCollection Type="Exe" EnforcementMode="AuditOnly">
    <FilePathRule Id="..." Name="Allow C:\Temp" UserOrGroupSid="S-1-1-0" Action="Allow">
      <Conditions>
        <FilePathCondition Path="C:\Temp\*" />
      </Conditions>
    </FilePathRule>
  </RuleCollection>
</AppLockerPolicy>
```

Will be rendered in HTML as a structured, readable rule block.

## 👨‍💻 Contributing

Contributions and improvements welcome! Open an issue or PR if you have enhancements or bug fixes.

---

## 👤 Author

Developed by [Brent Zaltsman / @AfricanHipp0](https://github.com/AfricanHipp0)

---


