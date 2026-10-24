# AI Access Report

A plain-English inventory of the AI tools on a Mac: what is installed, what each tool can do, and why people typically have it. It is meant to make things visible, not to raise alarms.

The scan only reads. It changes nothing, installs nothing and sends nothing off the machine. Secrets are never printed; only whether they exist.

## Run it

**Non-technical:** double-click `Run AI Access Report.command`. If macOS blocks it the first time, right-click it, choose **Open**, then **Open** again. The report opens in your browser and is saved to your Desktop as an `.html` file (plus a `.json` copy).

**Terminal:**

```bash
python3 ai_access_report.py
```

Options: `--out DIR` (where to save), `--no-open`, `--yes` (skip the Press Return prompt).

Needs macOS and Python 3, which comes with Apple's Command Line Tools (macOS offers to install them if missing). No other packages are required.

## What the report covers

- **AI tools** found (apps, command-line tools, editor extensions), each with what it is, why people have it, what it can do, how you stay in control, and how to remove it
- **Abilities** grouped by capability (read files, run commands, browse the web, use accounts, see the screen, and so on)
- **Connected services** (Slack, GitHub, Gmail and similar) with sign-in status where it is visible
- **Claude settings and folders**
- **macOS privacy permissions** granted to AI tools
- **Background items** and local connections opened by AI tools
- **Sign-ins and keys** stored on the Mac (existence only)

For the privacy-permissions section, run it from a Terminal that has **Full Disk Access** (System Settings > Privacy & Security > Full Disk Access). Without it the report still works and says that section is incomplete.

## Adding or fixing descriptions

All plain-English wording lives in `catalog.json`, so it can be edited without touching code:

- `tools`: how to detect a tool (`match`) and how to describe it
- `connectors`: descriptions keyed by a lowercase name fragment (for example `slack`)
- `privacy_services`: macOS permission names mapped to plain language
- `capabilities`: the ability labels used throughout

Anything the scan finds that is not in the catalog is still listed, with a note that no description exists yet.

## Limits

The report cannot see AI tools that are not in the catalog, AI used only in a website, browser extensions, or whether you are currently signed in to a connector.
