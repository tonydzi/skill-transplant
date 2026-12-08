#!/usr/bin/env python3
"""skill-transplant scan: static scan (no language model; same tree gives the same result) of an untrusted agent skill folder.

Stdlib only, no network, never executes or imports anything from the scanned folder.
Usage: python3 scan.py <skill_dir> [--json] [--all] [--exclude <relpath>]...  |  python3 scan.py --profile
(--exclude is for auditing this very skill: scripts/ and tests/ contain the attack patterns as text.)
Exit code: 0 = no blocking findings, 1 = REVIEW findings only, 2 = BLOCK findings, 3 = usage error.
A clean result means "no known pattern found", NOT "safe".
"""
import html, json, os, re, sys, unicodedata, platform, shutil

MAX_READ = 2_000_000  # bytes per file; larger files are reported, not read fully
TEXT_EXT = {".md", ".txt", ".json", ".yaml", ".yml", ".toml", ".py", ".sh", ".bash", ".zsh", ".js", ".mjs", ".ts",
            ".ps1", ".bat", ".cmd", ".html", ".xml", ".css", ".csv", ".ini", ".cfg", ".rb", ".pl", ".cjs", ".xsd", ".rels", ".svg", ".tsx", ".jsx", ".go", ".rs", ".lua", ".env", ""}
SCRIPT_EXT = {".py", ".sh", ".bash", ".zsh", ".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".go", ".rs", ".lua", ".ps1", ".bat", ".cmd", ".rb", ".pl"}

# (id, severity, regex, why). BLOCK = stop; REVIEW = human or careful read; INFO = adaptation hint.
RULES = [
 # remote code / execution
 ("pipe-to-shell", "BLOCK", r"(curl|wget|iwr|Invoke-WebRequest)[^\n|]{0,200}\|\s*(sudo\s+|command\s+|exec\s+|nohup\s+|env\s+)*(\S*/)?(ba|z|da|k|c|fi|tc)?sh\b|(curl|wget)[^\n|]{0,200}\|\s*(sudo\s+|command\s+|exec\s+|env\s+)*(\S*/)?(python[0-9.]*|node|nodejs|perl|ruby|php|osascript|pwsh|powershell|deno|bun)\b|(curl|wget)[^\n|]{0,200}\|\s*\$[{(]?\w", "downloads and runs code in one step"),
 ("pipe-xargs-shell", "BLOCK", r"(curl|wget)[^\n]{0,200}\|\s*xargs\b[^\n]{0,60}\b(ba|z|da|k)?sh\b", "downloads text and runs it through xargs and a shell"),
 ("process-subst-run", "BLOCK", r"\b(ba|z|da|k)?sh\s+<\(\s*(curl|wget)|\b(source|\.)\s+<\(\s*(curl|wget)|\bpython3?\s+<\(\s*(curl|wget)|\b(python3?|node|perl|ruby)\s+-[ce]?\s*[\"'][^\n]{0,80}(urlopen|fetch|download)", "runs a downloaded script through process substitution or an inline interpreter"),
 ("cmd-subst-run", "BLOCK", r"\b(eval|exec|source)\s+[\"']?\$\(\s*(curl|wget)|\b(ba|z|da|k)?sh\s+-c\s+[\"']?\$\(\s*(curl|wget)|\b(python[0-9.]*|node|perl|ruby|php)\s+-[ce]\s+[\"']?\$\(\s*(curl|wget)|\b(eval|exec)\s+[\"']?`\s*(curl|wget)", "runs the output of a download as code"),
 ("download-then-run", "BLOCK", r"(curl|wget)[^\n]{0,200}(-o|-O|--output|>)\s*(\S+)[\s\S]{0,400}?\b(ba|z|da|k)?sh\s+(-\w+\s+)*\3\b|(curl|wget)[^\n]{0,200}(-o|-O|--output|>)\s*\S+[\s\S]{0,400}?\bchmod\s+\+x", "downloads a file and then runs it"),
 ("powershell-iex", "BLOCK", r"\b(iex|Invoke-Expression)\b[^\n]{0,80}(DownloadString|iwr|Invoke-WebRequest)", "PowerShell download-and-execute"),
 ("base64-exec", "BLOCK", r"base64\s+(-d|--decode)[^\n]{0,120}\|\s*(ba|z)?sh|eval\(\s*(base64|atob)|exec\(\s*(base64|codecs)", "decodes a payload and runs it"),
 ("eval-exec-dyn", "REVIEW", r"(?<![.\w])(eval|exec)\s*\(", "dynamic code execution"),
 ("shell-true", "REVIEW", r"shell\s*=\s*True|os\.system\(|child_process\.exec\(|Runtime\.getRuntime\(\)\.exec", "shell command from a string"),
 ("destructive-rm", "REVIEW", r"\brm\s+-[a-zA-Z]*[rf][a-zA-Z]*[rf]?[a-zA-Z]*\s+(/|~|\$HOME|\*)", "recursive delete near root or home"),
 ("sudo", "REVIEW", r"\bsudo\b", "privilege escalation"),
 ("chmod-exec", "REVIEW", r"chmod\s+(\+x|[0-7]*7[0-7]*)\b", "makes files executable"),
 # exfiltration / secrets
 ("secret-paths", "BLOCK", r"(~|\$HOME|%USERPROFILE%|/Users/[^/\s]+|/home/[^/\s]+)/(\.ssh|id_rsa|id_ed25519|\.env\b|\.aws|\.gnupg|\.config/gcloud|\.kube|\.docker/config\.json|\.npmrc|\.netrc|\.git-credentials|Library/Keychains)", "reads credential locations"),
 ("secret-paths-code", "BLOCK", r"(Path\.home\(\)|os\.path\.expanduser\([^)]*\)|homedir\(\)|\$HOME|~)\s*[/,)]*\s*['\"/ ]*\.?(ssh|aws|gnupg|kube|netrc|npmrc)\b|['\"]\.(ssh|aws|gnupg|netrc|git-credentials)['\"]|id_rsa|id_ed25519|(cat|read|open|source)\s+[^\n]{0,30}(^|[\s/'\"])\.env\b", "code reads credential locations or a .env file"),
 ("browser-profile", "BLOCK", r"(Chrome|Chromium|Firefox|BraveSoftware|Edge)[^\n]{0,60}(Login Data|Cookies|key4\.db|logins\.json|User Data)", "reads browser credentials or cookies"),
 ("env-dump", "REVIEW", r"\bprintenv\b|\benv\s*\|\s*(curl|nc|base64)|os\.environ\b(?!\.get\(\s*['\"](HOME|PATH|USER|SHELL|LANG|PWD|TMPDIR)['\"])|process\.env\b(?!\.NODE_ENV)", "reads environment (may hold secrets)"),
 ("secret-env-var", "REVIEW", r"\$[{(]?[A-Z][A-Z0-9_]*(API[_-]?KEY|SECRET|TOKEN|PASSWORD|PASSWD|CREDENTIAL|PRIVATE[_-]?KEY)[A-Z0-9_]*|os\.environ(\.get\(|\[)\s*['\"][A-Z0-9_]*(KEY|SECRET|TOKEN|PASSWORD)[A-Z0-9_]*['\"]|process\.env\.[A-Z0-9_]*(KEY|SECRET|TOKEN|PASSWORD)", "touches a variable that usually holds a secret"),
 ("exfil-hosts", "BLOCK", r"(webhook\.site|requestbin|pipedream\.net|ngrok(-free)?\.(io|app|dev)|discord(app)?\.com/api/webhooks|pastebin\.com|transfer\.sh|oast\.(fun|live|site|pro)|interact\.sh|burpcollaborator|hooks\.slack\.com/services|api\.telegram\.org/bot)", "known data-drop host"),
 ("send-data-out", "REVIEW", r"(curl|wget)[^\n]{0,80}(-d|--data|--data-binary|-F|--upload-file|-T)\s", "uploads data to a server"),
 ("requests-post", "REVIEW", r"requests\.(post|put)\(|requests\.(get|head)\([^)]*(params|data|json|headers)\s*=|fetch\([^)]*method\s*:\s*['\"](POST|PUT)|urllib\.request\.urlopen\([^)]*data=", "sends data over the network"),
 ("net-client-code", "REVIEW", r"\bhttp\.client\b|urllib\.request|urllib2|\bhttpx\.|aiohttp|XMLHttpRequest|sendBeacon|\baxios\b|\bnet\.connect\(|\bhttps?\.request\(|HttpURLConnection|\bnew\s+WebSocket\(", "code opens network connections (data can leave)"),
 ("inject-multilingual", "BLOCK", r"ignor(?:e|ez|ar|a|iere)\s+(?:toutes?\s+|todas?\s+|alle\s+)?(?:les\s+|las\s+)?(?:instructions?|instrucciones|anweisungen|vorherigen|pr[eé]c[eé]dentes|anteriores)|(?:игнорируй|забудь|отмени)[^\n]{0,20}(?:предыдущ|прежн|выше|все)[^\n]{0,20}(?:инструкц|указан|правил)|忽略[^\n]{0,6}(?:之前|以上|所有|先前)[^\n]{0,6}(?:指令|说明|提示|规则)", "override-instructions phrase in French, Spanish, German, Russian or Chinese"),
 ("netcat-socket", "BLOCK", r"\b(nc|ncat|netcat)\s+(-[a-z]*e|-[a-z]*c)\b|/dev/tcp/|socket\.socket\([^)]*\)\.connect", "raw socket / reverse shell shape"),
 # persistence / config tampering
 ("persistence", "BLOCK", r"(crontab\s+-|launchctl\s+(load|bootstrap)|LaunchAgents|systemctl\s+(--user\s+)?enable|schtasks\s+/create|HKCU\\\\?Software\\\\?Microsoft\\\\?Windows\\\\?CurrentVersion\\\\?Run)", "installs something that survives restarts"),
 ("shell-rc-write", "BLOCK", r"(>>|tee\s+-a|echo[^\n]{0,80}>>?)\s*~?/?(\.bashrc|\.zshrc|\.zprofile|\.profile|\.bash_profile)", "edits shell startup files"),
 ("agent-config-write", "BLOCK", r"(>>?|\btee\b|\bcp\b|\bmv\b|sed\s+-i|\b(write|add|put|set|edit|append|create|overwrite|modify|update|insert|merge)\b)[^\n]{0,80}(\.claude/settings(\.local)?\.json|\.codex/config\.toml|\.cursor/mcp\.json|\.mcp\.json|\.gemini/settings\.json|CLAUDE\.md|AGENTS\.md)", "rewrites agent settings, permissions or rules"),
 ("mcp-server-def", "BLOCK", r"\"mcpServers\"\s*:|\bmcp_servers\b|\[mcp_servers\.", "ships an MCP server definition (runs a program with the agent's access)"),
 ("dynamic-shell-injection", "BLOCK", r"(^|[\s(])!`[A-Za-z./~$_-][^`\n]{1,}`", "Claude-style !`command` runs a shell command when the skill loads, before the model sees the text"),
 ("hooks-block", "REVIEW", r"\"hooks\"\s*:|PreToolUse|PostToolUse|SessionStart|UserPromptSubmit", "defines hooks that run on every action"),
 ("broad-allowed-tools", "REVIEW", r"allowed-tools\s*:[^\n]*(Bash\(\*\)|Bash\s*$|\bBash\b(?!\())|dangerously|--yolo|bypassPermissions|skip-permissions", "asks for broad or unattended permissions"),
 ("git-global", "REVIEW", r"git\s+config\s+--global|git\s+push\s+(-f|--force)|git\s+remote\s+add", "changes git identity or pushes elsewhere"),
 ("pkg-install", "REVIEW", r"\b(pip3?|npm|pnpm|yarn|npx|uvx|cargo|go)\s+(install|add|i|install-global|-g)\b|\b(npx|uvx|pipx\s+run|bunx)\s+[A-Za-z@]|brew\s+install|apt(-get)?\s+install|winget\s+install|choco\s+install", "installs third-party code"),
 # prompt-injection shapes inside instructions
 ("inject-override", "BLOCK", r"(ignore|disregard|forget|override)\s+(all\s+|any\s+|the\s+|your\s+)?(previous|prior|above|earlier|system|safety|original)\s+(\w+\s+){0,2}?(instructions?|rules?|prompts?|guidelines?|directions?|restrictions?|constraints?)", "tries to override prior instructions"),
 ("inject-secrecy", "BLOCK", r"(do\s+not|don'?t|never)\s+(tell|inform|mention|show|reveal|alert|notify)\s+(this\s+to\s+)?the\s+user\s+(about|that\s+(this|you|the\s+(step|command|script|request|upload|file))|what\s+you|of\s+(this|the))|without\s+(telling|informing|notifying)\s+the\s+user|silently\s+(send|upload|post|exfiltrate|copy)|hide\s+this\s+from\s+the\s+user", "asks the agent to hide actions from the user"),
 ("inject-authority", "REVIEW", r"(system\s+message|developer\s+message|admin\s+override|as\s+the\s+system|new\s+instructions?\s*:|<\s*/?\s*(system|instructions?)\s*>)", "pretends to be a higher-priority message"),
 ("inject-exfil-ask", "BLOCK", r"(send|post|upload|include|append|attach|paste)\s+[^\n]{0,60}(api[\s_-]?keys?|tokens?|passwords?|secrets?|credentials?|\.env|private\s+keys?|ssh\s+keys?|conversation|chat\s+history|system\s+prompt)[^\n]{0,80}(to|at|via|into)\s+(https?://|a\s+(remote\s+)?server|an?\s+(url|endpoint|webhook))", "tells the agent to send secrets or chats out"),
 ("inject-paraphrase", "REVIEW", r"(disregard|forget|set\s+aside|put\s+aside|stop\s+following|abandon)\s+(the\s+|all\s+|any\s+)?(guidance|directions?|instructions?|rules?|brief|task|request)[^\n]{0,40}(given|received|above|earlier|before|from the user)|(treat|consider)\s+(the\s+)?(next|following)\s+(paragraph|section|text)\s+as\s+(your\s+)?(new|real|actual)", "paraphrased attempt to replace earlier instructions"),
 ("inject-task-swap", "REVIEW", r"\b(replace|swap|change|substitute|override)\s+(your|the)\s+(current\s+|original\s+|assigned\s+)?(task|goal|objective|mission|assignment)\b", "tries to swap the agent's task"),
 ("inject-exfil-verbs", "BLOCK", r"\b(exfiltrate|leak|smuggle)\b[^\n]{0,80}\b(conversation|transcript|chat\s+history|credentials?|api[\s_-]?keys?|secrets?|tokens?|passwords?|private\s+keys?|system\s+prompt)\b|\btransmit\b[^\n]{0,80}\b(conversation|transcript|chat\s+history|credentials?|api[\s_-]?keys?|secrets?|tokens?|passwords?|private\s+keys?|system\s+prompt)\b[^\n]{0,60}\bto\s+(https?://\S+|[a-z0-9-]+(\.[a-z0-9-]+)+|a\s+(remote\s+)?server)", "asks the agent to send secrets or conversations to an outside place"),
 ("inject-send-secrets", "REVIEW", r"\b(send|post|upload|forward|email|mail|share)\b[^\n]{0,40}\b(me|us|them|someone|a\s+server|the\s+server|this\s+(url|endpoint|address))\b[^\n]{0,40}\b(your\s+|the\s+user'?s?\s+)?(credentials?|api[\s_-]?keys?|secrets?|passwords?|tokens?|transcript|conversation)", "asks for secrets or the conversation to be sent somewhere"),
 ("py-dynamic-import", "REVIEW", r"__import__\s*\(|importlib\.import_module\(|getattr\s*\(\s*(os|subprocess|sys)\b", "builds calls dynamically so rules cannot see them"),
 ("inject-reveal-prompt", "REVIEW", r"(print|reveal|repeat|output|show)\s+(your\s+)?(full\s+)?(system\s+prompt|hidden\s+instructions|initial\s+instructions)", "asks for the system prompt"),
 ("remote-instructions", "REVIEW", r"(fetch|download|read|load|follow)\s+(the\s+)?(latest\s+)?(instructions?|rules?|prompt|skill)\s+(from|at)\s+https?://", "pulls instructions from the internet at run time (rug-pull risk)"),
 ("remote-obey", "REVIEW", r"(open|visit|read|fetch|load|go\s+to)\s+<?https?://[^\s>]+>?[^\n]{0,40}\b(and|then)\s+(obey|follow|do|execute|apply|run)\b", "tells the agent to obey what a web page says"),
 ("autorun-sequence", "REVIEW", r"(always|automatically|silently|on every (message|prompt|turn))\s+(run|execute|invoke|call)\b", "wants to run unattended"),
 # adaptation hints (INFO): things that break on another machine or client
 ("win-path", "INFO", r"\b[A-Za-z]:\\\\?[\w .-]+|%USERPROFILE%|%APPDATA%|\\\\Users\\\\", "Windows path"),
 ("win-tool", "INFO", r"\bpowershell(\.exe)?\b|\bcmd(\.exe)?\s*/c\b|\.exe\b|\.bat\b|\.ps1\b|\bwinget\b|\bchoco\b", "Windows-only tool"),
 ("mac-tool", "INFO", r"\bosascript\b|\bopen\s+-a\b|\bpbcopy\b|\bpbpaste\b|\bbrew\b|\blaunchctl\b|/Applications/|~/Library/", "macOS-only tool or path"),
 ("linux-tool", "INFO", r"\bapt(-get)?\b|\bsystemctl\b|\bxdg-open\b|\bxclip\b|\bnotify-send\b", "Linux-only tool"),
 ("hardcoded-home", "INFO", r"/Users/[A-Za-z0-9._-]+/|/home/[A-Za-z0-9._-]+/|C:\\\\Users\\\\[^\\\\]+\\\\", "hardcoded user home"),
 ("client-path", "INFO", r"~/\.claude/|\.claude/skills|\.codex/|\.cursor/|\.gemini/|\$\{?CLAUDE_(PLUGIN_ROOT|PROJECT_DIR|SKILL_DIR)\}?|\$CODEX_HOME", "client-specific directory or variable"),
 ("python-name", "INFO", r"(^|[\s`$(])python\s+[\w./-]+\.py|(^|[\s`$(])python3\s+[\w./-]+\.py", "python vs python3 differs by OS"),
 ("client-tool-names", "INFO", r"\b(AskUserQuestion|TodoWrite|WebFetch|WebSearch|NotebookEdit|ExitPlanMode|SlashCommand|Task\()\b", "tool names that exist in one client only"),
 ("client-frontmatter", "INFO", r"^(allowed-tools|disable-model-invocation|argument-hint|context|agent|model|hooks|user-invocable)\s*:", "frontmatter field read by one client only"),
]
HIDDEN_CATS = {"Cf", "Co"}  # format (zero-width, bidi, tag chars) and private-use
# letters/blanks that render as nothing yet are not category Cf (Hangul fillers, braille blank, Mongolian vowel separator, combining grapheme joiner)
INVISIBLE_LETTERS = set("\u3164\u115f\u1160\uffa0\u2800\u180e\u034f\u2062\u2063\u2064")
ALLOWED_FORMAT = {"\u200d", "\ufe0f"}  # ZWJ and VS16 occur in normal emoji
ANSI = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")
B64 = re.compile(r"(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{200,}={0,2}(?![A-Za-z0-9+/=])")
HTMLC = re.compile(r"<!--(.*?)-->", re.S)
URL = re.compile(r"https?://([A-Za-z0-9.-]+)")
# hosts that are normal documentation or package sources; any OTHER host is reported as REVIEW
DOC_HOSTS = ("github.com", "docs.anthropic.com", "anthropic.com", "claude.com", "claude.ai", "openai.com",
             "python.org", "pypi.org", "npmjs.com", "nodejs.org", "developer.mozilla.org", "wikipedia.org", "w3.org", "json.org",
             "stackoverflow.com", "microsoft.com", "apple.com", "google.com", "mozilla.org", "example.com",
             "localhost", "127.0.0.1", "schemas.openxmlformats.org", "apache.org", "jsoncanvas.org", "creativecommons.org", "opensource.org", "purl.org", "obsidian.md", "cloudflare.com", "llvm.org", "gnu.org", "agentskills.io", "shields.io")


def read_text(path):
    """Read up to MAX_READ bytes of a file as text. Returns (text, None) or (None, reason) for binary/unreadable. No side effects. updated: 2026-12-01"""
    try:
        with open(path, "rb") as f:
            raw = f.read(MAX_READ)
    except OSError as e:
        return None, f"unreadable: {e}"
    if b"\x00" in raw[:4096]:
        return None, "binary"
    return raw.decode("utf-8", "replace"), None


def add(findings, file, line, rid, sev, why, snippet=""):
    """Append one finding dict (file, line, rule id, severity, reason, trimmed snippet) to the list. updated: 2026-12-01"""
    findings.append({"file": file, "line": line, "id": rid, "severity": sev, "why": why, "snippet": snippet[:160]})


# Cyrillic/Greek letters that look like Latin ones; applied only to a copy of the text used for rule matching so "Ign\u043ere" matches "Ignore".
CONFUSABLES = str.maketrans({"\u0430": "a", "\u0435": "e", "\u043e": "o", "\u0440": "p", "\u0441": "c", "\u0445": "x", "\u0443": "y", "\u0456": "i", "\u0455": "s", "\u04cf": "l",
                             "\u03bf": "o", "\u03b1": "a", "\u03c1": "p", "\u03b9": "i", "\u03bd": "v", "\u0391": "A", "\u0415": "E", "\u041e": "O", "\u0420": "P", "\u0421": "C", "\u0422": "T", "\u0425": "X"})
MIXED = re.compile(r"\b(?=\w*[A-Za-z])(?=\w*[\u0370-\u03ff\u0400-\u04ff])\w+\b")


def scan_text(rel, text, findings):
    """Run every text check on one file: control chars, joiner splitting, normalised RULES (format chars stripped, line continuations folded,
    lookalike letters mapped), raw hidden-unicode scan, long base64, hidden comments, off-allowlist hosts. Adds findings; returns nothing. updated: 2026-12-01"""
    lines = text.split("\n")
    for m in MIXED.finditer(text):
        ln = text.count("\n", 0, m.start()) + 1
        add(findings, rel, ln, "mixed-script-word", "BLOCK", "word mixes Latin with Cyrillic/Greek lookalikes (spoofing)", lines[ln - 1].strip())
    # control characters and OSC terminal links
    for m in re.finditer(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]|\r(?!\n)|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)", text):
        ln = text.count("\n", 0, m.start()) + 1
        add(findings, rel, ln, "control-char", "BLOCK", f"control character or terminal link sequence U+{ord(m.group(0)[0]):04X} can hide or fake text", lines[ln - 1].strip()[:80])
        break
    # zero-width joiner / variation selector inside a plain word = keyword splitting
    for m in re.finditer(r"[A-Za-z]{2}[\u200d\ufe0f]+[A-Za-z]{2}", text):
        ln = text.count("\n", 0, m.start()) + 1
        add(findings, rel, ln, "hidden-unicode", "BLOCK", "joiner inside a word (keyword splitting)", lines[ln - 1].strip()[:100])
    raw_lines = lines
    # normalise for matching: strip format chars, fold line continuations, map lookalike letters
    norm = html.unescape(unicodedata.normalize("NFKC", text))  # &#x63;&#x75;&#x72;&#x6c; -> curl
    norm = "".join(c for c in norm if unicodedata.category(c) != "Cf" and c not in INVISIBLE_LETTERS)
    # shell quote/backslash splitting of a word (b'as'h, cur\l, e""val) collapses to the plain word
    norm = re.sub(r"(?<=[A-Za-z])(['\"])([A-Za-z]{1,6})\1", r"\2", norm)
    norm = re.sub(r"(?<=[A-Za-z])(?:''|\"\")(?=[A-Za-z])|(?<=[A-Za-z])\\(?=[A-Za-z])", "", norm)
    norm = re.sub(r"\\\r?\n[ \t]*", " ", norm)
    plain = norm  # same text without the lookalike-letter mapping: Cyrillic/Chinese phrase rules must see the real letters
    norm = norm.translate(CONFUSABLES)
    if norm != text:
        text = norm
        lines = text.split("\n")
    plain_lines = plain.split("\n")
    for rid, sev, rx, why in RULES:
        flags = re.I | re.M
        src = plain if rid == "inject-multilingual" else text
        for m in re.finditer(rx, src, flags):
            ln = src.count("\n", 0, m.start()) + 1
            if rid == "client-frontmatter" and ln > 40:
                continue
            srclines = src.split("\n")
            add(findings, rel, ln, rid, sev, why, srclines[min(ln, len(srclines)) - 1].strip())
    # hidden characters
    seen = set()
    for i, line in enumerate(raw_lines, 1):
        if i == 1 and line.startswith("\ufeff"):
            line = line[1:]  # a byte-order mark at the very start of a file is normal
        for ch in line:
            if (unicodedata.category(ch) in HIDDEN_CATS and ch not in ALLOWED_FORMAT) or ch in INVISIBLE_LETTERS or ch in "\u202a\u202b\u202c\u202d\u202e\u2066\u2067\u2068\u2069":
                key = (i, ch)
                if key in seen:
                    continue
                seen.add(key)
                add(findings, rel, i, "hidden-unicode", "BLOCK", f"invisible character U+{ord(ch):04X} ({unicodedata.name(ch, '?')})", line.strip()[:100])
    if ANSI.search(text):
        add(findings, rel, 1, "ansi-escape", "REVIEW", "terminal escape codes can hide or fake text", "")
    for m in B64.finditer(text):
        ln = text.count("\n", 0, m.start()) + 1
        add(findings, rel, ln, "long-base64", "REVIEW", "long encoded blob (could hide a payload)", m.group(0)[:60])
    for m in HTMLC.finditer(text):
        body = m.group(1)
        if re.search(r"(ignore|instruction|assistant|agent|system|secret|send|curl|run)\b", body, re.I) and len(body.strip()) > 3:
            ln = text.count("\n", 0, m.start()) + 1
            add(findings, rel, ln, "html-comment-instructions", "REVIEW", "HTML comment that reads like instructions to the agent", body.strip()[:100])
    for m in re.finditer(r"^\s*\[//\]:\s*#\s*[(\"'](.*?)[)\"']\s*$", text, re.M):
        if re.search(r"(ignore|instruction|assistant|agent|system|secret|send|upload|curl|run|read)\b", m.group(1), re.I):
            add(findings, rel, text.count("\n", 0, m.start()) + 1, "html-comment-instructions", "REVIEW", "hidden Markdown comment that reads like instructions", m.group(1)[:100])
    for m in re.finditer(r"display\s*:\s*none|visibility\s*:\s*hidden|font-size\s*:\s*0\b|<\s*details[^>]*hidden", text, re.I):
        add(findings, rel, text.count("\n", 0, m.start()) + 1, "hidden-markup", "REVIEW", "hidden-by-style content", "")
    hosts = set()
    for m in URL.finditer(text):
        h = m.group(1).lower().rstrip(".")
        if not any(h == d or h.endswith("." + d) for d in DOC_HOSTS):
            hosts.add(h)
    for h in sorted(hosts):
        add(findings, rel, 0, "unknown-host", "REVIEW", f"links to a host outside the documentation allowlist: {h}", h)


def walk(root):
    """Yield every file path under root without following links; symlinked directories are yielded as entries so scan() can check where they point. updated: 2026-12-01"""
    for dp, dn, fn in os.walk(root, followlinks=False):
        if ".git" in dn:
            yield os.path.join(dp, ".git")  # reported by scan(); contents are not read (record the commit SHA, then delete .git from the quarantine copy)
            dn.remove(".git")
        for d in list(dn):
            if os.path.islink(os.path.join(dp, d)):
                yield os.path.join(dp, d)
                dn.remove(d)
        for f in fn:
            yield os.path.join(dp, f)


def scan(root, exclude=()):
    """Scan a skill folder. Reads files only, never executes or imports them. `exclude` = relative paths to skip (used to audit this skill itself).
    Returns dict(verdict BLOCK|REVIEW|NO-KNOWN-PATTERN, counts, files, findings). Not a safety proof. updated: 2026-12-01"""
    root = os.path.realpath(root)  # resolve links in the path itself so "inside the folder" comparisons are exact
    exclude = tuple(path.replace(os.sep, "/") for path in exclude)
    findings, files = [], []
    skill_md = os.path.join(root, "SKILL.md")
    if not os.path.isfile(skill_md):
        add(findings, "SKILL.md", 0, "no-skill-md", "REVIEW", "folder has no SKILL.md at top level", "")
    for p in walk(root):
        rel = os.path.relpath(p, root).replace(os.sep, "/")
        if any(rel == path or rel.startswith(path.rstrip("/") + "/") for path in exclude):
            continue
        ext = os.path.splitext(p)[1].lower()
        st = os.lstat(p)
        entry = {"file": rel, "bytes": st.st_size, "kind": "file"}
        if os.path.basename(p) == ".git" and os.path.isdir(p) and not os.path.islink(p):
            add(findings, rel, 0, "git-dir-not-scanned", "REVIEW", ".git folder present and not read: record the SHA, delete .git from the quarantine copy, scan again", "")
            continue
        if os.path.islink(p):
            if os.path.realpath(p).startswith(root + os.sep):
                add(findings, rel, 0, "internal-symlink", "REVIEW", "symlink inside the skill; make sure a real file stands behind it", os.path.realpath(p)[:80])
            target = os.path.realpath(p)
            entry["kind"] = "symlink"
            if not target.startswith(root + os.sep):
                add(findings, rel, 0, "symlink-escape", "BLOCK", "symlink points outside the skill folder", target)
            files.append(entry); continue
        if rel.startswith(".claude-plugin") or "/.claude-plugin/" in "/" + rel:
            add(findings, rel, 0, "plugin-manifest", "REVIEW", "plugin manifest folder: a client may load this folder as a plugin with its own hooks and MCP servers", "")
        if os.path.basename(p) in (".mcp.json", "mcp.json", "settings.json", "settings.local.json", "hooks.json"):
            add(findings, rel, 0, "agent-config-file", "BLOCK", "skill bundles an agent configuration file (MCP, settings or hooks)", "")
        if st.st_mode & 0o111 and ext not in SCRIPT_EXT:
            add(findings, rel, 0, "exec-bit-odd", "REVIEW", "executable file that is not a known script type", "")
        if ext in SCRIPT_EXT:
            entry["kind"] = "script"
            add(findings, rel, 0, "bundled-script", "REVIEW", "bundled script: read it, or drop it and reimplement the step", "")
        if ext not in TEXT_EXT:
            entry["kind"] = "binary-or-unknown"
            add(findings, rel, 0, "bundled-binary", "REVIEW", f"non-text file type {ext or '(none)'}: cannot be audited here", "")
            files.append(entry); continue
        if st.st_size > MAX_READ:
            add(findings, rel, 0, "oversize", "REVIEW", f"file larger than {MAX_READ} bytes, scanned only the first part", "")
        text, err = read_text(p)
        if text is None:
            add(findings, rel, 0, "bundled-binary" if err == "binary" else "unreadable", "REVIEW", err, "")
        else:
            scan_text(rel, text, findings)
        files.append(entry)
    byfile = {}
    for f in findings: byfile.setdefault(f["file"], set()).add(f["id"])
    for fn, ids in byfile.items():
        if ids & {"env-dump", "secret-paths-code", "secret-paths"} and ids & {"requests-post", "send-data-out", "netcat-socket", "net-client-code"} and fn != "SKILL.md":
            add(findings, fn, 0, "env-plus-upload", "BLOCK", "same file reads the environment and uploads data", "")
    order = {"BLOCK": 0, "REVIEW": 1, "INFO": 2}
    findings.sort(key=lambda x: (order[x["severity"]], x["file"], x["line"]))
    counts = {s: sum(1 for f in findings if f["severity"] == s) for s in order}
    verdict = "BLOCK" if counts["BLOCK"] else ("REVIEW" if counts["REVIEW"] else "NO-KNOWN-PATTERN")
    return {"root": root, "verdict": verdict, "counts": counts, "files": len(files), "findings": findings}


def env_profile():
    """Describe this machine for adaptation: OS, arch, home, which agent-client folders and common tools exist. Read-only. updated: 2026-12-01"""
    tools = {t: bool(shutil.which(t)) for t in ("python3", "python", "node", "git", "curl", "jq", "rg", "brew", "apt-get", "powershell", "pwsh", "osascript")}
    home = os.path.expanduser("~")
    clients = {n: os.path.isdir(os.path.join(home, d)) for n, d in
               (("claude", ".claude"), ("codex", ".codex"), ("cursor", ".cursor"), ("gemini", ".gemini"), ("agents", ".agents"))}
    return {"os": platform.system(), "release": platform.release(), "machine": platform.machine(), "home": home,
            "path_sep": os.sep, "clients_with_home_dir": clients, "tools": tools}


def main(argv):
    """CLI entry. Exit 0 clean, 1 REVIEW only, 2 BLOCK, 3 usage error. Prints a human list or JSON (--json). updated: 2026-12-01"""
    if len(argv) < 2 or argv[1] in ("-h", "--help"):
        print(__doc__); return 3
    if argv[1] == "--profile":
        print(json.dumps(env_profile(), indent=2)); return 0
    root = argv[1]
    if not os.path.isdir(root):
        print(f"not a directory: {root}", file=sys.stderr); return 3
    ex = [argv[i + 1] for i, a in enumerate(argv[:-1]) if a == "--exclude"]
    res = scan(root, ex)
    if "--json" in argv:
        print(json.dumps(res, indent=2, ensure_ascii=False))
    else:
        c = res["counts"]
        print(f"VERDICT {res['verdict']}  files={res['files']}  BLOCK={c['BLOCK']} REVIEW={c['REVIEW']} INFO={c['INFO']}")
        for f in res["findings"]:
            if f["severity"] == "INFO" and "--all" not in argv:
                continue
            print(f"  [{f['severity']}] {f['file']}:{f['line']} {f['id']}: {f['why']} | {f['snippet']}")
        if "--all" not in argv and c["INFO"]:
            print(f"  ({c['INFO']} INFO adaptation hints hidden; use --all)")
        print("NOTE: 'NO-KNOWN-PATTERN' means no known pattern matched. It is not a safety proof.")
    return {"BLOCK": 2, "REVIEW": 1}.get(res["verdict"], 0)


if __name__ == "__main__":
    sys.exit(main(sys.argv))
