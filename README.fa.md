# tgprobe — ابزار هوشمند و AI-Native مهندسی معکوس، تست خالص و ممیزی ربات‌های تلگرام

[![Version: v1.0.0-beta.1](https://img.shields.io/badge/version-v1.0.0--beta.1%20(First%20Beta)-orange.svg)](https://github.com/ImNotJavad/tgprobe/releases)
[![CI](https://github.com/ImNotJavad/tgprobe/actions/workflows/ci.yml/badge.svg)](https://github.com/ImNotJavad/tgprobe/actions/workflows/ci.yml)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue.svg)](https://www.python.org/downloads/)
[![Telethon 1.46+](https://img.shields.io/badge/telethon-1.46%2B-26A5E4.svg)](https://docs.telethon.dev/)
[![MCP Ready](https://img.shields.io/badge/MCP-stdio%20server-8A2BE2.svg)](#اتصال-مستقیم-به-هوش-مصنوعی-mcp--bridge--skill)
[![Built with AI](https://img.shields.io/badge/built%20with-AI%20(Google%20Antigravity)-4285F4.svg)](#درباره-نسخه-بتا-و-توسعه-با-هوش-مصنوعی)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)

> **زبان مستندات:** **[English (README.md)](README.md)** · **فارسی**
> **نمونه خروجی واقعی (سانسورشده):** [docs/sample-report.md](docs/sample-report.md)

**tgprobe** مثل یک **کاربر واقعی تلگرام** (با موتور Event-Driven روی Telethon) به ربات‌های تلگرام وصل می‌شود تا هم **برنامه‌نویسان** و هم **ایجنت‌های هوش مصنوعی** (Claude Code، Cursor، Antigravity، Windsurf، Codex یا Agentهای سفارشی) بتوانند ربات‌ها را **تست خالص و خودگردان، مهندسی معکوس و ممیزی معماری** کنند.

---

> [!IMPORTANT]
> **نسخه اول و بتا (`v1.0.0-beta.1`) — توسعه‌یافته با هوش مصنوعی**
> - این **اولین نسخه عمومی و بتا (`v1.0.0-beta.1`)** از پروژه `tgprobe` است؛ بنابراین ممکن است باگ‌های کشف‌نشده وجود داشته باشد و ساختار دستورات یا خروجی‌ها در نسخه‌های بعدی تکمیل و تغییر کند.
> - **شفافیت تولید کد:** این پروژه با ایده، هدایت و تست لایو [@ImNotJavad](https://github.com/ImNotJavad) و **با کدنویسی هوش مصنوعی (Google Antigravity)** ساخته شده است. پیش از اجرا روی محیط‌های حساس، کدها و تنظیمات ایمنی را با دقت بررسی کنید.

> [!CAUTION]
> **مراقب باشید — همیشه خطر و ریسک وجود دارد!**
> کار با سشن واقعی کاربر تلگرام (MTProto) **هیچ‌وقت صددرصد بی‌خطر نیست** و مسئولیت استفاده کاملاً بر عهده کاربر است:
> - **ریسک محدودیت یا بن شدن اکانت تلگرام:** ارسال سریع یا سنگین درخواست‌ها می‌تواند باعث `FloodWaitError`، محدودیت موقت یا مسدود شدن دائمی اکانت شود. **حتماً از یک اکانت تست جداگانه** استفاده کنید — هرگز اکانت شخصی و اصلی خود را به ابزارهای خودکار ندهید!
> - **ریسک لو رفتن فایل `.session`:** فایل سشن Telethon کلید کامل اکانت تلگرام شماست. **هرگز** `.env`، پوشه `sessions/`، فایل‌های `*.session` یا گزارش‌های سانسورنشده را منتشر یا کامیت نکنید.
> - **ریسک اجرای ناخواسته عملیات در ربات هدف:** گاردهای ایمنی کلیدواژه‌ای (با وجود پوشش فارسی و انگلیسی) نمی‌توانند ۱۰۰٪ همه دکمه‌های غیرمعمول همه ربات‌ها را پیش‌بینی کنند؛ هرگز روی اکانتی که موجودی مالی/کیف‌پول یا سرویس حساس دارد تست خودکار نگیرید.
> - **مسئولیت قانونی و اخلاقی:** این ابزار فقط برای تست ربات‌های خودتان یا ربات‌هایی با اجازه مالک طراحی شده است و تحت مجوز عمومی [MIT](LICENSE) به‌صورت **«همان‌گونه که هست» (AS-IS)** و بدون هیچ تضمینی ارائه می‌شود. پیش از استفاده حتماً [SECURITY.md](SECURITY.md) را بخوانید.

---

## قابلیت‌های کلیدی نسخه اول بتا (`v1.0.0-beta.1`)

- **سرور داخلی MCP بدون وابستگی (`tgprobe mcp` / `tgprobe-mcp`)** — اتصال مستقیم Plug-and-Play به ابزارهای AI با **سشن زنده و پایدار Telethon**، **سندباکس ایمنی AI** (مسدودسازی خودکار پرداخت، حذف، ارسال شماره/لوکیشن و تغییر زبان) و **سانسور خودکار آیدی شخصی (`--redact`)**.
- **موتور تست خالص توصیفی (`tgprobe test scenario.json`)** — هوش مصنوعی یا تیم QA می‌تواند سناریوهای تست خودش را در قالب JSON بنویسد و با Assertionهای دقیق (`contains`، `regex`، `has_button`، `has_callback`، `effect`، `no_callback_timeout`، `no_traceback`، `latency_under_ms`) اجرا کند.
- **بریج زنده JSONL (`tgprobe bridge`) + حالت کم‌توکن (`--compact`)** — کاهش ~۶۵ درصدی توکن خروجی برای LLMها و اتصال دائمی `stdin/stdout` برای Agentهای سفارشی (Python/Node/LangGraph/ADK).
- **موتور Event-Driven لحظه‌ای (`NewMessage` + `MessageEdited`)** — اندازه‌گیری دقیق تاخیر واقعی (`±5ms`)، کاهش ~۸۵٪ درخواست‌های RPC نسبت به Polling، مدیریت `FloodWaitError` و کشف قطعی دکمه‌های بدون `answerCallbackQuery()`.
- **خزنده هوشمند عمق ۲ و ۳ (`tgprobe audit`)** — صف دوتایی Inline-First، حذف تکرار سراسری Reply Keyboard، بازپخش مسیر اجداد برای منوهای SPA، تشخیص طوفان Alert (`UX-06`)، ریسک IDOR در `callback_data` (`SEC-05`)، نمودار Mermaid و مقایسه نسخه‌ها (`tgprobe diff`).
- **پکیج آماده ایجنت در مخزن** — شامل [skills/tgprobe/SKILL.md](skills/tgprobe/SKILL.md) و [AGENTS.md](AGENTS.md).

---

## نصب و راه‌اندازی سریع

```bash
git clone https://github.com/ImNotJavad/tgprobe.git
cd tgprobe

python -m venv .venv
# ویندوز:
.venv\Scripts\activate
# لینوکس / مک:
source .venv/bin/activate

pip install -e .
cp .env.example .env
```

مقادیر `API_ID` و `API_HASH` را از [my.telegram.org](https://my.telegram.org) (و در صورت نیاز `PROXY` مثل `socks5h://127.0.0.1:2080`) داخل `.env` قرار دهید و یک‌بار با **اکانت تست جداگانه** وارد شوید:

```bash
tgprobe doctor
tgprobe login
tgprobe status
```

---

## اتصال مستقیم به هوش مصنوعی (MCP + Bridge + Skill)

### روش ۱: سرور استاندارد MCP (Claude Code / Cursor / Antigravity / VS Code)

تنظیم زیر را در کانفیگ MCP ابزار هوش مصنوعی خود قرار دهید:

```json
{
  "mcpServers": {
    "tgprobe": {
      "command": "tgprobe-mcp",
      "args": ["--safety-profile", "strict"]
    }
  }
}
```

ابزارهای در دسترس هوش مصنوعی:
`tg_status` · `tg_recon` · `tg_send` · `tg_click` · `tg_peek` · `tg_inline` · `tg_dialogs` · `tg_audit` · `tg_test` · `tg_diff`

### روش ۲: بریج زنده JSONL برای Agentهای سفارشی

دستور `tgprobe bridge` را اجرا کنید و هر دستور را در یک خط JSON بفرستید (سشن تلگرام باز می‌ماند):

```json
{"id": 1, "op": "recon", "bot": "@TargetBot"}
{"id": 2, "op": "send", "bot": "@TargetBot", "text": "/start"}
{"id": 3, "op": "click", "bot": "@TargetBot", "msg_id": 42, "data": "menu:settings"}
{"id": 4, "op": "quit"}
```

---

## اجرای تست خالص توصیفی و ممیزی

```bash
# ممیزی کامل فارسی + سانسور حریم خصوصی + نمایش پیشرفت زنده
tgprobe audit @TargetBot --lang fa --redact --verbose

# اجرای سناریوی تست خالص (از فایل یا stdin)
tgprobe test examples/scenario_demo.json --redact

# مقایسه آفلاین دو نسخه از ربات
tgprobe diff reports/v1/dossier.json reports/v2/dossier.json --lang fa --format markdown

# دستورات سبک مخصوص کانتکست AI
tgprobe recon @TargetBot --compact
tgprobe send @TargetBot -t "/start" --compact
tgprobe click @TargetBot --msg-id 42 --data "menu:about" --compact
```

> **نکته PowerShell ویندوز:** در PowerShell آیدی ربات را داخل کوتیشن بنویسید (`.\tgprobe.cmd audit '@TargetBot'`) یا بدون `@` وارد کنید (`.\tgprobe.cmd audit TargetBot`).

---

## درباره نسخه بتا و توسعه با هوش مصنوعی

این مخزن به‌عنوان **نسخه اول بتا (`v1.0.0-beta.1`)** و با همکاری مستقیم هوش مصنوعی (**Google Antigravity**) توسعه یافته و با ۴۸ تست آفلاین و تست لایو واقعی راستی‌آزمایی شده است. گزارش باگ‌ها و مشارکت‌ها از طریق [Issues](https://github.com/ImNotJavad/tgprobe/issues) و [CONTRIBUTING.md](CONTRIBUTING.md) با آغوش باز پذیرفته می‌شود.

## تست خودکار و مجوز

```bash
pip install -e ".[dev]"
python -m unittest discover -s tests -v
```

به‌صورت عمومی تحت مجوز [MIT](LICENSE) منتشر شده است.
