package ui

import "strings"

// Lang is a supported interface language.
type Lang string

const (
	LangEN Lang = "en"
	LangFA Lang = "fa"
	LangRU Lang = "ru"
)

// Labels holds the localized interactive-console strings.
type Labels struct {
	MenuTitle string
	Choose    string

	PromptURL   string
	PromptScope string
	PromptPath  string
	PromptOut   string
	Invalid     string
	Goodbye     string

	RemoteSection  string
	LocalSection   string
	IntelSection   string
	ArchiveSection string
	SystemSection  string

	PassiveScan     string
	PassiveScanDesc string
	OfflineScan     string
	OfflineScanDesc string
	LocalAudit      string
	LocalAuditDesc  string
	Integrity       string
	IntegrityDesc   string
	Sources         string
	SourcesDesc     string
	Scope           string
	ScopeDesc       string
	History         string
	HistoryDesc     string
	HelpLang        string
	HelpDesc        string
	Exit            string

	Warning string
	Hint    string

	ScopeNotLoaded string
	ScopeReady     string
	ScopeInvalid   string
	HelpTitle      string
}

var labels = map[Lang]Labels{
	LangEN: {
		MenuTitle: "OPERATIONS CONSOLE", Choose: "Select › ",
		PromptURL: "Target URL (authorized): ", PromptScope: "Scope file [scope.yaml]: ",
		PromptPath: "Local WordPress path: ", PromptOut: "Report path [rpscan-report.json]: ",
		Invalid: "Invalid option. Enter a listed key.", Goodbye: "Session closed. Stay within authorization.",
		RemoteSection: "REMOTE OPS", LocalSection: "LOCAL OPS", IntelSection: "INTELLIGENCE",
		ArchiveSection: "ARCHIVE", SystemSection: "SYSTEM",
		PassiveScan: "Passive reconnaissance", PassiveScanDesc: "Bounded GET/HEAD scan · fingerprint · inventory · advisories.",
		OfflineScan: "Offline reconnaissance", OfflineScanDesc: "Same bounded scan · no provider network calls.",
		LocalAudit: "Local WordPress audit", LocalAuditDesc: "Core/plugin/theme metadata · bundled Semgrep candidate rules.",
		Integrity: "Local audit + core integrity", IntegrityDesc: "Local metadata · optional official core checksum lookup.",
		Sources: "Sources status", SourcesDesc: "Provider and optional-engine availability; no secrets printed.",
		Scope: "Validate scope", ScopeDesc: "Authorization, expiry, host, path and private-target policy.",
		History: "Scan history", HistoryDesc: "Stored SQLite scan summaries and report reload.",
		HelpLang: "Help & language", HelpDesc: "CLI reference, safety model and interface language.",
		Exit: "Exit", Warning: "AUTHORIZED TARGETS ONLY · PASSIVE GET/HEAD · NOT_DETECTED != SAFE",
		Hint: "[h] help · [1-8] select · [q] exit", ScopeNotLoaded: "not loaded",
		ScopeReady: "scope.yaml · READY", ScopeInvalid: "scope.yaml · INVALID", HelpTitle: "HELP / LANGUAGE",
	},
	LangFA: {
		MenuTitle: "کنسول عملیات", Choose: "انتخاب › ",
		PromptURL: "نشانی هدف (مجاز): ", PromptScope: "فایل محدوده [scope.yaml]: ",
		PromptPath: "مسیر وردپرس محلی: ", PromptOut: "مسیر گزارش [rpscan-report.json]: ",
		Invalid: "گزینه نامعتبر است. یکی از کلیدهای فهرست را وارد کنید.", Goodbye: "نشست بسته شد. داخل محدوده‌ی مجاز بمان.",
		RemoteSection: "عملیات ریموت", LocalSection: "عملیات محلی", IntelSection: "اطلاعات و منابع",
		ArchiveSection: "آرشیو", SystemSection: "سیستم",
		PassiveScan: "شناسایی غیرفعال", PassiveScanDesc: "اسکن محدود GET/HEAD · fingerprint · inventory · advisory",
		OfflineScan: "شناسایی آفلاین", OfflineScanDesc: "همان اسکن محدود، بدون تماس شبکه‌ای با provider",
		LocalAudit: "ممیزی محلی وردپرس", LocalAuditDesc: "metadata هسته/افزونه/قالب · قواعد نامزد Semgrep",
		Integrity: "ممیزی محلی + یکپارچگی هسته", IntegrityDesc: "metadata محلی · بررسی اختیاری checksum رسمی هسته",
		Sources: "وضعیت منابع", SourcesDesc: "دسترس‌پذیری provider و موتورهای اختیاری؛ secret چاپ نمی‌شود.",
		Scope: "اعتبارسنجی Scope", ScopeDesc: "مجوز، انقضا، host، path و سیاست هدف private",
		History: "تاریخچه‌ی اسکن", HistoryDesc: "خلاصه‌های SQLite و بازیابی گزارش ذخیره‌شده",
		HelpLang: "راهنما و زبان", HelpDesc: "مرجع CLI، مدل ایمنی و زبان رابط",
		Exit: "خروج", Warning: "فقط اهداف مجاز · فقط GET/HEAD · NOT_DETECTED به‌معنی امن‌بودن نیست",
		Hint: "[h] راهنما · [1-8] انتخاب · [q] خروج", ScopeNotLoaded: "بارگذاری نشده",
		ScopeReady: "scope.yaml · READY", ScopeInvalid: "scope.yaml · INVALID", HelpTitle: "راهنما / زبان",
	},
	LangRU: {
		MenuTitle: "КОНСОЛЬ ОПЕРАЦИЙ", Choose: "Выбор › ",
		PromptURL: "URL цели (авторизованной): ", PromptScope: "Файл scope [scope.yaml]: ",
		PromptPath: "Путь к локальному WordPress: ", PromptOut: "Путь отчёта [rpscan-report.json]: ",
		Invalid: "Неверный пункт. Введите ключ из списка.", Goodbye: "Сеанс закрыт. Оставайтесь в разрешённом scope.",
		RemoteSection: "УДАЛЁННЫЕ ОПЕРАЦИИ", LocalSection: "ЛОКАЛЬНЫЕ ОПЕРАЦИИ", IntelSection: "ИНТЕЛЛЕКТ И ИСТОЧНИКИ",
		ArchiveSection: "АРХИВ", SystemSection: "СИСТЕМА",
		PassiveScan: "Пассивная разведка", PassiveScanDesc: "Ограниченный GET/HEAD · fingerprint · inventory · advisories",
		OfflineScan: "Автономная разведка", OfflineScanDesc: "Тот же скан без сетевых вызовов provider",
		LocalAudit: "Локальный аудит WordPress", LocalAuditDesc: "Metadata core/plugin/theme · bundled Semgrep rules",
		Integrity: "Локальный аудит + integrity", IntegrityDesc: "Локальные metadata · опциональная проверка checksum core",
		Sources: "Статус источников", SourcesDesc: "Доступность provider и опциональных движков; секреты не выводятся",
		Scope: "Проверить scope", ScopeDesc: "Авторизация, expiry, host, path и private-target policy",
		History: "История сканов", HistoryDesc: "Сохранённые SQLite-сводки и загрузка отчёта",
		HelpLang: "Справка и язык", HelpDesc: "CLI reference, модель безопасности и язык интерфейса",
		Exit: "Выход", Warning: "ТОЛЬКО АВТОРИЗОВАННЫЕ ЦЕЛИ · GET/HEAD · NOT_DETECTED != SAFE",
		Hint: "[h] справка · [1-8] выбор · [q] выход", ScopeNotLoaded: "не загружен",
		ScopeReady: "scope.yaml · READY", ScopeInvalid: "scope.yaml · INVALID", HelpTitle: "СПРАВКА / ЯЗЫК",
	},
}

// LabelsFor returns labels for a language, defaulting to English.
func LabelsFor(lang string) Labels {
	if l, ok := labels[Lang(strings.ToLower(lang))]; ok {
		return l
	}
	return labels[LangEN]
}

// NormalizeLang accepts en/fa/ru (and common aliases) or returns en.
func NormalizeLang(lang string) Lang {
	switch strings.ToLower(strings.TrimSpace(lang)) {
	case "fa", "fa-ir", "persian", "farsi":
		return LangFA
	case "ru", "ru-ru", "russian":
		return LangRU
	default:
		return LangEN
	}
}
