export interface LocaleMeta {
  code: string;
  name: string;
  rtl?: boolean;
}

/** Supported 38 UI locales matching specs/07 §7.1 (with RTL for ar, fa, he). */
export const SUPPORTED_LOCALES: LocaleMeta[] = [
  { code: 'en', name: 'English' },
  { code: 'ar', name: 'العربية', rtl: true },
  { code: 'fa', name: 'فارسی', rtl: true },
  { code: 'he', name: 'עברית', rtl: true },
  { code: 'de', name: 'Deutsch' },
  { code: 'fr', name: 'Français' },
  { code: 'es', name: 'Español' },
  { code: 'pt-BR', name: 'Português (BR)' },
  { code: 'pt-PT', name: 'Português (PT)' },
  { code: 'it', name: 'Italiano' },
  { code: 'nl', name: 'Nederlands' },
  { code: 'pl', name: 'Polski' },
  { code: 'ru', name: 'Русский' },
  { code: 'uk', name: 'Українська' },
  { code: 'ja', name: '日本語' },
  { code: 'ko', name: '한국어' },
  { code: 'zh-CN', name: '简体中文' },
  { code: 'zh-TW', name: '繁體中文' },
  { code: 'tr', name: 'Türkçe' },
  { code: 'vi', name: 'Tiếng Việt' },
  { code: 'id', name: 'Bahasa Indonesia' },
  { code: 'sv', name: 'Svenska' },
  { code: 'no', name: 'Norsk' },
  { code: 'da', name: 'Dansk' },
  { code: 'fi', name: 'Suomi' },
  { code: 'cs', name: 'Čeština' },
  { code: 'sk', name: 'Slovenčina' },
  { code: 'hu', name: 'Magyar' },
  { code: 'ro', name: 'Română' },
  { code: 'bg', name: 'Български' },
  { code: 'hr', name: 'Hrvatski' },
  { code: 'sr-Latn', name: 'Srpski' },
  { code: 'sl', name: 'Slovenščina' },
  { code: 'lt', name: 'Lietuvių' },
  { code: 'el', name: 'Ελληνικά' },
  { code: 'hy', name: 'Հայերեն' },
  { code: 'be', name: 'Беларуская' },
  { code: 'mk', name: 'Македонски' },
];

export type TranslationKey =
  | 'nav.home'
  | 'nav.protection'
  | 'nav.dnsTunnel'
  | 'nav.apps'
  | 'nav.statistics'
  | 'nav.filteringLog'
  | 'nav.settings'
  | 'search.placeholder';

const MESSAGES: Record<string, Partial<Record<TranslationKey, string>>> = {
  en: {
    'nav.home': 'Home',
    'nav.protection': 'Protection',
    'nav.dnsTunnel': 'DNS & Tunnel',
    'nav.apps': 'Apps',
    'nav.statistics': 'Statistics',
    'nav.filteringLog': 'Filtering Log',
    'nav.settings': 'Settings',
    'search.placeholder': 'Search routes or commands...',
  },
  ar: {
    'nav.home': 'الرئيسية',
    'nav.protection': 'الحماية',
    'nav.dnsTunnel': 'DNS والنفق',
    'nav.apps': 'التطبيقات',
    'nav.statistics': 'الإحصاءات',
    'nav.filteringLog': 'سجل التصفية',
    'nav.settings': 'الإعدادات',
    'search.placeholder': 'ابحث في الصفحات أو الأوامر...',
  },
  fa: {
    'nav.home': 'خانه',
    'nav.protection': 'محافظت',
    'nav.dnsTunnel': 'DNS و تونل',
    'nav.apps': 'برنامه‌ها',
    'nav.statistics': 'آمار',
    'nav.filteringLog': 'گزارش فیلترینگ',
    'nav.settings': 'تنظیمات',
    'search.placeholder': 'جستجوی مسیرها یا دستورها...',
  },
  he: {
    'nav.home': 'בית',
    'nav.protection': 'הגנה',
    'nav.dnsTunnel': 'DNS ומנהרה',
    'nav.apps': 'יישומים',
    'nav.statistics': 'סטטיסטיקה',
    'nav.filteringLog': 'יומן סינון',
    'nav.settings': 'הגדרות',
    'search.placeholder': 'חפש נתיבים או פקודות...',
  },
  de: {
    'nav.home': 'Übersicht',
    'nav.protection': 'Schutz',
    'nav.dnsTunnel': 'DNS & Tunnel',
    'nav.apps': 'Apps',
    'nav.statistics': 'Statistiken',
    'nav.filteringLog': 'Filterprotokoll',
    'nav.settings': 'Einstellungen',
    'search.placeholder': 'Seiten oder Befehle suchen...',
  },
  fr: {
    'nav.home': 'Accueil',
    'nav.protection': 'Protection',
    'nav.dnsTunnel': 'DNS & Tunnel',
    'nav.apps': 'Applications',
    'nav.statistics': 'Statistiques',
    'nav.filteringLog': 'Journal de filtrage',
    'nav.settings': 'Paramètres',
    'search.placeholder': 'Rechercher une page ou commande...',
  },
  es: {
    'nav.home': 'Inicio',
    'nav.protection': 'Protección',
    'nav.dnsTunnel': 'DNS y Túnel',
    'nav.apps': 'Aplicaciones',
    'nav.statistics': 'Estadísticas',
    'nav.filteringLog': 'Registro',
    'nav.settings': 'Ajustes',
    'search.placeholder': 'Buscar rutas o comandos...',
  },
};

export function t(locale: string, key: TranslationKey, fallback: string): string {
  return MESSAGES[locale]?.[key] ?? MESSAGES.en?.[key] ?? fallback;
}

export function isRtlLocale(locale: string): boolean {
  return Boolean(SUPPORTED_LOCALES.find((l) => l.code === locale)?.rtl);
}
