// Language state readable outside React (API layer), kept in sync by LanguageProvider.
export type Language = 'en' | 'it';

export const LANG_STORAGE_KEY = 'urielscan_lang';

export function readStoredLang(): Language {
  try {
    const saved = localStorage.getItem(LANG_STORAGE_KEY);
    if (saved === 'en' || saved === 'it') return saved;
  } catch {
    // ignore storage errors
  }
  return 'en';
}

let currentLang: Language = readStoredLang();

export function setCurrentLang(lang: Language): void {
  currentLang = lang;
}

export function tr(en: string, it: string): string {
  return currentLang === 'it' ? it : en;
}
