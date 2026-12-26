import React, { createContext, useContext, useState, useCallback, useEffect } from 'react';
import { LANG_STORAGE_KEY, readStoredLang, setCurrentLang, type Language } from './lang';

export type { Language };

interface LanguageContextValue {
  lang: Language;
  setLang: (lang: Language) => void;
  locale: string;
  L: (en: string, it: string) => string;
}

const LanguageContext = createContext<LanguageContextValue>({
  lang: 'en',
  setLang: () => {},
  locale: 'en-US',
  L: (en) => en,
});

export const LanguageProvider: React.FC<{ children: React.ReactNode }> = ({ children }) => {
  const [lang, setLangState] = useState<Language>(readStoredLang);

  // Screen readers and browser translation rely on the document language.
  useEffect(() => {
    document.documentElement.lang = lang;
    document.title = lang === 'it'
      ? 'UrielScan | Piattaforma Purple Team & Network/Web Assessment'
      : 'UrielScan | Purple Team & Network/Web Assessment Platform';
  }, [lang]);

  const setLang = useCallback((next: Language) => {
    setCurrentLang(next);
    setLangState(next);
    try {
      localStorage.setItem(LANG_STORAGE_KEY, next);
    } catch {
      // ignore storage errors
    }
  }, []);

  const L = useCallback((en: string, it: string) => (lang === 'it' ? it : en), [lang]);
  const locale = lang === 'it' ? 'it-IT' : 'en-US';

  return (
    <LanguageContext.Provider value={{ lang, setLang, locale, L }}>
      {children}
    </LanguageContext.Provider>
  );
};

export const useI18n = () => useContext(LanguageContext);
