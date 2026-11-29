export type Language = 'en' | 'fa' | 'zh-CN'

const storageKey = 'gamepath-language'

export function savedLanguage(): Language {
  try {
    const stored = window.localStorage.getItem(storageKey)
    if (stored === 'en' || stored === 'fa' || stored === 'zh-CN') return stored
    const browserLanguage = window.navigator.language.toLowerCase()
    if (browserLanguage.startsWith('fa')) return 'fa'
    return browserLanguage.startsWith('zh') ? 'zh-CN' : 'en'
  } catch {
    return 'en'
  }
}

export function saveLanguage(language: Language) {
  try {
    window.localStorage.setItem(storageKey, language)
  } catch {
    // The selection still works for this window when storage is unavailable.
  }
}
