"""Interface languages.

English is the default and doubles as the key: t('Signal') looks the text up in
locales/<language>.json and falls back to English when it is missing.
"""
import json
import logging
import os
from typing import Any, Dict, Optional

logger = logging.getLogger(__name__)

DEFAULT = 'en'
LANGUAGES = {
    'en': 'English',
    'tr': 'Türkçe',
    'de': 'Deutsch',
    'es': 'Español',
    'fr': 'Français',
    'it': 'Italiano',
    'nl': 'Nederlands',
    'pl': 'Polski',
    'pt': 'Português',
    'ru': 'Русский',
    'zh': '中文',
}
LOCALE_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'locales')
SETTINGS_PATH = os.path.join(os.path.expanduser('~'), '.wifg', 'settings.json')

_language = DEFAULT
_catalog: Dict[str, str] = {}


def set_language(language: str) -> None:
    global _language, _catalog
    if language not in LANGUAGES:
        raise ValueError(f"Unsupported language: {language}")
    _catalog = {} if language == DEFAULT else load_catalog(language)
    _language = language


def get_language() -> str:
    return _language


def load_catalog(language: str) -> Dict[str, str]:
    with open(os.path.join(LOCALE_DIR, f'{language}.json'), encoding='utf-8') as f:
        return json.load(f)


def t(text: str, /, **values: Any) -> str:
    """Text in the active language; {name} placeholders are filled from values."""
    text = _catalog.get(text, text)
    return text.format(**values) if values else text


def mark(text: str) -> str:
    """Flag a constant for translation. It still needs t() where it is shown."""
    return text


# -- remembered choice ------------------------------------------------------ #
def preferred_language() -> str:
    """WIFG_LANG, then the language saved from the menu, then English."""
    for language in (os.environ.get('WIFG_LANG', '').lower(), _saved_language()):
        if language in LANGUAGES:
            return language
    return DEFAULT


def _saved_language() -> Optional[str]:
    try:
        with open(SETTINGS_PATH, encoding='utf-8') as f:
            return str(json.load(f).get('language'))
    except FileNotFoundError:
        return None
    except (OSError, ValueError, AttributeError) as e:
        logger.warning("Could not read %s: %s", SETTINGS_PATH, e)
        return None


def save_language(language: str) -> None:
    os.makedirs(os.path.dirname(SETTINGS_PATH), exist_ok=True)
    with open(SETTINGS_PATH, 'w', encoding='utf-8') as f:
        json.dump({'language': language}, f)
