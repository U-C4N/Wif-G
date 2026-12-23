"""Every text in the code must exist in every language, with the same placeholders."""
import ast
import pathlib
import re

import pytest

from src.network_analyzer import i18n

ROOT = pathlib.Path(__file__).parent.parent
OTHERS = [code for code in i18n.LANGUAGES if code != i18n.DEFAULT]


def source_texts():
    texts = set()
    for path in [*(ROOT / 'src' / 'network_analyzer').glob('*.py'), ROOT / 'main.py']:
        for node in ast.walk(ast.parse(path.read_text(encoding='utf-8'))):
            if (isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id in ('t', 'mark')
                    and isinstance(node.args[0], ast.Constant)):
                texts.add(node.args[0].value)
    return texts


def placeholders(text):
    return sorted(re.findall(r'\{.*?\}', text))


def edges(text):
    return text[:len(text) - len(text.lstrip())], text[len(text.rstrip()):]


@pytest.fixture(autouse=True)
def restore_language():
    yield
    i18n.set_language('en')


def test_english_is_the_default_and_turkish_is_offered():
    assert i18n.DEFAULT == 'en'
    assert 'tr' in OTHERS
    assert len(OTHERS) == 10


@pytest.mark.parametrize('language', OTHERS)
def test_catalog_is_complete(language):
    catalog, texts = i18n.load_catalog(language), source_texts()
    assert sorted(texts - set(catalog)) == []
    assert sorted(set(catalog) - texts) == [], 'texts that are no longer used'


@pytest.mark.parametrize('language', OTHERS)
def test_translations_keep_placeholders_and_spacing(language):
    for text, translation in i18n.load_catalog(language).items():
        assert translation.strip(), text
        assert placeholders(translation) == placeholders(text), text
        assert edges(translation) == edges(text), text


def test_values_are_filled_in():
    i18n.set_language('tr')
    assert i18n.t('{value}%', value=3) == '%3'


def test_unknown_language_is_refused():
    with pytest.raises(ValueError):
        i18n.set_language('xx')
    assert i18n.get_language() == 'en'


def test_choice_is_remembered(tmp_path, monkeypatch):
    monkeypatch.delenv('WIFG_LANG', raising=False)
    monkeypatch.setattr(i18n, 'SETTINGS_PATH', str(tmp_path / 'new' / 'settings.json'))
    assert i18n.preferred_language() == 'en'
    i18n.save_language('de')
    assert i18n.preferred_language() == 'de'
    monkeypatch.setenv('WIFG_LANG', 'tr')
    assert i18n.preferred_language() == 'tr'


@pytest.mark.parametrize('content', ['', '[]', '{"language": "xx"}', '{"language": ["de"]}'])
def test_damaged_settings_fall_back_to_english(tmp_path, monkeypatch, content):
    settings = tmp_path / 'settings.json'
    settings.write_text(content, encoding='utf-8')
    monkeypatch.delenv('WIFG_LANG', raising=False)
    monkeypatch.setattr(i18n, 'SETTINGS_PATH', str(settings))
    assert i18n.preferred_language() == 'en'
