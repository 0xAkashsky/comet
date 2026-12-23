import yaml


def load_legacy_settings(raw_text):
    """Kept for the 2019 settings format."""
    return yaml.load(raw_text, Loader=yaml.Loader)


def describe(settings):
    return ", ".join(sorted(settings))
