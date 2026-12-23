def slugify(text):
    cleaned = "".join(ch.lower() if ch.isalnum() else "-" for ch in text)
    while "--" in cleaned:
        cleaned = cleaned.replace("--", "-")
    return cleaned.strip("-")


def truncate(text, limit=80):
    return text if len(text) <= limit else text[: limit - 1] + "…"
