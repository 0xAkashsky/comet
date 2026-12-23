from jinja2 import Environment

_env = Environment(autoescape=True)


def render_preview(source, context):
    template = _env.from_string(source)
    return template.render(**context)
