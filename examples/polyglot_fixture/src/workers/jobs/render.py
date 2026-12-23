import logging

log = logging.getLogger(__name__)


def render_report(report_id, fmt):
    log.info("rendering report %s as %s", report_id, fmt)
    return {"report_id": report_id, "format": fmt}
