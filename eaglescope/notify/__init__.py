"""Notification hooks, per project.

* `config.py`   — a project's switch, triggers and targets (stored in the database,
  managed in the web app). Validates everything it stores.
* `alerts.py`   — builds the alert from the database. Pure, no network, testable.
* `sinks.py`    — formats and delivers one alert to one target; the only socket code.
* `dispatch.py` — builds and sends for one run; called after every ingest.
"""

from eaglescope.notify.alerts import Alert, AlertItem, build_alert
from eaglescope.notify.dispatch import after_ingest, run_alert, send
from eaglescope.notify.sinks import deliver, record

__all__ = ["Alert", "AlertItem", "build_alert", "after_ingest", "run_alert", "send",
           "deliver", "record"]
