"""Tests for closing DB connections before Celery forks its pool workers."""
import sys
from unittest.mock import MagicMock, patch

if "lemur.common.celery" not in sys.modules:
    with patch("redis.StrictRedis") as _mock_redis:
        _mock_redis.return_value.set.return_value = True
        import lemur.common.celery  # noqa: F401

import lemur.common.celery as _celery_module  # noqa: E402


def test_close_db_connections_before_fork_disposes_both_app_engines():
    celery_flask_app = MagicMock()
    redis_flask_app = MagicMock()

    with patch.object(_celery_module, "flask_app", celery_flask_app), patch.object(
        _celery_module, "redis_flask_app", redis_flask_app
    ), patch.object(_celery_module, "db") as mock_db:
        _celery_module.close_db_connections_before_fork(sender=None)

    celery_flask_app.app_context.assert_called_once()
    redis_flask_app.app_context.assert_called_once()
    assert mock_db.engine.dispose.call_count == 2
