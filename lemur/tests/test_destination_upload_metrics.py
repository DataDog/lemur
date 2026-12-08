from types import SimpleNamespace
from unittest.mock import Mock, patch

import pytest

from lemur.certificates import models
from lemur.constants import (
    FAILURE_METRIC_STATUS,
    SKIPPED_METRIC_STATUS,
    SUCCESS_METRIC_STATUS,
)


@pytest.mark.parametrize(
    "outcome", [SUCCESS_METRIC_STATUS, FAILURE_METRIC_STATUS, SKIPPED_METRIC_STATUS]
)
def test_destination_upload_metrics(app, outcome):
    certificate = SimpleNamespace(
        name="test-certificate",
        expired=False,
        body="body",
        # Without a key, a destination that requires one cannot be uploaded to.
        private_key=None if outcome == SKIPPED_METRIC_STATUS else "key",
        chain="chain",
        replaces=[],
    )
    destination = SimpleNamespace(
        label="test-destination",
        plugin_name="test-plugin",
        options=[],
        description='{"datacenter": "us1.staging.dog"}',
    )
    plugin = Mock(requires_key=True)
    error = ValueError("Upload failed")
    if outcome == FAILURE_METRIC_STATUS:
        plugin.upload.side_effect = error
    with (
        patch.object(models.plugins, "get", return_value=plugin),
        patch.object(models, "capture_exception"),
        patch.object(models.metrics, "send") as metric,
    ):
        if outcome == FAILURE_METRIC_STATUS:
            with pytest.raises(ValueError) as raised:
                models.update_destinations(certificate, destination, None)
            assert raised.value is error
        else:
            models.update_destinations(certificate, destination, None)
        assert plugin.upload.called == (outcome != SKIPPED_METRIC_STATUS)
        tags = {
            "status": outcome,
            "certificate": certificate.name,
            "destination": destination.label,
            "datacenter": "us1.staging.dog",
        }
        metric.assert_called_once_with(
            "destination_upload", "counter", 1, metric_tags=tags
        )
