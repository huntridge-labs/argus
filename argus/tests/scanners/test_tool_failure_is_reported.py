"""A tool that dies without writing a report is a failed scanner, not a clean one."""

from unittest.mock import MagicMock, patch

import pytest

from argus.scanners.grype import GrypeScanner
from argus.scanners.trivy import TrivyScanner
from argus.scanners.trivy_iac import TrivyIacScanner

CASES = [
    pytest.param(TrivyIacScanner, "argus.scanners.trivy_iac", {}, id="trivy-iac"),
    pytest.param(TrivyScanner, "argus.scanners.trivy", {"sbom_path": "sbom.json"}, id="trivy"),
    pytest.param(GrypeScanner, "argus.scanners.grype", {"sbom_path": "sbom.json"}, id="grype"),
]


@pytest.mark.parametrize(("scanner", "module", "config"), CASES)
@pytest.mark.parametrize("stderr", ["FATAL context deadline exceeded", ""])
def test_no_report_is_execution_failed(scanner, module, config, stderr, tmp_path):
    failed = MagicMock(returncode=1, stdout="", stderr=stderr)
    with patch(f"{module}.subprocess.run", return_value=failed):
        result = scanner().scan(str(tmp_path), config)

    assert result.findings == []
    assert result.metadata["execution_failed"] is True
    assert result.metadata["execution_failure_reason"] == (stderr or result.metadata["error"])
    assert result.metadata["execution_failure_reason"]
    assert result.metadata["returncode"] == 1
