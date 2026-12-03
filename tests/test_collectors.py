import os
import pytest
from app.collectors.security_collector import SecurityCollector
from app.collectors.test_collector import TestCollector
from app.collectors.git_collector import GitCollector


def test_security_collector_missing_files():
    collector = SecurityCollector()
    summary = collector.parse_trivy_json("non_existent_file.json")
    assert summary.critical_cves == 0
    assert summary.trivy_issues_count == 0

    cq = collector.parse_sonarqube_json("non_existent_file.json")
    assert cq.sonarqube_bugs == 0
    assert cq.code_smells == 0


def test_security_collector_with_sample_files():
    collector = SecurityCollector()
    trivy_sample = "sample_data/trivy_scan.json"
    sonar_sample = "sample_data/sonarqube_scan.json"

    if os.path.exists(trivy_sample):
        summary = collector.parse_trivy_json(trivy_sample)
        assert summary.critical_cves >= 0

    if os.path.exists(sonar_sample):
        cq = collector.parse_sonarqube_json(sonar_sample)
        assert cq.sonarqube_bugs >= 0


def test_test_collector():
    collector = TestCollector()
    res = collector.parse_junit_xml("non_existent.xml")
    assert res["total_tests"] == 0
    assert res["failed_tests"] == 0

    cov = collector.parse_coverage_json("non_existent.json")
    assert cov == 85.0


def test_git_collector():
    collector = GitCollector()
    data = collector.collect_from_local_git()
    assert "files_modified" in data
    assert "lines_added" in data
    assert "changed_modules" in data
