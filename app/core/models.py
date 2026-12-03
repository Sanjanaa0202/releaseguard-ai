from datetime import datetime
from typing import List, Optional, Dict, Any
from pydantic import BaseModel, Field


class SecurityVulnerabilitySummary(BaseModel):
    critical_cves: int = 0
    high_cves: int = 0
    medium_cves: int = 0
    low_cves: int = 0
    trivy_issues_count: int = 0


class CodeQualitySummary(BaseModel):
    sonarqube_bugs: int = 0
    sonarqube_vulnerabilities: int = 0
    code_smells: int = 0
    duplicated_lines_density: float = 0.0


class ReleaseSignals(BaseModel):
    release_id: str = "v1.0.0"
    repository: str = "main-app"
    author: str = "dev-team"
    branch: str = "main"
    
    # Code & Commit signals
    files_modified: int = 0
    lines_added: int = 0
    lines_deleted: int = 0
    commit_count: int = 0
    changed_modules: List[str] = Field(default_factory=list)
    
    # Test metrics
    test_coverage_pct: float = 100.0
    previous_test_coverage_pct: float = 100.0
    total_tests: int = 0
    failed_tests: int = 0
    flaky_tests: int = 0
    failed_test_names: List[str] = Field(default_factory=list)
    
    # Security & Quality
    security: SecurityVulnerabilitySummary = Field(default_factory=SecurityVulnerabilitySummary)
    code_quality: CodeQualitySummary = Field(default_factory=CodeQualitySummary)
    
    # Historical context
    historical_deployment_success_rate: float = 100.0  # percentage
    recent_failed_deployments_count: int = 0
    similar_release_failures: int = 0


class RiskFactor(BaseModel):
    title: str
    impact_score: float  # contribution to total risk (0 to 100)
    category: str        # 'Test', 'Security', 'Quality', 'Code', 'History'
    description: str
    severity: str        # 'HIGH', 'MEDIUM', 'LOW'


class AIRecommendation(BaseModel):
    summary: str
    actionable_steps: List[str]
    rollback_plan: Optional[str] = None
    is_llm_generated: bool = False


class RiskReport(BaseModel):
    release_id: str
    timestamp: str = Field(default_factory=lambda: datetime.now().isoformat())
    risk_score: float                # 0 to 100
    risk_level: str                  # 'LOW', 'MEDIUM', 'HIGH'
    decision: str                    # 'ALLOW', 'WARN', 'BLOCK'
    key_risk_factors: List[RiskFactor] = Field(default_factory=list)
    signals: ReleaseSignals
    ai_recommendation: AIRecommendation
    ascii_banner: Optional[str] = None
