use crate::scanner::Finding;

/// Score modifiers based on file location
const PATH_MODIFIERS: &[(&str, i32)] = &[
    // High value locations
    ("/.ssh/", 20),
    ("/.aws/", 20),
    ("/.kube/", 15),
    ("/.docker/", 15),
    ("/secrets/", 15),
    ("/credentials/", 15),
    ("/private/", 10),
    ("/config/", 5),
    ("/etc/", 10),
    // Lower value (common development paths)
    ("/node_modules/", -30),
    ("/vendor/", -20),
    ("/test/", -10),
    ("/tests/", -10),
    ("/spec/", -10),
    ("/mock/", -15),
    ("/fixture/", -15),
    ("/example/", -15),
    ("/sample/", -15),
];

/// Apply additional scoring logic to findings
pub fn refine_score(finding: &mut Finding) {
    let path_str = finding.path.to_string_lossy().to_lowercase();

    // Apply path-based modifiers
    for (pattern, modifier) in PATH_MODIFIERS {
        if path_str.contains(pattern) {
            finding.score = (finding.score as i32 + modifier).max(0) as u32;
        }
    }

    // Boost for multiple content matches (indicates a more interesting file)
    let match_boost = (finding.content_matches.len() as u32).saturating_sub(1) * 10;
    finding.score += match_boost;

    // Cap score at 200
    finding.score = finding.score.min(200);
}

/// Sort findings by score (highest first)
pub fn rank_findings(findings: &mut [Finding]) {
    findings.sort_by(|a, b| b.score.cmp(&a.score));
}

/// Filter findings by minimum score
pub fn filter_by_score(findings: Vec<Finding>, min_score: u32) -> Vec<Finding> {
    findings.into_iter().filter(|f| f.score >= min_score).collect()
}

/// Get top N findings
pub fn top_findings(findings: &[Finding], n: usize) -> &[Finding] {
    &findings[..findings.len().min(n)]
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::patterns::LootCategory;
    use std::path::PathBuf;

    #[test]
    fn test_path_modifiers() {
        let mut finding = Finding {
            path: PathBuf::from("/home/user/.ssh/id_rsa"),
            category: LootCategory::SshKey,
            description: "SSH private key".to_string(),
            score: 95,
            content_matches: vec![],
            file_size: 1000,
        };

        refine_score(&mut finding);
        assert!(finding.score > 95); // Should be boosted
    }

    #[test]
    fn test_test_path_penalty() {
        let mut finding = Finding {
            path: PathBuf::from("/project/tests/fixtures/fake_secret.json"),
            category: LootCategory::ConfigSecret,
            description: "JSON config".to_string(),
            score: 80,
            content_matches: vec![],
            file_size: 500,
        };

        refine_score(&mut finding);
        assert!(finding.score < 80); // Should be penalized
    }
}
