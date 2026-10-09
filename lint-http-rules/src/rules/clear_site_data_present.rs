// SPDX-FileCopyrightText: 2025 Alexandre Gomes Gaigalas <alganet@gmail.com>
//
// SPDX-License-Identifier: ISC

use crate::lint::Violation;
use crate::rules::{Rule, RuleMeta};
use crate::violations::clear_site_data::{CLEAR_SITE_DATA_3_1, CLEAR_SITE_DATA_MISSING};
use crate::violations::ViolationDef;

/// One entry, and it rests on two guesses this crate makes and no
/// requirement any document states.
static DECLARED: &[&ViolationDef] = &[&CLEAR_SITE_DATA_MISSING];

pub struct ClearSiteDataPresent;

#[derive(Debug, Clone)]
pub struct ClearSiteDataConfig {
    pub paths: Vec<String>,
}

/// Parse and validate paths configuration for this rule
fn parse_paths_config(
    config: &crate::config::Config,
    rule_id: &str,
) -> anyhow::Result<ClearSiteDataConfig> {
    // Require a configuration table for this rule. If none is provided, return an error
    // since this rule is not enabled by default and configuration is required to enable it.
    let Some(rule_config) = config.get_rule_config(rule_id) else {
        return Err(anyhow::anyhow!(
            r#"rule 'clear_site_data_present' requires configuration to be enabled. Example:
[rules.clear_site_data_present]
enabled = true
paths = ["/logout"]"#
        ));
    };

    // If config is provided, it must be a table with a "paths" array
    let table = rule_config.as_table().ok_or_else(|| {
        anyhow::anyhow!(
            "Configuration must be a table with 'paths' field, e.g., [rules.clear_site_data_present]\npaths = [\"/logout\"]"
        )
    })?;

    // "paths" field is required
    let paths_value = table.get("paths").ok_or_else(|| {
        anyhow::anyhow!("Configuration table must contain 'paths' field with array of strings")
    })?;

    // "paths" must be an array
    let paths_array = paths_value.as_array().ok_or_else(|| {
        anyhow::anyhow!(
            "'paths' field must be an array of strings, e.g., paths = [\"/logout\", \"/signout\"]"
        )
    })?;

    // Array must not be empty
    if paths_array.is_empty() {
        return Err(anyhow::anyhow!(
            "'paths' array cannot be empty - provide at least one path or disable the rule"
        ));
    }

    // Parse and validate all items
    let mut paths = Vec::new();
    for (idx, item) in paths_array.iter().enumerate() {
        let path = item.as_str().ok_or_else(|| {
            anyhow::anyhow!(
                "'paths' array item at index {} is not a string: {:?}",
                idx,
                item
            )
        })?;
        paths.push(path.to_string());
    }

    Ok(ClearSiteDataConfig { paths })
}

/// The specification references this rule declares, each named so a finding
/// site can cite the one it enforces. `specifications()` below is built from
/// exactly these, so the docs and the citations cannot name different text.
const MDN_CLEAR_SITE_DATA: crate::rules::SpecRef = crate::rules::SpecRef {
    spec: "MDN Clear-Site-Data",
    section: None,
    url: "https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Clear-Site-Data",
    note: "Clear-Site-Data",
};

impl RuleMeta for ClearSiteDataPresent {
    fn id(&self) -> &'static str {
        "clear_site_data_present"
    }

    fn config_example(&self) -> &'static str {
        r#"enabled = true
paths = ["/logout", "/signout", "/auth/logout", "/api/v1/logout"]

# Correctness rules examples
"#
    }

    fn prepare(&self, cfg: &crate::config::Config) -> anyhow::Result<crate::rules::ResolvedRule> {
        let config = parse_paths_config(cfg, self.id())?;
        // The two standard keys, **after** this rule's own options, so a config
        // naming a bad option still fails on that option.
        crate::rules::validate_rule_table(cfg, self.id())?;
        Ok(crate::rules::ResolvedRule {
            state: Box::new(config),
        })
    }

    fn description(&self) -> &'static str {
        "Checks that configured logout paths include a `Clear-Site-Data` header so client-side storage (cookies, cache, storage) is cleared on logout.\n\nA user agent acts on the header only for a response whose URL is potentially trustworthy, so a sign-out reached over plain `http` on a host other than this machine (`localhost` and the loopback addresses are trusted) is not asked: the header would clear nothing there."
    }

    fn specifications(&self) -> &'static [crate::rules::SpecRef] {
        &[CLEAR_SITE_DATA_3_1, MDN_CLEAR_SITE_DATA]
    }

    fn violations(&self) -> &'static [&'static ViolationDef] {
        DECLARED
    }

    fn party(&self) -> crate::rules::RuleParty {
        crate::rules::RuleParty::Presumed(crate::lint::Party::Server)
    }

    fn examples(&self) -> &'static [crate::rules::Example] {
        use crate::rules::{Compliance, Example};
        &[
            Example {
                compliance: Compliance::Compliant,
                label: Some("Response"),
                snippet: "POST /logout HTTP/1.1\nHost: example.com\n\nHTTP/1.1 200 OK\nContent-Type: application/json\nClear-Site-Data: \"*\"",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("Response"),
                snippet: "POST /logout HTTP/1.1\nHost: example.com\n\nHTTP/1.1 200 OK\nContent-Type: application/json\n# Missing Clear-Site-Data",
            },
            Example {
                compliance: Compliance::Compliant,
                label: Some("Response over plain http, where a user agent would clear nothing"),
                snippet: "POST http://example.com/logout HTTP/1.1\nHost: example.com\n\nHTTP/1.1 200 OK\nContent-Type: application/json",
            },
        ]
    }
}

impl Rule for ClearSiteDataPresent {
    fn needs_response(&self) -> bool {
        true
    }

    fn findings(
        &self,
        tx: &crate::http_transaction::HttpTransaction,
        _history: &crate::transaction_history::TransactionHistory,
        ctx: &crate::rules::RuleContext<'_>,
    ) -> Vec<Violation> {
        // Single-finding body behind an Option: `?` ends it early, and the
        // one finding (or none) becomes the vector.
        let finding = || -> Option<Violation> {
            // Only check successful responses. This 2xx gate is the rule's own tolerance,
            // not a specified scope: the spec processes the header on any response, but a
            // failed sign-out (4xx/5xx) did not end the session, so no clearing is expected.
            let Some(resp) = &tx.response else {
                return None;
            };
            let status = resp.status;
            if !(200..300).contains(&status) {
                return None;
            }

            // A user agent clears nothing for a response whose URL is not a
            // priori authenticated, so over a plain `http` target to a host
            // other than this machine the advice is to send a header nobody
            // acts on. An origin-form target states no scheme and is asked.
            // cite(Clear-Site-Data § 4.2): "If response’s url is not an a priori authenticated URL, then break."
            let host = crate::helpers::request_target::target_uri_host(
                &tx.request.uri,
                &tx.request.headers,
            )
            .unwrap_or_default();
            if crate::helpers::request_target::target_uri_trustworthiness(&tx.request.uri, &host)
                .is_known_insecure()
            {
                return None;
            }

            // Parse config only after the cheap response/status guards — non-2xx
            // responses (redirects, errors) skip the paths allocation entirely.
            let config: &ClearSiteDataConfig = ctx.state();

            // Check if the current resource path matches any configured path
            let resource_path = extract_path_from_resource(&tx.request.uri);

            // Check if resource path matches any configured path
            let is_logout_path = config.paths.contains(&resource_path);

            // Which paths are logout endpoints is configuration, not specification — no
            // document knows that. The pattern itself, though, is the spec's own opening
            // example: a sign-out endpoint is where the header is expected.
            // cite(Clear-Site-Data): "A user signs out of Super Secret Social Network via a CSRF-protected POST to https://supersecretsocialnetwork.example.com/logout, and the site author wishes to ensure that locally stored data is removed as a result"
            // What the specification supplies is what the header is for, and the reason a
            // sign-out that omits it leaves the session's data behind.
            // cite(Clear-Site-Data § 3.1): "The Clear-Site-Data HTTP response header field sends a signal to the user agent that it ought to remove all data of a certain set of types."
            if is_logout_path && !resp.headers.contains_key("clear-site-data") {
                Some(ctx.report_with(&CLEAR_SITE_DATA_MISSING, format!(
                        "Logout endpoint '{}' should include Clear-Site-Data header to properly clear client-side storage",
                        resource_path
                    )))
            } else {
                None
            }
        };
        Vec::from_iter(finding())
    }
}

/// Extract the path from a resource URL string
fn extract_path_from_resource(resource: &str) -> String {
    // Try to find the path portion of the URL
    // Format: scheme://host:port/path?query#fragment

    // Find where the path starts (after the host)
    if let Some(pos) = resource.find("://") {
        // Skip past the scheme://
        let after_scheme = &resource[pos + 3..];

        // Find the first '/' which marks the start of the path
        if let Some(path_start) = after_scheme.find('/') {
            let path_with_query = &after_scheme[path_start..];

            // Remove query string and fragment
            return path_with_query
                .split('?')
                .next()
                .unwrap_or(path_with_query)
                .split('#')
                .next()
                .unwrap_or(path_with_query)
                .to_string();
        }
    }

    // Fallback: just remove query and fragment
    resource
        .split('?')
        .next()
        .unwrap_or(resource)
        .split('#')
        .next()
        .unwrap_or(resource)
        .to_string()
}

/// Registers this rule into the engine's auto-collected catalogue.
#[linkme::distributed_slice(crate::rules::REGISTERED_RULES)]
static REGISTRATION: &dyn crate::rules::Rule = &ClearSiteDataPresent;

#[cfg(test)]
mod tests {
    use super::*;
    use rstest::rstest;

    #[rstest]
    #[case("/logout", vec![], vec!["/logout", "/signout"], 200, true, Some("Clear-Site-Data"))]
    #[case("/logout", vec![("clear-site-data","\"*\"")], vec!["/logout", "/signout"], 200, false, None)]
    #[case("/api/data", vec![], vec!["/logout"], 200, false, None)]
    #[case("/custom/logout", vec![], vec!["/custom/logout", "/auth/signout"], 200, true, Some("Clear-Site-Data"))]
    #[case("/signout", vec![], vec!["/signout"], 200, true, Some("Clear-Site-Data"))]
    #[case("/logout", vec![], vec!["/logout"], 404, false, None)]
    #[case("/logout?redirect=/home", vec![], vec!["/logout"], 200, true, Some("Clear-Site-Data"))]
    fn check_response_cases(
        #[case] resource_path: &str,
        #[case] header_pairs: Vec<(&str, &str)>,
        #[case] config_paths: Vec<&str>,
        #[case] status: u16,
        #[case] expect_violation: bool,
        #[case] expected_message_contains: Option<&str>,
    ) -> anyhow::Result<()> {
        let rule = ClearSiteDataPresent;

        let mut config = crate::config::Config::default();
        crate::test_helpers::enable_rule_with_paths(
            &mut config,
            "clear_site_data_present",
            &config_paths,
        );

        let mut tx = crate::test_helpers::make_test_transaction();
        tx.request.uri = format!("https://test.com{}", resource_path);
        tx.response = Some(crate::http_transaction::ResponseInfo {
            status,
            version: "HTTP/1.1".into(),
            headers: crate::test_helpers::make_headers_from_pairs(header_pairs.as_slice()),

            body_length: None,
            body_interrupted: false,
            trailers: None,
        });

        let violation = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &config,
        );

        if expect_violation {
            let Some(v) = violation else {
                panic!("Expected violation but got None");
            };
            assert_eq!(v.rule, "clear_site_data_present");
            // The entry rests on two guesses and no requirement, and is ranked
            // for that rather than for the rule's old configured level.
            assert_eq!(v.violation, "clear_site_data_missing");
            assert_eq!(v.severity, crate::lint::Severity::Info);
            if let Some(msg) = expected_message_contains {
                assert!(v.message.contains(msg));
            }
        } else {
            assert!(violation.is_none());
        }
        Ok(())
    }

    /// A user agent clears nothing for a response whose URL is not
    /// potentially trustworthy, so the advice is asked of `https`, of any
    /// scheme to this machine, and of an origin-form target that states no
    /// scheme, and not of a plain `http` target to another host.
    #[rstest]
    #[case::https("https://example.com/logout", None, true)]
    #[case::plain_http("http://example.com/logout", None, false)]
    #[case::localhost("http://localhost:8080/logout", None, true)]
    #[case::ipv4_loopback("http://127.0.0.1:8080/logout", None, true)]
    #[case::ipv6_loopback("http://[::1]/logout", None, true)]
    #[case::a_name_beside_an_address("http://127.0.0.1.example/logout", None, false)]
    #[case::origin_form("/logout", Some("example.com"), true)]
    fn the_advice_is_asked_of_a_trustworthy_target(
        #[case] target: &str,
        #[case] host: Option<&str>,
        #[case] expect_violation: bool,
    ) {
        let mut config = crate::config::Config::default();
        crate::test_helpers::enable_rule_with_paths(
            &mut config,
            "clear_site_data_present",
            &["/logout"],
        );
        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        tx.request.method = "POST".into();
        tx.request.uri = target.into();
        if let Some(host) = host {
            tx.request.headers.insert(
                "host",
                hyper::header::HeaderValue::from_str(host).expect("a host"),
            );
        }
        let found: Vec<String> = crate::test_helpers::run_rule_all(
            &ClearSiteDataPresent,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &config,
        )
        .into_iter()
        .map(|v| v.violation)
        .collect();
        let expected: &[&str] = if expect_violation {
            &["clear_site_data_missing"]
        } else {
            &[]
        };
        assert_eq!(found, expected, "{target}");
    }

    // Configuration validation tests
    #[rstest]
    #[case("valid", true, None)]
    #[case("missing_config", false, Some("requires configuration"))]
    #[case("non_table", false, Some("Configuration must be a table"))]
    #[case("boolean_enable", false, None)]
    #[case("missing_paths", false, Some("must contain 'paths' field"))]
    #[case("non_array", false, Some("must be an array of strings"))]
    #[case("empty_array", false, Some("cannot be empty"))]
    #[case("non_string_item", false, Some("not a string"))]
    fn validate_config_cases(
        #[case] scenario: &str,
        #[case] valid: bool,
        #[case] expected_substring: Option<&str>,
    ) -> anyhow::Result<()> {
        let rule = ClearSiteDataPresent;
        let mut cfg = crate::config::Config::default();

        match scenario {
            "valid" => {
                let mut table = toml::map::Map::new();
                table.insert("enabled".to_string(), toml::Value::Boolean(true));
                table.insert(
                    "paths".to_string(),
                    toml::Value::Array(vec![
                        toml::Value::String("/logout".to_string()),
                        toml::Value::String("/signout".to_string()),
                    ]),
                );
                cfg.rules.insert(
                    "clear_site_data_present".to_string(),
                    toml::Value::Table(table),
                );
            }
            "missing_config" => {
                // keep default config (no rule table)
            }
            "non_table" => {
                cfg.rules.insert(
                    "clear_site_data_present".to_string(),
                    toml::Value::String("/logout".to_string()),
                );
            }
            "boolean_enable" => {
                cfg.rules.insert(
                    "clear_site_data_present".to_string(),
                    toml::Value::Boolean(true),
                );
            }
            "missing_paths" => {
                let mut table = toml::map::Map::new();
                table.insert("enabled".to_string(), toml::Value::Boolean(true));
                cfg.rules.insert(
                    "clear_site_data_present".to_string(),
                    toml::Value::Table(table),
                );
            }
            "non_array" => {
                let mut table = toml::map::Map::new();
                table.insert("enabled".to_string(), toml::Value::Boolean(true));
                table.insert(
                    "paths".to_string(),
                    toml::Value::String("/logout".to_string()),
                );
                cfg.rules.insert(
                    "clear_site_data_present".to_string(),
                    toml::Value::Table(table),
                );
            }
            "empty_array" => {
                let mut table = toml::map::Map::new();
                table.insert("enabled".to_string(), toml::Value::Boolean(true));
                table.insert("paths".to_string(), toml::Value::Array(vec![]));
                cfg.rules.insert(
                    "clear_site_data_present".to_string(),
                    toml::Value::Table(table),
                );
            }
            "non_string_item" => {
                let mut table = toml::map::Map::new();
                table.insert("enabled".to_string(), toml::Value::Boolean(true));
                table.insert(
                    "paths".to_string(),
                    toml::Value::Array(vec![
                        toml::Value::String("/logout".to_string()),
                        toml::Value::Integer(42), // Invalid: not a string
                        toml::Value::String("/signout".to_string()),
                    ]),
                );
                cfg.rules.insert(
                    "clear_site_data_present".to_string(),
                    toml::Value::Table(table),
                );
            }
            _ => panic!("unknown scenario"),
        }

        let res = rule.prepare(&cfg);
        if valid {
            res?;
            let parsed = super::parse_paths_config(&cfg, rule.id())?;
            assert_eq!(
                parsed.paths,
                vec!["/logout".to_string(), "/signout".to_string()]
            );
        } else {
            assert!(res.is_err());
            if let Some(sub) = expected_substring {
                assert!(res.unwrap_err().to_string().contains(sub));
            }
        }

        Ok(())
    }

    #[test]
    fn test_extract_path_origin_form() {
        let path = extract_path_from_resource("/logout?query=1#frag");
        assert_eq!(path, "/logout");
    }

    #[test]
    fn test_extract_path_no_path_after_host() {
        let path = extract_path_from_resource("http://localhost");
        assert_eq!(path, "http://localhost");
    }

    #[test]
    fn check_missing_response() {
        let rule = ClearSiteDataPresent;
        let tx = crate::test_helpers::make_test_transaction();
        let mut config = crate::config::Config::default();
        crate::test_helpers::enable_rule_with_paths(
            &mut config,
            "clear_site_data_present",
            &["/logout"],
        );
        let violation = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &config,
        );
        assert!(violation.is_none());
    }
}
