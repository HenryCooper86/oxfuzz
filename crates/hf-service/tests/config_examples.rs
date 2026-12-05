//! The bundled example configuration documents what the code reads.

const OXFUZZ_EXAMPLE: &str = include_str!("../../../config/oxfuzz.example.toml");
const DEFECTDOJO_EXAMPLE: &str = include_str!("../../../config/defectdojo.example.toml");

#[test]
fn the_example_sets_every_concolic_bound_to_its_default() {
    let parsed = hf_service::config::parse_concolic_settings(OXFUZZ_EXAMPLE).unwrap();
    assert_eq!(parsed, hf_service::config::ConcolicSettings::default());
    let document = hf_service::config::toml_to_json(OXFUZZ_EXAMPLE).unwrap();
    assert!(document["concolic"].is_object(), "[concolic] is documented");
}

#[test]
fn the_example_lists_every_knowledge_embedding_key() {
    let document = hf_service::config::toml_to_json(OXFUZZ_EXAMPLE).unwrap();
    for key in [
        "embedding_enabled",
        "embedding_model",
        "embedding_dimensions",
        "embedding_base_url",
        "embedding_api_key_env",
        "embedding_max_tokens",
        "embedding_response_body_limits",
    ] {
        assert!(
            document["knowledge"].get(key).is_some(),
            "knowledge.{key} is missing from the example"
        );
    }
}

#[test]
fn the_example_names_the_number_of_lint_rules_the_lint_has() {
    let rules = hf_harness::lint::harness_rules().len();
    assert!(
        OXFUZZ_EXAMPLE.contains(&format!("{rules}-rule lexical")),
        "the example must say the lint has {rules} rules"
    );
}

#[test]
fn the_defectdojo_example_leaves_the_product_to_default_to_the_project() {
    let document = hf_service::config::toml_to_json(DEFECTDOJO_EXAMPLE).unwrap();
    assert!(
        document.get("product_name").is_none(),
        "a fixed product name would file every project under one product"
    );
}
