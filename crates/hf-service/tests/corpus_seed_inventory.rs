//! `corpus_seed` must not wipe the target's persisted corpus inventory:
//! seeding relists the corpus directory and persists that inventory (mirroring
//! `generate_seeds`), so campaign-grown entries survive a later seeding pass
//! and the reported count is the relisted corpus, not only the new seeds.

use hf_service::ServiceContainer;

const FIXTURE: &str = r"
int parse_value(const unsigned char *data, unsigned long len) {
    return len == 0 ? 0 : (int)data[0];
}
";

fn fixture_project() -> tempfile::TempDir {
    let project = tempfile::tempdir().unwrap();
    std::fs::write(project.path().join("parser.c"), FIXTURE).unwrap();
    project
}

/// Redirect the fuzz workspace to a temp dir for the duration of the test
/// process, so corpus operations don't pollute the real per-user data dir.
fn isolate_workspace() {
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| {
        let root = std::env::temp_dir().join(format!(
            "oxfuzz_corpus_seed_it_{}_{}",
            std::process::id(),
            uuid::Uuid::new_v4()
        ));
        std::env::set_var("HF_WORKSPACE_DIR", &root);
        let initialized = hf_service::initialize_workspace_root()
            .expect("initialize managed integration-test workspace");
        assert_eq!(initialized, std::fs::canonicalize(&root).unwrap());
    });
}

#[tokio::test]
async fn seeding_preserves_existing_corpus_inventory() {
    isolate_workspace();
    let project = fixture_project();
    let store_dir = tempfile::tempdir().unwrap();
    let container = ServiceContainer::stubbed()
        .with_store_path(store_dir.path().join("store.db"))
        .await
        .unwrap();
    let target = "parse_value";

    assert_eq!(
        container.corpus_seed(project.path(), target).await.unwrap(),
        hf_service::CorpusChange { added: 2, total: 2 }
    );

    // A campaign-grown entry on disk, as `corpus_grow`/crash absorption would
    // leave it: present in the directory and in the persisted inventory.
    let corpus_dir = hf_service::workspace_dir(project.path(), target).join("corpus");
    std::fs::write(corpus_dir.join("grown_input"), b"campaign-grown").unwrap();
    let grown = container.corpus_grow(project.path(), target).await.unwrap();
    assert_eq!(grown.total, 3);
    assert_eq!(
        grown.added, 0,
        "growing found nothing new in the engine output"
    );

    let reseeded = container.corpus_seed(project.path(), target).await.unwrap();
    assert_eq!(
        reseeded,
        hf_service::CorpusChange { added: 0, total: 3 },
        "seeding reports the entries it added and, separately, the relisted corpus"
    );

    let persisted = container
        .project_corpus_entries(project.path())
        .await
        .unwrap();
    assert_eq!(persisted.len(), 3, "persisted entries: {persisted:?}");
    assert!(
        persisted.iter().any(|entry| entry
            .path
            .file_name()
            .is_some_and(|name| name == "grown_input")),
        "the campaign-grown entry must survive a later seeding pass: {persisted:?}"
    );
}

/// The Corpus page and the Artifacts page describe the same files. The
/// directory listing alone cannot say where an input came from, so the
/// inventory takes each entry's source from the persisted record.
#[tokio::test]
async fn the_corpus_inventory_reports_each_entrys_recorded_source() {
    use hf_core::corpus::CorpusSource;

    isolate_workspace();
    let project = fixture_project();
    let store_dir = tempfile::tempdir().unwrap();
    let container = ServiceContainer::stubbed()
        .with_store_path(store_dir.path().join("store.db"))
        .await
        .unwrap();
    let target = "parse_value";
    container.corpus_seed(project.path(), target).await.unwrap();

    // Dropped into the directory by hand and never recorded.
    let corpus_dir = hf_service::workspace_dir(project.path(), target).join("corpus");
    std::fs::write(corpus_dir.join("by_hand"), b"hand-written input").unwrap();

    let inventory = container
        .corpus_inventory(project.path(), target)
        .await
        .unwrap();
    assert_eq!(inventory.entries.len(), 3);
    for entry in &inventory.entries {
        let name = entry.path.file_name().unwrap().to_string_lossy();
        let expected = if name == "by_hand" {
            CorpusSource::Manual
        } else {
            CorpusSource::Seed
        };
        assert_eq!(entry.source, expected, "{name}");
    }
}
