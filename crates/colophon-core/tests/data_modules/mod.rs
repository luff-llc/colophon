//! Data modules used by the cross-layer test fixtures.
use colophon_core::domain::ModuleRegistry;

pub fn registry() -> ModuleRegistry {
    ModuleRegistry::default()
        .with(&colophon_books::ReadingBooks)
        .with(&colophon_saved::ReadingSaved)
        .with(&colophon_listening::ListeningPodcasts)
        .with(&colophon_notes::Notes)
}
