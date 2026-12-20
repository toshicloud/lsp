//! Public bridge methods share document pins and query deadlines.
use std::collections::BTreeMap;
use std::path::Path;
use std::time::{Duration, Instant};

use super::queries::sync_disk;
use super::{Entry, PoolKey, WarmLspPool, unavailable};
use crate::protocol::path_to_file_uri;
use crate::{
    LspBridge, LspCallEdge, LspConfig, LspDiagnosticsState as State, LspDocumentSymbol, LspError,
    LspLocation, LspQueryState, LspWorkspaceSymbol, QueryOptions,
};

impl LspBridge for WarmLspPool {
    fn is_enabled(&self, config: &LspConfig) -> bool {
        config.enabled.unwrap_or(self.default_enabled)
    }

    fn goto_definition(
        &self,
        root: &str,
        rel_path: &str,
        line: usize,
        character: usize,
        opts: &QueryOptions<'_>,
    ) -> LspQueryState<Vec<LspLocation>> {
        self.semantic_list(root, rel_path, opts, |client, root, uri, remaining| {
            client.goto_definition(root, uri, line, character, remaining)
        })
    }

    fn goto_type_definition(
        &self,
        root: &str,
        rel_path: &str,
        line: usize,
        character: usize,
        opts: &QueryOptions<'_>,
    ) -> LspQueryState<Vec<LspLocation>> {
        self.semantic_list(root, rel_path, opts, |client, root, uri, remaining| {
            client.goto_type_definition(root, uri, line, character, remaining)
        })
    }

    fn goto_implementation(
        &self,
        root: &str,
        rel_path: &str,
        line: usize,
        character: usize,
        opts: &QueryOptions<'_>,
    ) -> LspQueryState<Vec<LspLocation>> {
        self.semantic_list(root, rel_path, opts, |client, root, uri, remaining| {
            client.goto_implementation(root, uri, line, character, remaining)
        })
    }

    fn find_references(
        &self,
        root: &str,
        rel_path: &str,
        line: usize,
        character: usize,
        opts: &QueryOptions<'_>,
    ) -> LspQueryState<Vec<LspLocation>> {
        self.semantic_list(root, rel_path, opts, |client, root, uri, remaining| {
            client.find_references(
                root,
                uri,
                line,
                character,
                opts.include_declaration,
                opts.max_results,
                remaining,
            )
        })
    }

    fn hover_info(
        &self,
        root: &str,
        rel_path: &str,
        line: usize,
        character: usize,
        opts: &QueryOptions<'_>,
    ) -> LspQueryState<Option<String>> {
        self.semantic(root, rel_path, opts, |client, _, uri, remaining| {
            client.hover_info(uri, line, character, remaining)
        })
    }

    fn document_symbols(
        &self,
        root: &str,
        rel_path: &str,
        opts: &QueryOptions<'_>,
    ) -> LspQueryState<Vec<LspDocumentSymbol>> {
        self.semantic_list(root, rel_path, opts, |client, root, uri, remaining| {
            client.document_symbols(root, uri, opts.max_results, remaining)
        })
    }

    fn workspace_symbols(
        &self,
        root: &str,
        rel_path: &str,
        query: &str,
        opts: &QueryOptions<'_>,
    ) -> LspQueryState<Vec<LspWorkspaceSymbol>> {
        self.semantic_list(root, rel_path, opts, |client, root, _, remaining| {
            client.workspace_symbols(root, query, opts.max_results, remaining)
        })
    }

    fn incoming_call_edges(
        &self,
        root: &str,
        rel_path: &str,
        line: usize,
        character: usize,
        opts: &QueryOptions<'_>,
    ) -> LspQueryState<Vec<LspCallEdge>> {
        self.semantic_list(root, rel_path, opts, |client, root, uri, remaining| {
            client.incoming_call_edges(root, uri, line, character, remaining)
        })
    }

    fn outgoing_call_edges(
        &self,
        root: &str,
        rel_path: &str,
        line: usize,
        character: usize,
        opts: &QueryOptions<'_>,
    ) -> LspQueryState<Vec<LspCallEdge>> {
        self.semantic_list(root, rel_path, opts, |client, root, uri, remaining| {
            client.outgoing_call_edges(root, uri, line, character, remaining)
        })
    }
    fn sync_warm_documents(
        &self,
        root: &str,
        files: &[(&str, &str)],
        opts: &QueryOptions<'_>,
    ) -> usize {
        let config = opts.config();
        let timeout = opts.timeout.unwrap_or(crate::semantic::SEMANTIC_TIMEOUT);
        if !self.is_enabled(config) {
            return 0;
        }
        let start = Instant::now();
        let mut groups = BTreeMap::<PoolKey, (Entry, Vec<_>)>::new();
        for &(path, text) in files {
            if start.elapsed() >= timeout {
                break;
            }
            if let Ok(target) = self.target(root, path, config)
                && let Ok(entry) = self.acquire(&target, false)
            {
                groups
                    .entry(target.key)
                    .or_insert_with(|| (entry, Vec::new()))
                    .1
                    .push((
                        path_to_file_uri(Path::new(&target.path)),
                        target.spec.language_id,
                        text,
                    ));
            }
        }
        let mut synced = 0;
        for (entry, mut files) in groups.into_values() {
            if let Some(docs) = entry
                .client
                .documents(timeout.saturating_sub(start.elapsed()))
            {
                synced += docs.sync_batch(&mut files);
            }
        }
        synced
    }

    fn warm_diagnostics(&self, root: &str, file_path: &str, opts: &QueryOptions<'_>) -> State {
        let start = Instant::now();
        let timeout = opts.timeout.unwrap_or(Duration::from_secs(5));
        let target = match self.target(root, file_path, opts.config()) {
            Ok(t) => t,
            Err(e) => return unavailable(&e.to_string()),
        };
        let entry = match self.acquire_query(&target, opts, timeout.saturating_sub(start.elapsed()))
        {
            Ok(entry) => entry,
            Err(LspError::Warming) => {
                return State::Warming {
                    server: target.spec.id,
                };
            }
            Err(e) => return unavailable(&e.to_string()),
        };
        let Some((_pin, uri, version, seq)) = sync_disk(&entry, &target, start, timeout) else {
            return unavailable("document sync failed");
        };
        let remaining = timeout.saturating_sub(start.elapsed());
        let diagnostics =
            entry
                .client
                .query_diagnostics_from(&target.caller_root, &uri, version, seq, remaining);
        let mut registry = self.shared.lock();
        if registry
            .clients
            .get(&target.key)
            .is_none_or(|current| current.epoch != entry.epoch)
        {
            return unavailable("server retired");
        }
        if !entry.client.alive() {
            registry.failed(&target.key);
            self.shared.changed.notify_all();
            return unavailable("server exited");
        }
        let Some(diagnostics) = diagnostics else {
            return unavailable("diagnostics unavailable or timed out");
        };
        State::Ready {
            provider: target.key.1,
            provider_epoch: entry.epoch,
            diagnostics,
        }
    }

    fn notify_files_changed(&self, root: &str, paths: &[&str], opts: &QueryOptions<'_>) -> usize {
        if !self.is_enabled(opts.config()) {
            return 0;
        }
        self.notify_warm_files(root, paths)
    }
    fn close_documents(&self, root: &str, paths: &[&str], _opts: &QueryOptions<'_>) -> usize {
        self.close_warm_documents(root, paths)
    }
    fn restart(&self, root: &str, language: &str, _opts: &QueryOptions<'_>) {
        self.retire_language(root, language)
    }
}
