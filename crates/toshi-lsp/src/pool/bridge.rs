//! Public bridge methods share document pins and query deadlines.
use std::collections::BTreeMap;
use std::path::Path;
use std::time::{Duration, Instant};

use super::queries::sync_disk;
use super::{Entry, PoolKey, WarmLspPool, unavailable};
use crate::client::CALL_HIERARCHY_TIMEOUT;
use crate::protocol::path_to_file_uri;
use crate::{
    DISABLED_REASON, LspBridge, LspCallEdge, LspConfig, LspDiagnosticsState as State,
    LspDocumentSymbol, LspLocation, LspWorkspaceSymbol,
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
        config: &LspConfig,
    ) -> Vec<LspLocation> {
        self.semantic(root, rel_path, config, |client, root, uri, remaining| {
            client.goto_definition(root, uri, line, character, remaining)
        })
    }

    fn goto_type_definition(
        &self,
        root: &str,
        rel_path: &str,
        line: usize,
        character: usize,
        config: &LspConfig,
    ) -> Vec<LspLocation> {
        self.semantic(root, rel_path, config, |client, root, uri, remaining| {
            client.goto_type_definition(root, uri, line, character, remaining)
        })
    }

    fn goto_implementation(
        &self,
        root: &str,
        rel_path: &str,
        line: usize,
        character: usize,
        config: &LspConfig,
    ) -> Vec<LspLocation> {
        self.semantic(root, rel_path, config, |client, root, uri, remaining| {
            client.goto_implementation(root, uri, line, character, remaining)
        })
    }

    fn outgoing_call_edges(
        &self,
        root: &str,
        rel_path: &str,
        line: usize,
        character: usize,
        config: &LspConfig,
    ) -> Vec<LspCallEdge> {
        self.semantic(root, rel_path, config, |client, root, uri, remaining| {
            client.outgoing_call_edges(root, uri, line, character, remaining)
        })
    }

    fn workspace_symbols(
        &self,
        root: &str,
        rel_path: &str,
        query: &str,
        max_results: usize,
        config: &LspConfig,
    ) -> Vec<LspWorkspaceSymbol> {
        if max_results == 0 {
            return Vec::new();
        }
        self.semantic(root, rel_path, config, |client, root, _, remaining| {
            client.workspace_symbols(root, query, max_results, remaining)
        })
    }

    fn find_references(
        &self,
        root: &str,
        rel_path: &str,
        line: usize,
        character: usize,
        include_declaration: bool,
        max_results: usize,
        config: &LspConfig,
    ) -> Vec<LspLocation> {
        if max_results == 0 {
            return Vec::new();
        }
        self.semantic(root, rel_path, config, |client, root, uri, remaining| {
            client.find_references(
                root,
                uri,
                line,
                character,
                include_declaration,
                max_results,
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
        config: &LspConfig,
    ) -> Option<String> {
        self.semantic(root, rel_path, config, |client, _, uri, remaining| {
            client.hover_info(uri, line, character, remaining)
        })
    }

    fn document_symbols(
        &self,
        root: &str,
        rel_path: &str,
        max_results: usize,
        config: &LspConfig,
    ) -> Vec<LspDocumentSymbol> {
        if max_results == 0 {
            return Vec::new();
        }
        self.semantic(root, rel_path, config, |client, root, uri, remaining| {
            client.document_symbols(root, uri, max_results, remaining)
        })
    }

    fn sync_warm_documents(&self, root: &str, files: &[(&str, &str)], timeout: Duration) -> usize {
        self.sync_warm_documents_with_config(root, files, timeout, &LspConfig::default())
    }

    fn sync_warm_documents_with_config(
        &self,
        root: &str,
        files: &[(&str, &str)],
        timeout: Duration,
        config: &LspConfig,
    ) -> usize {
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

    fn warm_diagnostics(
        &self,
        root: &str,
        file_path: &str,
        timeout: Duration,
        trigger_warm_on_cold: bool,
    ) -> State {
        self.warm_diagnostics_with_config(
            root,
            file_path,
            timeout,
            trigger_warm_on_cold,
            &LspConfig::default(),
        )
    }

    fn warm_diagnostics_with_config(
        &self,
        root: &str,
        file_path: &str,
        timeout: Duration,
        trigger_warm_on_cold: bool,
        config: &LspConfig,
    ) -> State {
        if !self.is_enabled(config) {
            return unavailable(DISABLED_REASON);
        }
        let start = Instant::now();
        let target = match self.target(root, file_path, config) {
            Ok(t) => t,
            Err(state) => return state,
        };
        let entry = match self.acquire(&target, trigger_warm_on_cold) {
            Ok(entry) => entry,
            Err(state) => return state,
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

    fn incoming_call_edges(
        &self,
        root: &str,
        rel_path: &str,
        line: usize,
        character: usize,
    ) -> Vec<LspCallEdge> {
        self.incoming_call_edges_with_timeout(
            root,
            rel_path,
            line,
            character,
            CALL_HIERARCHY_TIMEOUT,
        )
    }

    fn incoming_call_edges_with_timeout(
        &self,
        root: &str,
        rel_path: &str,
        line: usize,
        character: usize,
        timeout: Duration,
    ) -> Vec<LspCallEdge> {
        self.incoming_call_edges_with_config(
            root,
            rel_path,
            line,
            character,
            timeout,
            &LspConfig::default(),
        )
    }

    fn incoming_call_edges_with_config(
        &self,
        root: &str,
        rel_path: &str,
        line: usize,
        character: usize,
        timeout: Duration,
        config: &LspConfig,
    ) -> Vec<LspCallEdge> {
        if !self.is_enabled(config) || timeout.is_zero() {
            return Vec::new();
        }
        let timeout = timeout.min(CALL_HIERARCHY_TIMEOUT);
        let start = Instant::now();
        let Ok(target) = self.target(root, rel_path, config) else {
            return Vec::new();
        };
        let Ok(entry) = self.acquire(&target, false) else {
            return Vec::new();
        };
        let Some((_pin, uri, _, _)) = sync_disk(&entry, &target, start, timeout) else {
            return Vec::new();
        };
        let remaining = timeout.saturating_sub(start.elapsed());
        entry
            .client
            .incoming_call_edges(&target.caller_root, &uri, line, character, remaining)
    }
}
