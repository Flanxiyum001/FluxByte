//! Small, session-local transition-frequency model. No telemetry or persistence.
const MAX_EDGES: usize = 512;
const MAX_NEXT: usize = 2;

struct Edge { from: String, to: String, count: u16 }

#[derive(Default)]
pub(crate) struct Predictor {
    edges: Vec<Edge>, // least-recently updated first
    last: Option<String>,
}

impl Predictor {
    fn bump(&mut self, from: &str, to: &str, weight: u16) {
        if from == to { return; }
        let edge = if let Some(i) = self.edges.iter().position(|e| e.from == from && e.to == to) {
            let mut e = self.edges.remove(i);
            e.count = e.count.saturating_add(weight);
            e
        } else {
            if self.edges.len() == MAX_EDGES { self.edges.remove(0); }
            Edge { from: from.into(), to: to.into(), count: weight }
        };
        self.edges.push(edge);
    }
    // Callers must validate both IDs against their authenticated catalog.
    pub(crate) fn seed(&mut self, from: &str, to: &str) { self.bump(from, to, 2); }
    pub(crate) fn observe(&mut self, id: &str) -> Option<Vec<String>> {
        if self.last.as_deref() == Some(id) { return None; } // repeated polling is not learning
        if let Some(last) = self.last.take() { self.bump(&last, id, 1); }
        self.last = Some(id.into());
        let mut next: Vec<_> = self.edges.iter().filter(|e| e.from == id && e.count >= 2).collect();
        next.sort_by(|a,b| b.count.cmp(&a.count).then_with(|| a.to.cmp(&b.to)));
        Some(next.into_iter().take(MAX_NEXT).map(|e| e.to.clone()).collect())
    }
    pub(crate) fn len(&self) -> usize { self.edges.len() }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn learns_repeated_transitions_without_counting_polls() {
        let mut p=Predictor::default();
        assert_eq!(p.observe("a"),Some(vec![]));
        assert_eq!(p.observe("b"),Some(vec![]));
        for _ in 0..100 { assert_eq!(p.observe("b"),None); }
        assert_eq!(p.observe("a"),Some(vec![]));
        p.observe("b");
        assert_eq!(p.observe("a"),Some(vec!["b".into()]));
    }
    #[test]
    fn ranked_hints_are_bounded_and_deterministic() {
        let mut p=Predictor::default();
        p.seed("a","d"); p.seed("a","c"); p.seed("a","b"); p.seed("a","d");
        p.seed("a","a");
        assert_eq!(p.observe("a"),Some(vec!["d".into(),"b".into()]));
    }
    #[test]
    fn bounded_history_evicts_old_edges() {
        let mut p=Predictor::default();
        for i in 0..MAX_EDGES+5 { p.seed("a",&format!("asset{i}")); }
        assert_eq!(p.len(),MAX_EDGES);
        assert!(!p.edges.iter().any(|e|e.to=="asset0"));
    }
}
