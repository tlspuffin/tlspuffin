//! This module adds plotting capabilities to[`DYTerm`]sand Traces. The output of the functions in
//! this module can be passed to the command line utility `dot` which is part of graphviz.

use std::collections::HashSet;
use std::io::{ErrorKind, Write};
use std::process::{Command, Stdio};
use std::{fmt, io};

use itertools::Itertools;

use crate::algebra::{remove_fn_prefix, remove_prefix, DYTerm, Term, TermDAG, TermType};
use crate::protocol::ProtocolTypes;
use crate::trace::{Action, Trace};

// Colorful theme
/*const FONT: &'static str = "Latin Modern Roman";
const SHAPE: &'static str = "box";
const SHAPE_LEAVES: &'static str = "oval";
const STYLE: &'static str = "filled";
const COLOR: &'static str = "2";
const COLOR_LEAVES: &'static str = "1";
const SHOW_LABELS: bool = false */

// Thesis theme
const FONT: &str = "Latin Modern Roman";
const SHAPE: &str = "none";
const SHAPE_PAYLOAD: &str = "box";
const SHAPE_LEAVES: &str = "none";
const SHAPE_LEAVES_PAYLOAD: &str = "parallelogram";

const STYLE: &str = "";
const COLOR: &str = "#ffff0000";
const COLOR_LEAVES: &str = "#00000000";
const COLOR_LEAVES_PAYLOAD: &str = "#ff00ff";
const COLOR_PAYLOAD: &str = "#ff0000";
const SHOW_LABELS: bool = false;

pub fn write_graphviz(output: &str, format: &str, dot_script: &str) -> Result<(), io::Error> {
    let mut child = Command::new("dot")
        .args(["-o", output, "-T", format])
        .stdin(Stdio::piped())
        .spawn()
        .map_err(|err| {
            if err.kind() == ErrorKind::NotFound {
                io::Error::new(
                    ErrorKind::NotFound,
                    "Unable to find dot in PATH. Install graphviz.",
                )
            } else {
                err
            }
        })?;

    let mut dot_stdin = child
        .stdin
        .take()
        .ok_or_else(|| io::Error::new(ErrorKind::Other, "Failed to open stdin"))?;
    dot_stdin.write_all(dot_script.as_bytes().as_ref())?;
    drop(dot_stdin);
    child.wait()?;
    Ok(())
}

impl<PT: ProtocolTypes> Trace<PT> {
    #[must_use]
    pub fn dot_graph(&self, tree_mode: bool) -> String {
        format!(
            "digraph \"Trace\" \
            {{ \
                splines=false;\
                ordering=out;\
                fontname=\"{}\";\
                {} \
            }}",
            FONT,
            self.dot_subgraphs(tree_mode).join("\n")
        )
    }

    #[must_use]
    pub fn dot_subgraphs(&self, tree_mode: bool) -> Vec<String> {
        log::warn!("Calling dot_subgraphs on: {}", self);
        let mut subgraphs = Vec::new();
        // Shared across the steps: in graph mode, a node shared between steps is drawn once.
        let mut writer = DotWriter::new(tree_mode);

        for (i, step) in self.steps.iter().enumerate() {
            let subgraph_name = format!("Step #{} (Agent  {})", i, step.agent);

            let subgraph = match &step.action {
                Action::Input(input) => {
                    input
                        .recipe
                        .dot_cluster(&mut writer, i, subgraph_name.as_str())
                } // TODO-bitlevel: if not .is_symbolic(), display "bitstring"
                Action::Output(_) => format!(
                    "subgraph cluster{} \
                    {{ \
                        peripheries=0;\
                        label=\"{label}\";\
                        \"\" [color=\"#00000000\"];\
                    }}",
                    i,
                    label = (if SHOW_LABELS {
                        subgraph_name.as_str()
                    } else {
                        ""
                    }),
                ),
            };

            subgraphs.push(subgraph);
        }

        subgraphs
    }
}

/// What a traversal emitting the statements of a graph needs to remember.
struct DotWriter {
    tree_mode: bool,
    cluster_id: usize,
    /// Graph mode: the nodes already emitted, possibly in a previous step of the trace.
    emitted: HashSet<usize>,
    statements: Vec<String>,
}

impl DotWriter {
    fn new(tree_mode: bool) -> Self {
        Self {
            tree_mode,
            cluster_id: 0,
            emitted: HashSet::new(),
            statements: vec![],
        }
    }

    /// The graphviz id of the occurrence of `term` at `path` (from the root of the recipe): one
    /// per occurrence in tree mode, one per node in graph mode.
    fn id<PT: ProtocolTypes>(&self, term: &Term<PT>, path: &[usize]) -> String {
        if self.tree_mode {
            format!("t{}_{}", self.cluster_id, path.iter().join("_"))
        } else {
            format!("n{:x}", term.node_id())
        }
    }
}

impl<PT: ProtocolTypes> Term<PT> {
    fn node_attributes(displayable: impl fmt::Display, color: &str, shape: &str) -> String {
        format!(
            "[label=\"{displayable}\",style=\"{STYLE}\",colorscheme=dark28,fillcolor=\"{color}\",shape=\"{shape}\"]"
        )
    }

    /// The label, color and shape of the node of `term`.
    fn dot_node(term: &Self) -> (String, &'static str, &'static str) {
        let symbolic = term.is_symbolic();
        match &*term.term() {
            DYTerm::Variable(variable) => (
                variable.to_string(),
                if symbolic {
                    COLOR_LEAVES
                } else {
                    COLOR_LEAVES_PAYLOAD
                },
                if symbolic {
                    SHAPE_LEAVES
                } else {
                    SHAPE_LEAVES_PAYLOAD
                },
            ),
            DYTerm::Deconstructor(typ, _, query) => (
                format!("deconstruct[{}]//{}", query, remove_prefix(typ.name)),
                if symbolic { COLOR } else { COLOR_PAYLOAD },
                if symbolic { SHAPE } else { SHAPE_PAYLOAD },
            ),
            DYTerm::List(typ, elements) => (
                format!("[]//{}", remove_prefix(typ.name)),
                match (symbolic, elements.is_empty()) {
                    (false, _) => COLOR_PAYLOAD,
                    (true, true) => COLOR_LEAVES,
                    (true, false) => COLOR,
                },
                if symbolic { SHAPE } else { SHAPE_PAYLOAD },
            ),
            DYTerm::Application(func, _) => {
                let name = remove_fn_prefix(&remove_prefix(func.name()));
                let label = if symbolic {
                    name
                } else if term.is_readable() {
                    format!("BS-RD//{name}")
                } else {
                    format!("BS//{}", remove_prefix(func.name()))
                };
                let leaf = func.arity() == 0;
                (
                    label,
                    match (symbolic, leaf) {
                        (false, _) => COLOR_PAYLOAD,
                        (true, true) => COLOR_LEAVES,
                        (true, false) => COLOR,
                    },
                    match (symbolic, leaf) {
                        (false, _) => SHAPE_PAYLOAD,
                        (true, true) => SHAPE_LEAVES,
                        (true, false) => SHAPE,
                    },
                )
            }
        }
    }

    /// Emits `term` and its edges; graph mode emits a shared node once (double border), tree mode
    /// every occurrence.
    fn collect_statements(term: &Self, path: &mut Vec<usize>, writer: &mut DotWriter) {
        if !writer.tree_mode && !writer.emitted.insert(term.node_id()) {
            return; // already emitted, with its sub-terms
        }
        if !term.is_symbolic() {
            log::debug!("WITH PAYLOADS: {:?} on term {}", term.all_payloads(), term);
        }

        let id = writer.id(term, path);
        let (label, color, shape) = Self::dot_node(term);
        let shared = if !writer.tree_mode && term.is_shared() {
            ",peripheries=2"
        } else {
            ""
        };
        writer.statements.push(format!(
            "{id} {} [fontname=\"{FONT}\"{shared}];",
            Self::node_attributes(label, color, shape),
        ));

        let mut visit = |index: usize, child: &Self, writer: &mut DotWriter| {
            path.push(index);
            let child_id = writer.id(child, path);
            writer.statements.push(format!("{id} -> {child_id};"));
            Self::collect_statements(child, path, writer);
            path.pop();
        };
        match &*term.term() {
            DYTerm::Variable(_) => {}
            DYTerm::Application(_, args) | DYTerm::List(_, args) => {
                for (index, arg) in args.iter().enumerate() {
                    visit(index, arg, writer);
                }
            }
            DYTerm::Deconstructor(_, inner, _) => visit(0, inner, writer),
        }
    }

    /// The cluster `cluster_id` drawing this term, see [`Term::dot_subgraph`].
    fn dot_cluster(&self, writer: &mut DotWriter, cluster_id: usize, label: &str) -> String {
        writer.cluster_id = cluster_id;
        writer.statements.clear();
        Self::collect_statements(self, &mut vec![], writer);
        format!(
            "subgraph cluster{} \
            {{ \
               	peripheries=0;\
                fontname=\"{font}\";\
                label=\"{label}\";\
                \n{}\n\
            }}",
            cluster_id,
            writer.statements.iter().join("\n"),
            label = (if SHOW_LABELS { label } else { "" }),
            font = FONT,
        )
    }

    /// `tree_mode` draws a self-contained tree (every occurrence), otherwise the DAG (a shared node
    /// once, with a double border).
    pub fn dot_subgraph(&self, tree_mode: bool, cluster_id: usize, label: &str) -> String {
        self.dot_cluster(&mut DotWriter::new(tree_mode), cluster_id, label)
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use crate::agent::AgentName;
    use crate::algebra::dynamic_function::TypeShape;
    use crate::algebra::test_signature::*;
    use crate::algebra::{DYTerm, Term};
    use crate::term;
    use crate::trace::{Action, InputAction, Step, Trace};

    #[test_log::test]
    fn test_dot_graph() {
        let trace = setup_simple_trace();
        let _string = trace.dot_graph(true);
        //println!("{}", string);
    }

    /// The node ids and the edges (repeated ones included) of a dot script.
    fn nodes_and_edges(dot: &str) -> (BTreeSet<&str>, Vec<&str>) {
        let statements = dot.split(['\n', ';']).map(str::trim);
        let nodes = statements.clone().filter(|s| s.contains("[label="));
        let nodes = nodes.map(|s| s.split(' ').next().unwrap()).collect();
        (nodes, statements.filter(|s| s.contains("->")).collect())
    }

    /// Graph mode draws the DAG (a shared node once, with an edge per occurrence, across steps
    /// too; copies apart), tree mode every occurrence.
    #[test_log::test]
    fn dot_draws_the_dag() {
        let ext: TestTerm = term! { fn_signature_algorithm_extension };
        let list = |elements| -> TestTerm {
            Term::from(DYTerm::list(TypeShape::of::<Vec<ClientExtension>>(), elements).unwrap())
        };

        let shared = list(vec![ext.share(), ext.share()]);
        let graph = shared.dot_subgraph(false, 0, "");
        let (nodes, edges) = nodes_and_edges(&graph);
        assert_eq!((nodes.len(), edges.len()), (2, 2));
        assert!(graph.contains("peripheries=2"));
        let tree = shared.dot_subgraph(true, 0, "");
        assert_eq!(nodes_and_edges(&tree).0.len(), 3);
        let copies = list(vec![ext.clone(), ext.clone()]).dot_subgraph(false, 0, "");
        assert_eq!(nodes_and_edges(&copies).0.len(), 3);

        let step = |recipe| Step {
            agent: AgentName::first(),
            action: Action::Input(InputAction {
                precomputations: vec![],
                recipe,
            }),
        };
        let trace: TestTrace = Trace {
            steps: vec![step(list(vec![ext.share()])), step(list(vec![ext.share()]))],
            ..Default::default()
        };
        let graph = trace.dot_graph(false);
        let (nodes, edges) = nodes_and_edges(&graph);
        assert_eq!((nodes.len(), edges.len()), (3, 2));
        assert_eq!(nodes_and_edges(&trace.dot_graph(true)).0.len(), 4);
    }
}
